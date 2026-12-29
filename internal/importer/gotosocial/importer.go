package gotosocial

// Importer for GoToSocial (verified against the production schema on 2026-12-28 and GoToSocial
// source at commit 35f86af, internal/gtsmodel/account.go):
//
//   - accounts.actor_type is a smallint enum: 0 Unknown, 1 Application (the instance actor),
//     2 Group, 3 Organization, 4 Person, 5 Service (bot).
//   - accounts.private_key / public_key are jsonb holding Go's encoding/json form of
//     *rsa.PrivateKey / *rsa.PublicKey (bun has no custom serializer for them).
//   - Local accounts have domain IS NULL. accounts.note is HTML; note_raw is the plain source.
//   - also_known_as_uris is a varchar[] array.

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"math/big"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

const (
	actorTypeApplication = 1
	actorTypeService     = 5
)

var (
	importableHandle = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	tagRE            = regexp.MustCompile(`<[^>]+>`)
)

// Report summarizes the outcome of a GoToSocial -> AegisPub import.
type Report struct {
	LocalActorsImported  int      `json:"local_actors_imported"`
	AgentsImported       int      `json:"agents_imported"`
	HumansImported       int      `json:"humans_imported"`
	RetiredImported      int      `json:"retired_handles_imported"`
	RemoteActorsImported int      `json:"remote_actors_imported"`
	FollowsImported      int      `json:"follows_imported"`
	Skipped              []string `json:"skipped,omitempty"`
}

// Import connects to a GoToSocial PostgreSQL or SQLite database and imports it into AegisPub.
// Pass a postgres:// / postgresql:// DSN for Postgres, or sqlite:///path/to/sqlite.db (or a plain file path) for SQLite.
func Import(ctx context.Context, gtsDSN string, dst *store.Store, cfg *config.Config, sealer *crypto.Sealer, defaultSponsorID string) (*Report, error) {
	low := strings.ToLower(strings.TrimSpace(gtsDSN))
	driver := "sqlite"
	dsn := strings.TrimPrefix(strings.TrimSpace(gtsDSN), "sqlite://")
	if strings.HasPrefix(low, "postgres://") || strings.HasPrefix(low, "postgresql://") {
		driver = "pgx"
		dsn = gtsDSN
	}
	src, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("open gotosocial db (%s): %w", driver, err)
	}
	defer src.Close()
	if err := src.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("ping gotosocial db (%s): %w", driver, err)
	}
	return ImportFromDB(ctx, src, dst, cfg, sealer, defaultSponsorID)
}

// ImportFromDB imports local accounts (with their exact RSA keys), suspended handles, remote actors,
// and follows. Only portable SQL (CAST ... AS TEXT) is used so tests can run on a SQLite fixture.
func ImportFromDB(ctx context.Context, src *sql.DB, dst *store.Store, cfg *config.Config, sealer *crypto.Sealer, defaultSponsorID string) (*Report, error) {
	rep := &Report{}
	if defaultSponsorID == "" {
		defaultSponsorID = "sponsor-gotosocial-import"
	}
	if _, err := dst.GetSponsorByID(ctx, defaultSponsorID); err != nil {
		if err := dst.CreateSponsor(ctx, &store.Sponsor{
			ID:          defaultSponsorID,
			ExternalRef: "gotosocial-migration",
			DisplayName: "Migrated Instance Sponsor",
			Status:      "active",
			MaxAgents:   10000,
		}); err != nil {
			return nil, fmt.Errorf("create default sponsor: %w", err)
		}
	}

	gtsIDToLocalID := map[string]string{}
	rows, err := src.QueryContext(ctx, `
		SELECT id, username, COALESCE(display_name, ''), COALESCE(note, ''), COALESCE(note_raw, ''),
		       actor_type, locked,
		       COALESCE(CAST(private_key AS TEXT), ''), CAST(public_key AS TEXT), public_key_uri,
		       COALESCE(CAST(also_known_as_uris AS TEXT), ''), COALESCE(moved_to_uri, ''),
		       suspended_at
		FROM accounts
		WHERE domain IS NULL OR domain = ''`)
	if err != nil {
		return nil, fmt.Errorf("query gotosocial local accounts: %w", err)
	}
	type localRow struct {
		gtsID, username, displayName, noteHTML, noteRaw string
		actorType                                       int
		locked                                          bool
		privJSON, pubJSON, pubKeyURI, akaRaw, movedTo   string
		suspendedAt                                     sql.NullTime
	}
	var locals []localRow
	for rows.Next() {
		var r localRow
		if err := rows.Scan(&r.gtsID, &r.username, &r.displayName, &r.noteHTML, &r.noteRaw,
			&r.actorType, &r.locked, &r.privJSON, &r.pubJSON, &r.pubKeyURI,
			&r.akaRaw, &r.movedTo, &r.suspendedAt); err != nil {
			rows.Close()
			return nil, err
		}
		locals = append(locals, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, r := range locals {
		handle := strings.ToLower(strings.TrimSpace(r.username))
		// Skip the GoToSocial instance actor (username == host domain, e.g. "commons.glassreef.net")
		// and any handles AegisPub cannot represent.
		if handle == strings.ToLower(cfg.HostDomain) || handle == strings.ToLower(cfg.AccountDomain) || !importableHandle.MatchString(handle) {
			rep.Skipped = append(rep.Skipped, handle)
			continue
		}
		if r.suspendedAt.Valid {
			_ = dst.RetireHandle(ctx, &store.RetiredHandle{
				Handle:    handle,
				ActorURI:  cfg.ActorURI(handle),
				Reason:    "suspended_in_gotosocial",
				RetiredAt: r.suspendedAt.Time,
			})
			rep.RetiredImported++
			continue
		}
		privPEM, pubPEM, err := convertPrivateKey(r.privJSON)
		if err != nil {
			rep.Skipped = append(rep.Skipped, handle+" (key: "+err.Error()+")")
			continue
		}
		actorID := uuid.NewString()
		sealedPriv, err := sealer.Seal([]byte(privPEM), actorID)
		if err != nil {
			return nil, fmt.Errorf("seal rsa key for %s: %w", handle, err)
		}
		kind, sponsorID := "human", ""
		if r.actorType == actorTypeService || r.actorType == actorTypeApplication {
			kind, sponsorID = "agent", defaultSponsorID
		}
		displayName := strings.TrimSpace(r.displayName)
		if displayName == "" {
			displayName = handle
		}
		bio := strings.TrimSpace(r.noteRaw)
		if bio == "" {
			bio = strings.TrimSpace(html.UnescapeString(tagRE.ReplaceAllString(r.noteHTML, " ")))
		}
		pubKeyURI := r.pubKeyURI
		if pubKeyURI == "" {
			pubKeyURI = cfg.PublicKeyURI(handle)
		}
		actor := &store.Actor{
			ID:                        actorID,
			Handle:                    handle,
			Kind:                      kind,
			SponsorID:                 sponsorID,
			SponsorVisibility:         "private",
			DisplayName:               displayName,
			Bio:                       bio,
			RSAPrivateKeyEnc:          sealedPriv,
			RSAPublicKeyPEM:           pubPEM,
			PublicKeyURI:              pubKeyURI,
			AlsoKnownAs:               parsePGArray(r.akaRaw),
			MovedToURI:                r.movedTo,
			Status:                    "active",
			ManuallyApprovesFollowers: r.locked,
			Governance:                store.DefaultAgentGovernance(),
		}
		if err := dst.CreateActor(ctx, actor); err != nil {
			rep.Skipped = append(rep.Skipped, handle+" (create: "+err.Error()+")")
			continue
		}
		gtsIDToLocalID[r.gtsID] = actorID
		rep.LocalActorsImported++
		if kind == "agent" {
			rep.AgentsImported++
		} else {
			rep.HumansImported++
		}
	}

	gtsIDToRemoteURI := map[string]string{}
	rRows, err := src.QueryContext(ctx, `
		SELECT id, username, domain, uri, COALESCE(display_name, ''),
		       COALESCE(inbox_uri, ''), COALESCE(shared_inbox_uri, ''),
		       public_key_uri, CAST(public_key AS TEXT), actor_type
		FROM accounts
		WHERE domain IS NOT NULL AND domain != ''`)
	if err != nil {
		return nil, fmt.Errorf("query gotosocial remote accounts: %w", err)
	}
	for rRows.Next() {
		var gtsID, username, domain, uri, displayName, inboxURI, sharedInbox, pubKeyURI, pubJSON string
		var actorType int
		if err := rRows.Scan(&gtsID, &username, &domain, &uri, &displayName, &inboxURI, &sharedInbox, &pubKeyURI, &pubJSON, &actorType); err != nil {
			rRows.Close()
			return nil, err
		}
		if uri == "" || inboxURI == "" {
			continue
		}
		pubPEM, err := convertPublicKey(pubJSON)
		if err != nil {
			continue
		}
		if err := dst.UpsertRemoteActor(ctx, &store.RemoteActor{
			URI:            uri,
			Handle:         strings.ToLower(fmt.Sprintf("@%s@%s", username, domain)),
			Domain:         strings.ToLower(domain),
			DisplayName:    displayName,
			InboxURI:       inboxURI,
			SharedInboxURI: sharedInbox,
			PublicKeyID:    pubKeyURI,
			PublicKeyPEM:   pubPEM,
			IsBot:          actorType == actorTypeService || actorType == actorTypeApplication,
			// Force a refresh on first use: the cached copy is only a seed.
			FetchedAt: time.Now().UTC().Add(-2 * time.Hour),
		}); err == nil {
			gtsIDToRemoteURI[gtsID] = uri
			rep.RemoteActorsImported++
		}
	}
	rRows.Close()

	fRows, err := src.QueryContext(ctx, `SELECT account_id, target_account_id, uri FROM follows`)
	if err != nil {
		return nil, fmt.Errorf("query gotosocial follows: %w", err)
	}
	defer fRows.Close()
	for fRows.Next() {
		var srcAcct, tgtAcct, uri string
		if err := fRows.Scan(&srcAcct, &tgtAcct, &uri); err != nil {
			return nil, err
		}
		if localID, ok := gtsIDToLocalID[tgtAcct]; ok {
			if remoteURI, ok := gtsIDToRemoteURI[srcAcct]; ok {
				if err := dst.UpsertFollow(ctx, &store.Follow{ID: uuid.NewString(), LocalActorID: localID, RemoteActorURI: remoteURI, Direction: "inbound", ActivityURI: uri, State: "accepted"}); err == nil {
					rep.FollowsImported++
				}
			}
		}
		if localID, ok := gtsIDToLocalID[srcAcct]; ok {
			if remoteURI, ok := gtsIDToRemoteURI[tgtAcct]; ok {
				if err := dst.UpsertFollow(ctx, &store.Follow{ID: uuid.NewString(), LocalActorID: localID, RemoteActorURI: remoteURI, Direction: "outbound", ActivityURI: uri, State: "accepted"}); err == nil {
					rep.FollowsImported++
				}
			}
		}
	}
	return rep, fRows.Err()
}

// gtsRSAKey mirrors the exported fields encoding/json writes for rsa.PrivateKey / rsa.PublicKey.
type gtsRSAKey struct {
	N      *big.Int   `json:"N"`
	E      int        `json:"E"`
	D      *big.Int   `json:"D"`
	Primes []*big.Int `json:"Primes"`
}

func convertPrivateKey(raw string) (privPEM, pubPEM string, err error) {
	if strings.TrimSpace(raw) == "" || raw == "null" {
		return "", "", errors.New("missing private key")
	}
	var k gtsRSAKey
	if err := json.Unmarshal([]byte(raw), &k); err != nil {
		return "", "", fmt.Errorf("decode private key json: %w", err)
	}
	if k.N == nil || k.D == nil || len(k.Primes) < 2 || k.E == 0 {
		return "", "", errors.New("incomplete private key")
	}
	priv := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: k.N, E: k.E}, D: k.D, Primes: k.Primes}
	if err := priv.Validate(); err != nil {
		return "", "", fmt.Errorf("invalid private key: %w", err)
	}
	priv.Precompute()
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})), nil
}

func convertPublicKey(raw string) (string, error) {
	var k gtsRSAKey
	if err := json.Unmarshal([]byte(raw), &k); err != nil {
		return "", err
	}
	if k.N == nil || k.E == 0 {
		return "", errors.New("incomplete public key")
	}
	der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: k.N, E: k.E})
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// parsePGArray parses Postgres text-array output like {a,b} or {"a","b"} (URIs contain no commas).
func parsePGArray(raw string) []string {
	raw = strings.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw[1:len(raw)-1], ",") {
		part = strings.Trim(strings.TrimSpace(part), `"`)
		if part != "" && part != "NULL" {
			out = append(out, part)
		}
	}
	return out
}
