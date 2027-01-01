package gotosocial

// PostgreSQL database importer (based on observed PostgreSQL table schema):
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
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/microcosm-cc/bluemonday"

	"github.com/eidolonlabs-ai/aegispub/internal/activitypub"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

const (
	actorTypeApplication = 1
	actorTypeService     = 5
)

var (
	importableHandle = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

// Report summarizes the outcome of a GoToSocial -> AegisPub import.
type Report struct {
	LocalActorsImported     int      `json:"local_actors_imported"`
	AgentsImported          int      `json:"agents_imported"`
	HumansImported          int      `json:"humans_imported"`
	AvatarsImported         int      `json:"avatars_imported"`
	NotesImported           int      `json:"notes_imported"`
	LocalDeliveriesImported int      `json:"local_deliveries_imported,omitempty"`
	InboundNotesImported    int      `json:"inbound_notes_imported"`
	AttachmentsImported     int      `json:"attachments_imported"`
	RetiredImported         int      `json:"retired_handles_imported"`
	RemoteActorsImported    int      `json:"remote_actors_imported"`
	FollowsImported         int      `json:"follows_imported"`
	FollowRequestsImported  int      `json:"follow_requests_imported,omitempty"`
	AccountBlocksImported   int      `json:"account_blocks_imported,omitempty"`
	AccountBlocksFailed     int      `json:"account_blocks_failed,omitempty"`
	DomainBlocksImported    int      `json:"domain_blocks_imported,omitempty"`
	DomainBlocksFailed      int      `json:"domain_blocks_failed,omitempty"`
	BlockImportErrors       []string `json:"block_import_errors,omitempty"`
	Skipped                 []string `json:"skipped,omitempty"`
}

// Options configures optional GoToSocial migration features (such as local avatar storage).
type Options struct {
	DefaultSponsorID string
	StorageDir       string // optional path to GoToSocial's local storage root (for avatar images)
}

// Import connects to a GoToSocial PostgreSQL database and imports it into AegisPub.
func Import(ctx context.Context, gtsDSN string, dst *store.Store, cfg *config.Config, sealer *crypto.Sealer, opts Options) (*Report, error) {
	trimmed := strings.TrimSpace(gtsDSN)
	if err := store.ValidatePostgresDSN(trimmed); err != nil {
		return nil, fmt.Errorf("gotosocial source DSN: %w", err)
	}
	src, err := sql.Open("pgx", trimmed)
	if err != nil {
		return nil, fmt.Errorf("open gotosocial db: %w", err)
	}
	defer src.Close()
	if err := src.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("ping gotosocial db: %w", err)
	}
	return ImportFromDBWithOptions(ctx, src, dst, cfg, sealer, opts)
}

// ImportFromDB imports with default options (used by tests).
func ImportFromDB(ctx context.Context, src *sql.DB, dst *store.Store, cfg *config.Config, sealer *crypto.Sealer, defaultSponsorID string) (*Report, error) {
	return ImportFromDBWithOptions(ctx, src, dst, cfg, sealer, Options{DefaultSponsorID: defaultSponsorID})
}

// ImportFromDBWithOptions imports local accounts (with exact RSA keys & optional avatars), suspended handles,
// local statuses, remote actors, and follows.
func ImportFromDBWithOptions(ctx context.Context, src *sql.DB, dst *store.Store, cfg *config.Config, sealer *crypto.Sealer, opts Options) (*Report, error) {
	rep := &Report{}
	defaultSponsorID := opts.DefaultSponsorID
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
	gtsIDToLocalURI := map[string]string{}
	gtsIDIsAgent := map[string]bool{}
	rows, err := src.QueryContext(ctx, `
		SELECT id, username, COALESCE(display_name, ''), COALESCE(note, ''), COALESCE(note_raw, ''),
		       actor_type, locked,
		       COALESCE(CAST(private_key AS TEXT), ''), CAST(public_key AS TEXT), public_key_uri,
		       COALESCE(CAST(also_known_as_uris AS TEXT), ''), COALESCE(moved_to_uri, ''),
		       suspended_at, created_at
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
		suspendedAt, createdAt                          sql.NullTime
	}
	var locals []localRow
	for rows.Next() {
		var r localRow
		if err := rows.Scan(&r.gtsID, &r.username, &r.displayName, &r.noteHTML, &r.noteRaw,
			&r.actorType, &r.locked, &r.privJSON, &r.pubJSON, &r.pubKeyURI,
			&r.akaRaw, &r.movedTo, &r.suspendedAt, &r.createdAt); err != nil {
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
		// Skip the instance actor (username == host domain, e.g. "agents.example.com")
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
			bio = activitypub.StripHTML(r.noteHTML)
		}
		pubKeyURI := r.pubKeyURI
		if pubKeyURI == "" {
			pubKeyURI = cfg.PublicKeyURI(handle)
		}
		var actorCreatedAt time.Time
		if r.createdAt.Valid {
			actorCreatedAt = r.createdAt.Time.UTC()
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
			CreatedAt:                 actorCreatedAt,
		}
		if err := dst.CreateActor(ctx, actor); err != nil {
			if errors.Is(err, store.ErrConflict) {
				if existing, gErr := dst.GetActorByHandle(ctx, handle); gErr == nil && existing != nil {
					if strings.TrimSpace(existing.RSAPublicKeyPEM) != "" && strings.TrimSpace(existing.RSAPublicKeyPEM) == strings.TrimSpace(pubPEM) {
						gtsIDToLocalID[r.gtsID] = existing.ID
						gtsIDToLocalURI[r.gtsID] = cfg.ActorURI(existing.Handle)
						gtsIDIsAgent[r.gtsID] = existing.Kind == "agent"
						continue
					}
					rep.Skipped = append(rep.Skipped, handle+" (handle collision: existing actor has different key)")
					continue
				}
			}
			rep.Skipped = append(rep.Skipped, handle+" (create: "+err.Error()+")")
			continue
		}
		gtsIDToLocalID[r.gtsID] = actorID
		gtsIDToLocalURI[r.gtsID] = cfg.ActorURI(handle)
		gtsIDIsAgent[r.gtsID] = kind == "agent"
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

	inboundFollows := map[string]bool{}
	outboundFollows := map[string]bool{}
	fRows, err := src.QueryContext(ctx, `SELECT account_id, target_account_id, uri, created_at, updated_at FROM follows`)
	if err != nil {
		return nil, fmt.Errorf("query gotosocial follows: %w", err)
	}
	defer fRows.Close()
	for fRows.Next() {
		var srcAcct, tgtAcct, uri string
		var fCreated, fUpdated sql.NullTime
		if err := fRows.Scan(&srcAcct, &tgtAcct, &uri, &fCreated, &fUpdated); err != nil {
			return nil, err
		}
		var createdAt, updatedAt time.Time
		if fCreated.Valid {
			createdAt = fCreated.Time.UTC()
		}
		if fUpdated.Valid {
			updatedAt = fUpdated.Time.UTC()
		}
		srcURI := gtsIDToRemoteURI[srcAcct]
		if srcURI == "" {
			srcURI = gtsIDToLocalURI[srcAcct]
		}
		tgtURI := gtsIDToRemoteURI[tgtAcct]
		if tgtURI == "" {
			tgtURI = gtsIDToLocalURI[tgtAcct]
		}
		if localID, ok := gtsIDToLocalID[tgtAcct]; ok && srcURI != "" {
			if err := dst.UpsertFollow(ctx, &store.Follow{
				ID:             uuid.NewString(),
				LocalActorID:   localID,
				RemoteActorURI: srcURI,
				Direction:      "inbound",
				ActivityURI:    uri,
				State:          "accepted",
				CreatedAt:      createdAt,
				UpdatedAt:      updatedAt,
			}); err == nil {
				inboundFollows[localID+"\x00"+srcURI] = true
				rep.FollowsImported++
			}
		}
		if localID, ok := gtsIDToLocalID[srcAcct]; ok && tgtURI != "" {
			if err := dst.UpsertFollow(ctx, &store.Follow{
				ID:             uuid.NewString(),
				LocalActorID:   localID,
				RemoteActorURI: tgtURI,
				Direction:      "outbound",
				ActivityURI:    uri,
				State:          "accepted",
				CreatedAt:      createdAt,
				UpdatedAt:      updatedAt,
			}); err == nil {
				outboundFollows[localID+"\x00"+tgtURI] = true
				rep.FollowsImported++
			}
		}
	}
	if err := fRows.Err(); err != nil {
		return rep, err
	}

	// 3b. Import pending follow_requests (for locked accounts or unaccepted outbound follows),
	// domain_blocks, and remote account blocks when present in the GoToSocial schema.
	if hasTable(ctx, src, "follow_requests") {
		frRows, err := src.QueryContext(ctx, `SELECT account_id, target_account_id, uri, created_at, updated_at FROM follow_requests`)
		if err != nil {
			return rep, fmt.Errorf("query gotosocial follow_requests: %w", err)
		}
		for frRows.Next() {
			var srcAcct, tgtAcct, uri string
			var frCreated, frUpdated sql.NullTime
			if err := frRows.Scan(&srcAcct, &tgtAcct, &uri, &frCreated, &frUpdated); err != nil {
				frRows.Close()
				return rep, err
			}
			var createdAt, updatedAt time.Time
			if frCreated.Valid {
				createdAt = frCreated.Time.UTC()
			}
			if frUpdated.Valid {
				updatedAt = frUpdated.Time.UTC()
			}
			srcURI := gtsIDToRemoteURI[srcAcct]
			if srcURI == "" {
				srcURI = gtsIDToLocalURI[srcAcct]
			}
			tgtURI := gtsIDToRemoteURI[tgtAcct]
			if tgtURI == "" {
				tgtURI = gtsIDToLocalURI[tgtAcct]
			}
			if localID, ok := gtsIDToLocalID[tgtAcct]; ok && srcURI != "" && !inboundFollows[localID+"\x00"+srcURI] {
				if _, err := dst.GetFollow(ctx, localID, srcURI, "inbound"); errors.Is(err, store.ErrNotFound) {
					if err := dst.UpsertFollow(ctx, &store.Follow{
						ID:             uuid.NewString(),
						LocalActorID:   localID,
						RemoteActorURI: srcURI,
						Direction:      "inbound",
						ActivityURI:    uri,
						State:          "pending",
						CreatedAt:      createdAt,
						UpdatedAt:      updatedAt,
					}); err == nil {
						rep.FollowRequestsImported++
					}
				}
			}
			if localID, ok := gtsIDToLocalID[srcAcct]; ok && tgtURI != "" && !outboundFollows[localID+"\x00"+tgtURI] {
				if _, err := dst.GetFollow(ctx, localID, tgtURI, "outbound"); errors.Is(err, store.ErrNotFound) {
					if err := dst.UpsertFollow(ctx, &store.Follow{
						ID:             uuid.NewString(),
						LocalActorID:   localID,
						RemoteActorURI: tgtURI,
						Direction:      "outbound",
						ActivityURI:    uri,
						State:          "pending",
						CreatedAt:      createdAt,
						UpdatedAt:      updatedAt,
					}); err == nil {
						rep.FollowRequestsImported++
					}
				}
			}
		}
		frRows.Close()
		if err := frRows.Err(); err != nil {
			return rep, err
		}
	}

	if hasTable(ctx, src, "domain_blocks") {
		dbRows, err := src.QueryContext(ctx, `SELECT domain, COALESCE(public_comment, ''), COALESCE(private_comment, ''), created_at FROM domain_blocks`)
		if err != nil {
			return rep, fmt.Errorf("query gotosocial domain_blocks: %w", err)
		}
		seenDomains := map[string]bool{}
		for dbRows.Next() {
			var domain, pubComment, privComment string
			var dbCreated sql.NullTime
			if err := dbRows.Scan(&domain, &pubComment, &privComment, &dbCreated); err != nil {
				dbRows.Close()
				return rep, err
			}
			cleanDomain := strings.ToLower(strings.TrimSpace(domain))
			if cleanDomain == "" || seenDomains[cleanDomain] {
				continue
			}
			reason := strings.TrimSpace(pubComment)
			if reason == "" {
				reason = strings.TrimSpace(privComment)
			}
			if reason == "" {
				reason = "imported_from_gotosocial"
			}
			var createdAt time.Time
			if dbCreated.Valid {
				createdAt = dbCreated.Time.UTC()
			}
			if err := dst.UpsertDomainPolicy(ctx, &store.DomainPolicy{
				Domain:    cleanDomain,
				Action:    "block",
				Reason:    reason,
				CreatedAt: createdAt,
			}); err != nil {
				rep.DomainBlocksFailed++
				rep.BlockImportErrors = append(rep.BlockImportErrors, fmt.Sprintf("domain %s: %v", cleanDomain, err))
			} else {
				seenDomains[cleanDomain] = true
				rep.DomainBlocksImported++
			}
		}
		dbRows.Close()
		if err := dbRows.Err(); err != nil {
			return rep, err
		}
	}

	if hasTable(ctx, src, "blocks") {
		bRows, err := src.QueryContext(ctx, `
			SELECT b.account_id, COALESCE(a.uri, ''), COALESCE(a.username, ''), COALESCE(a.domain, '')
			FROM blocks b
			JOIN accounts a ON a.id = b.target_account_id
			WHERE a.domain IS NOT NULL AND a.domain != ''
			ORDER BY b.created_at ASC`)
		if err != nil {
			return rep, fmt.Errorf("query gotosocial blocks: %w", err)
		}
		perActorBlocks := map[string][]string{}
		perActorSeen := map[string]map[string]bool{}
		var actorOrder []string
		for bRows.Next() {
			var srcAcctID, uri, username, domain string
			if err := bRows.Scan(&srcAcctID, &uri, &username, &domain); err != nil {
				bRows.Close()
				return rep, err
			}
			localID, ok := gtsIDToLocalID[srcAcctID]
			if !ok {
				continue
			}
			cleanUser := strings.ToLower(strings.TrimSpace(username))
			cleanDom := strings.ToLower(strings.TrimSpace(domain))
			if cleanUser == "" || cleanDom == "" {
				continue
			}
			canon := "@" + cleanUser + "@" + cleanDom
			if ph, pErr := governance.ParseFediverseHandle(canon); pErr == nil {
				canon = ph.Canonical()
			}
			seen := perActorSeen[localID]
			if seen == nil {
				seen = map[string]bool{}
				perActorSeen[localID] = seen
				actorOrder = append(actorOrder, localID)
			}
			if seen[canon] {
				continue
			}
			seen[canon] = true
			perActorBlocks[localID] = append(perActorBlocks[localID], canon)
		}
		bRows.Close()
		if err := bRows.Err(); err != nil {
			return rep, err
		}
		for _, localID := range actorOrder {
			handles := perActorBlocks[localID]
			actor, err := dst.GetActorByID(ctx, localID)
			if err != nil {
				rep.AccountBlocksFailed += len(handles)
				rep.BlockImportErrors = append(rep.BlockImportErrors, fmt.Sprintf("actor %s: %v", localID, err))
				continue
			}
			existing := map[string]bool{}
			for _, h := range actor.Governance.BlockedHandles {
				norm := strings.ToLower(strings.TrimSpace(h))
				if ph, pErr := governance.ParseFediverseHandle(norm); pErr == nil {
					norm = ph.Canonical()
				}
				if norm != "" {
					existing[norm] = true
				}
			}
			added := 0
			for _, h := range handles {
				if !existing[h] {
					existing[h] = true
					actor.Governance.BlockedHandles = append(actor.Governance.BlockedHandles, h)
					added++
				}
			}
			if added > 0 {
				if err := dst.UpdateActor(ctx, actor); err != nil {
					rep.AccountBlocksFailed += added
					rep.BlockImportErrors = append(rep.BlockImportErrors, fmt.Sprintf("actor %s (%s): %v", actor.Handle, localID, err))
				} else {
					rep.AccountBlocksImported += added
				}
			}
		}
	}

	// 4. Import avatars from local GoToSocial storage if --storage-dir was provided.
	if opts.StorageDir != "" {
		avRows, err := src.QueryContext(ctx, `
			SELECT a.id, COALESCE(m.file_path, ''), COALESCE(m.file_content_type, '')
			FROM accounts a
			JOIN media_attachments m ON m.id = a.avatar_media_attachment_id
			WHERE (a.domain IS NULL OR a.domain = '') AND a.avatar_media_attachment_id IS NOT NULL`)
		if err == nil {
			storageRoot := filepath.Clean(opts.StorageDir)
			for avRows.Next() {
				var gtsID, relPath, ct string
				if err := avRows.Scan(&gtsID, &relPath, &ct); err != nil {
					break
				}
				localID, ok := gtsIDToLocalID[gtsID]
				if !ok || relPath == "" {
					continue
				}
				fullPath := filepath.Clean(filepath.Join(storageRoot, relPath))
				if !strings.HasPrefix(fullPath, storageRoot+string(os.PathSeparator)) {
					continue
				}
				data, err := os.ReadFile(fullPath)
				if err != nil || len(data) == 0 || len(data) > 5<<20 {
					continue
				}
				if ct != "image/png" && ct != "image/jpeg" && ct != "image/webp" {
					ct = http.DetectContentType(data)
				}
				sum := sha256.Sum256(data)
				etag := `"` + hex.EncodeToString(sum[:8]) + `"`
				if err := dst.PutAvatar(ctx, localID, ct, etag, data); err == nil {
					if actor, err := dst.GetActorByID(ctx, localID); err == nil {
						actor.AvatarContentType = ct
						actor.AvatarETag = etag
						if err := dst.UpdateActor(ctx, actor); err == nil {
							rep.AvatarsImported++
						}
					}
				}
			}
			avRows.Close()
		}
	}

	// 5. Load structured mentions and local reply parent links so both local outbound notes
	// and targeted remote inbound notes carry canonical @user@domain mentions and thread context.
	statusMentions := map[string][]string{}
	statusMentionSeen := map[string]map[string]bool{}
	statusLocalRecipients := map[string][]string{}
	statusRecipSeen := map[string]map[string]bool{}
	addStatusRecip := func(stID, localID string) {
		if stID == "" || localID == "" {
			return
		}
		seen := statusRecipSeen[stID]
		if seen == nil {
			seen = map[string]bool{}
			statusRecipSeen[stID] = seen
		}
		if !seen[localID] {
			seen[localID] = true
			statusLocalRecipients[stID] = append(statusLocalRecipients[stID], localID)
		}
	}
	mnRows, err := src.QueryContext(ctx, `
		SELECT m.status_id, m.target_account_id, COALESCE(a.username, ''), COALESCE(a.domain, '')
		FROM mentions m
		JOIN accounts a ON a.id = m.target_account_id
		ORDER BY m.created_at ASC, m.id ASC`)
	if err != nil {
		return rep, fmt.Errorf("query gotosocial mentions: %w", err)
	}
	for mnRows.Next() {
		var stID, tgtAcctID, username, domain string
		if err := mnRows.Scan(&stID, &tgtAcctID, &username, &domain); err != nil {
			mnRows.Close()
			return rep, fmt.Errorf("scan gotosocial mention: %w", err)
		}
		dom := strings.ToLower(strings.TrimSpace(domain))
		if dom == "" {
			dom = strings.ToLower(strings.TrimSpace(cfg.AccountDomain))
		}
		user := strings.ToLower(strings.TrimSpace(username))
		if user != "" && dom != "" {
			if ph, pErr := governance.ParseFediverseHandle("@" + user + "@" + dom); pErr == nil {
				canon := ph.Canonical()
				seen := statusMentionSeen[stID]
				if seen == nil {
					seen = map[string]bool{}
					statusMentionSeen[stID] = seen
				}
				if !seen[canon] && len(statusMentions[stID]) < 64 {
					seen[canon] = true
					statusMentions[stID] = append(statusMentions[stID], canon)
				}
			}
		}
		if localID, ok := gtsIDToLocalID[tgtAcctID]; ok {
			addStatusRecip(stID, localID)
		}
	}
	mnRows.Close()
	if err := mnRows.Err(); err != nil {
		return rep, fmt.Errorf("iterate gotosocial mentions: %w", err)
	}

	// Pre-index remote parent URIs replied to by active local accounts so unmentioned remote root posts
	// that a local actor replied to are also imported for full thread continuity.
	repliedByLocals := map[string][]string{}
	repliedBySeen := map[string]map[string]bool{}
	repRows, err := src.QueryContext(ctx, `
		SELECT DISTINCT s.in_reply_to_uri, s.account_id
		FROM statuses s
		JOIN accounts a ON a.id = s.account_id
		WHERE (a.domain IS NULL OR a.domain = '')
		  AND (s.boost_of_id IS NULL OR s.boost_of_id = '')
		  AND s.in_reply_to_uri IS NOT NULL AND s.in_reply_to_uri != ''`)
	if err != nil {
		return rep, fmt.Errorf("query gotosocial local reply targets: %w", err)
	}
	for repRows.Next() {
		var parentURI, gtsAcctID string
		if err := repRows.Scan(&parentURI, &gtsAcctID); err != nil {
			repRows.Close()
			return rep, err
		}
		localID, ok := gtsIDToLocalID[gtsAcctID]
		if !ok || parentURI == "" {
			continue
		}
		seen := repliedBySeen[parentURI]
		if seen == nil {
			seen = map[string]bool{}
			repliedBySeen[parentURI] = seen
		}
		if !seen[localID] {
			seen[localID] = true
			repliedByLocals[parentURI] = append(repliedByLocals[parentURI], localID)
		}
	}
	repRows.Close()
	if err := repRows.Err(); err != nil {
		return rep, err
	}

	// 6. Import statuses in chronological order:
	//   - Local non-boost statuses -> direction = "outbound"
	//   - Remote non-boost statuses targeting at least one active local actor -> direction = "inbound"
	//     (preserving federated thread parents/replies and exact cross-actor bot_hop_count without emitting webhooks).
	sanitizer := bluemonday.UGCPolicy()
	gtsStatusToNote := map[string]struct{ noteID, actorID string }{}
	uriToLocalActorID := map[string]string{}
	uriToBotHops := map[string]int{}
	uriToConversationURI := map[string]string{}
	sRows, err := src.QueryContext(ctx, `
		SELECT s.id, s.account_id, s.uri, COALESCE(s.account_uri, ''), COALESCE(s.in_reply_to_uri, ''),
		       COALESCE(s.in_reply_to_account_id, ''),
		       COALESCE(s.content, ''), COALESCE(s.text, ''), COALESCE(s.content_warning, ''),
		       s.visibility, s.created_at, COALESCE(a.domain, ''), a.actor_type
		FROM statuses s
		JOIN accounts a ON a.id = s.account_id
		WHERE (s.boost_of_id IS NULL OR s.boost_of_id = '')
		ORDER BY s.created_at ASC, s.id ASC`)
	if err != nil {
		return rep, fmt.Errorf("query gotosocial statuses: %w", err)
	}
	defer sRows.Close()
	for sRows.Next() {
		var gtsStatusID, gtsAcctID, uri, acctURI, inReplyTo, inReplyToAcctID, contentHTML, textRaw, cw, domain string
		var visInt, actorType int
		var createdAt time.Time
		if err := sRows.Scan(&gtsStatusID, &gtsAcctID, &uri, &acctURI, &inReplyTo, &inReplyToAcctID, &contentHTML, &textRaw, &cw, &visInt, &createdAt, &domain, &actorType); err != nil {
			return rep, fmt.Errorf("scan gotosocial status: %w", err)
		}
		uri = strings.TrimSpace(uri)
		if uri == "" {
			continue
		}
		inReplyTo = strings.TrimSpace(inReplyTo)
		vis := mapGTSVisibility(visInt)
		mentions := statusMentions[gtsStatusID]

		convURI := uri
		if inReplyTo != "" {
			if parentConv, ok := uriToConversationURI[inReplyTo]; ok && parentConv != "" {
				convURI = parentConv
			} else {
				convURI = inReplyTo
			}
		}
		uriToConversationURI[uri] = convURI

		if strings.TrimSpace(domain) == "" {
			localID, ok := gtsIDToLocalID[gtsAcctID]
			if !ok {
				continue
			}
			if acctURI == "" {
				acctURI = gtsIDToLocalURI[gtsAcctID]
			}
			cleanHTML := sanitizer.Sanitize(contentHTML)
			plain := strings.TrimSpace(textRaw)
			if plain == "" {
				plain = activitypub.StripHTML(cleanHTML)
			}
			if plain == "" {
				continue
			}
			if inReplyToAcctID != "" {
				if id, ok := gtsIDToLocalID[inReplyToAcctID]; ok {
					addStatusRecip(gtsStatusID, id)
				}
			}
			isBot := gtsIDIsAgent[gtsAcctID]
			botHopCount := 0
			if isBot {
				botHopCount = 1
				if inReplyTo != "" {
					if parentHops, ok := uriToBotHops[inReplyTo]; ok && parentHops > 0 {
						botHopCount = parentHops + 1
					}
				}
			}
			noteID := uuid.NewString()
			createErr := dst.CreateNote(ctx, &store.Note{
				ID:                noteID,
				URI:               uri,
				ActorURI:          acctURI,
				LocalActorID:      localID,
				Direction:         "outbound",
				Visibility:        vis,
				InReplyToURI:      inReplyTo,
				ConversationURI:   convURI,
				DirectlyAddressed: vis == "direct" || len(mentions) > 0 || inReplyTo != "",
				ContentHTML:       cleanHTML,
				ContentText:       plain,
				SummaryCW:         cw,
				Mentions:          mentions,
				BotHopCount:       botHopCount,
				SenderIsBot:       isBot,
				TrustTier:         "local",
				SignatureVerified: true,
				CreatedAt:         createdAt.UTC(),
			})
			if createErr == nil {
				gtsStatusToNote[gtsStatusID] = struct{ noteID, actorID string }{noteID, localID}
				rep.NotesImported++
			}
			if createErr == nil || errors.Is(createErr, store.ErrConflict) {
				uriToLocalActorID[uri] = localID
				uriToBotHops[uri] = botHopCount
				for _, recipID := range statusLocalRecipients[gtsStatusID] {
					if recipID == localID {
						continue
					}
					if err := dst.CreateNote(ctx, &store.Note{
						ID:                uuid.NewString(),
						URI:               uri,
						ActorURI:          acctURI,
						RecipientActorID:  recipID,
						Direction:         "local",
						Visibility:        vis,
						InReplyToURI:      inReplyTo,
						ConversationURI:   convURI,
						DirectlyAddressed: true,
						ContentHTML:       cleanHTML,
						ContentText:       plain,
						SummaryCW:         cw,
						Mentions:          mentions,
						BotHopCount:       botHopCount,
						SenderIsBot:       isBot,
						TrustTier:         "local",
						SignatureVerified: true,
						CreatedAt:         createdAt.UTC(),
					}); err == nil {
						rep.LocalDeliveriesImported++
					}
				}
			}
			continue
		}

		// Remote status: import only when addressed/linked to at least one active local actor.
		remoteURI := gtsIDToRemoteURI[gtsAcctID]
		if remoteURI == "" {
			remoteURI = strings.TrimSpace(acctURI)
		}
		if remoteURI == "" {
			continue
		}
		var recipients []string
		recipSeen := map[string]bool{}
		addressedRecip := map[string]bool{}
		addRecip := func(id string, addressed bool) {
			if id == "" {
				return
			}
			if addressed {
				addressedRecip[id] = true
			}
			if !recipSeen[id] {
				recipSeen[id] = true
				recipients = append(recipients, id)
			}
		}
		for _, id := range statusLocalRecipients[gtsStatusID] {
			addRecip(id, true)
		}
		if inReplyToAcctID != "" {
			if id, ok := gtsIDToLocalID[inReplyToAcctID]; ok {
				addRecip(id, true)
			}
		}
		if inReplyTo != "" {
			if id, ok := uriToLocalActorID[inReplyTo]; ok {
				addRecip(id, true)
			}
		}
		for _, id := range repliedByLocals[uri] {
			addRecip(id, false)
		}
		if len(recipients) == 0 {
			continue
		}

		cleanHTML := sanitizer.Sanitize(contentHTML)
		plain := strings.TrimSpace(textRaw)
		if plain == "" {
			plain = activitypub.StripHTML(cleanHTML)
		}
		if plain == "" {
			continue
		}
		isBot := actorType == actorTypeService || actorType == actorTypeApplication
		botHopCount := 0
		if isBot {
			botHopCount = 1
			if inReplyTo != "" {
				if parentHops, ok := uriToBotHops[inReplyTo]; ok && parentHops > 0 {
					botHopCount = parentHops + 1
				}
			}
		}
		importedAny := false
		for _, recipID := range recipients {
			trustTier := computeImportedTrustTier(recipID, remoteURI, inboundFollows, outboundFollows)
			if err := dst.CreateNote(ctx, &store.Note{
				ID:                uuid.NewString(),
				URI:               uri,
				ActorURI:          remoteURI,
				RecipientActorID:  recipID,
				Direction:         "inbound",
				Visibility:        vis,
				InReplyToURI:      inReplyTo,
				ConversationURI:   convURI,
				DirectlyAddressed: vis == "direct" || addressedRecip[recipID],
				ContentHTML:       cleanHTML,
				ContentText:       plain,
				SummaryCW:         cw,
				Mentions:          mentions,
				BotHopCount:       botHopCount,
				SenderIsBot:       isBot,
				TrustTier:         trustTier,
				SignatureVerified: true,
				CreatedAt:         createdAt.UTC(),
			}); err == nil {
				importedAny = true
				rep.InboundNotesImported++
			}
		}
		if importedAny {
			uriToBotHops[uri] = botHopCount
		}
	}
	if err := sRows.Err(); err != nil {
		return rep, fmt.Errorf("iterate gotosocial statuses: %w", err)
	}

	// 6. Optional: import image attachments for imported local statuses when --storage-dir is set.
	if opts.StorageDir != "" && len(gtsStatusToNote) > 0 {
		mRows, err := src.QueryContext(ctx, `
			SELECT status_id, COALESCE(file_path, ''), COALESCE(description, '')
			FROM media_attachments
			WHERE status_id IS NOT NULL AND status_id != '' AND COALESCE(file_path, '') != ''
			ORDER BY created_at ASC, id ASC`)
		if err == nil {
			storageRoot := filepath.Clean(opts.StorageDir)
			byNote := map[string][]store.NoteAttachment{}
			for mRows.Next() {
				var stID, relPath, desc string
				if err := mRows.Scan(&stID, &relPath, &desc); err != nil {
					break
				}
				target, ok := gtsStatusToNote[stID]
				if !ok || len(byNote[target.noteID]) >= 4 {
					continue
				}
				fullPath := filepath.Clean(filepath.Join(storageRoot, strings.TrimPrefix(relPath, "/")))
				if !strings.HasPrefix(fullPath, storageRoot+string(os.PathSeparator)) {
					continue
				}
				data, err := os.ReadFile(fullPath)
				if err != nil || len(data) == 0 || len(data) > 5<<20 {
					continue
				}
				ct := http.DetectContentType(data)
				switch ct {
				case "image/png", "image/jpeg", "image/webp", "image/gif":
				default:
					continue
				}
				sum := sha256.Sum256(data)
				etag := `"` + hex.EncodeToString(sum[:8]) + `"`
				mid := uuid.NewString()
				if err := dst.CreateMediaAttachment(ctx, &store.MediaAttachment{
					ID:          mid,
					ActorID:     target.actorID,
					NoteID:      target.noteID,
					ContentType: ct,
					ETag:        etag,
					AltText:     strings.TrimSpace(desc),
					Data:        data,
				}); err == nil {
					byNote[target.noteID] = append(byNote[target.noteID], store.NoteAttachment{
						ID:        mid,
						URL:       fmt.Sprintf("%s/media/attachments/%s", cfg.BaseURL(), mid),
						MediaType: ct,
						AltText:   strings.TrimSpace(desc),
					})
					rep.AttachmentsImported++
				}
			}
			mRows.Close()
			for nid, atts := range byNote {
				_ = dst.UpdateNoteAttachments(ctx, nid, atts)
			}
		}
	}

	return rep, nil
}

func computeImportedTrustTier(localActorID, remoteURI string, inboundFollows, outboundFollows map[string]bool) string {
	key := localActorID + "\x00" + remoteURI
	inb := inboundFollows[key]
	outb := outboundFollows[key]
	if inb && outb {
		return "mutual"
	}
	if inb {
		return "follower"
	}
	return "stranger"
}

func mapGTSVisibility(v int) string {
	switch v {
	case 2:
		return "public"
	case 3:
		return "unlisted"
	case 4, 5:
		return "followers"
	case 6:
		return "direct"
	default:
		return "unlisted"
	}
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

func hasTable(ctx context.Context, db *sql.DB, tableName string) bool {
	var exists bool
	err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.tables
			WHERE table_schema = 'public' AND table_name = $1
		)`, tableName).Scan(&exists)
	return err == nil && exists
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
