package gotosocial

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

// Report summarizes the outcome of a GoToSocial -> AegisPub import.
type Report struct {
	LocalActorsImported  int `json:"local_actors_imported"`
	RetiredImported      int `json:"retired_handles_imported"`
	RemoteActorsImported int `json:"remote_actors_imported"`
	FollowsImported      int `json:"follows_imported"`
}

// Import reads local accounts (with exact RSA private/public keys), suspended/retired handles,
// remote actors, and follow relationships from a GoToSocial PostgreSQL database into AegisPub.
func Import(ctx context.Context, gtsDSN string, dst *store.Store, cfg *config.Config, sealer *crypto.Sealer, defaultSponsorID string) (*Report, error) {
	src, err := sql.Open("pgx", gtsDSN)
	if err != nil {
		return nil, fmt.Errorf("open gotosocial db: %w", err)
	}
	defer src.Close()
	if err := src.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("ping gotosocial db: %w", err)
	}
	return ImportFromDB(ctx, src, dst, cfg, sealer, defaultSponsorID)
}

// ImportFromDB runs the import against an already-opened *sql.DB (supports both Postgres and SQLite fixtures in tests).
func ImportFromDB(ctx context.Context, src *sql.DB, dst *store.Store, cfg *config.Config, sealer *crypto.Sealer, defaultSponsorID string) (*Report, error) {
	rep := &Report{}

	// Ensure default sponsor exists for imported bot/agent accounts.
	if defaultSponsorID == "" {
		defaultSponsorID = "sponsor-gotosocial-import"
	}
	if _, err := dst.GetSponsorByID(ctx, defaultSponsorID); err != nil {
		if err := dst.CreateSponsor(ctx, &store.Sponsor{
			ID:          defaultSponsorID,
			ExternalRef: "gotosocial-migration",
			DisplayName: "Migrated Instance Sponsor",
			Status:      "active",
			MaxAgents:   1000,
		}); err != nil {
			return nil, fmt.Errorf("create default sponsor: %w", err)
		}
	}

	// 1. Import local accounts (domain IS NULL OR domain = '')
	gtsIDToLocalID := map[string]string{}
	rows, err := src.QueryContext(ctx, `
		SELECT id, username, COALESCE(display_name, ''), COALESCE(note, ''),
		       COALESCE(bot, false), COALESCE(locked, false),
		       COALESCE(private_key, ''), COALESCE(public_key, ''), COALESCE(public_key_uri, ''),
		       suspended_at
		FROM accounts
		WHERE domain IS NULL OR domain = ''`)
	if err != nil {
		return nil, fmt.Errorf("query gotosocial local accounts: %w", err)
	}
	for rows.Next() {
		var gtsID, username, displayName, note, privPEM, pubPEM, pubKeyURI string
		var isBot, isLocked bool
		var suspendedAt sql.NullTime
		if err := rows.Scan(&gtsID, &username, &displayName, &note, &isBot, &isLocked, &privPEM, &pubPEM, &pubKeyURI, &suspendedAt); err != nil {
			rows.Close()
			return nil, err
		}
		handle := strings.ToLower(strings.TrimSpace(username))
		if handle == "" {
			continue
		}
		if suspendedAt.Valid {
			_ = dst.RetireHandle(ctx, &store.RetiredHandle{
				Handle:    handle,
				ActorURI:  cfg.ActorURI(handle),
				Reason:    "suspended_in_gotosocial",
				RetiredAt: suspendedAt.Time,
			})
			rep.RetiredImported++
			continue
		}
		if privPEM == "" || pubPEM == "" {
			continue
		}
		actorID := uuid.NewString()
		sealedPriv, err := sealer.Seal([]byte(privPEM), actorID)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("seal rsa key for %s: %w", handle, err)
		}
		kind := "human"
		sponsorID := ""
		if isBot {
			kind = "agent"
			sponsorID = defaultSponsorID
		}
		if displayName == "" {
			displayName = handle
		}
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
			Bio:                       note,
			RSAPrivateKeyEnc:          sealedPriv,
			RSAPublicKeyPEM:           pubPEM,
			PublicKeyURI:              pubKeyURI,
			Status:                    "active",
			ManuallyApprovesFollowers: isLocked,
			Governance:                store.DefaultAgentGovernance(),
		}
		if err := dst.CreateActor(ctx, actor); err == nil {
			gtsIDToLocalID[gtsID] = actorID
			rep.LocalActorsImported++
		}
	}
	rows.Close()

	// 2. Import remote accounts (domain IS NOT NULL AND domain != '')
	gtsIDToRemoteURI := map[string]string{}
	rRows, err := src.QueryContext(ctx, `
		SELECT id, username, domain, COALESCE(uri, ''), COALESCE(display_name, ''),
		       COALESCE(inbox_uri, ''), COALESCE(shared_inbox_uri, ''),
		       COALESCE(public_key_uri, ''), COALESCE(public_key, ''), COALESCE(bot, false)
		FROM accounts
		WHERE domain IS NOT NULL AND domain != ''`)
	if err == nil {
		for rRows.Next() {
			var gtsID, username, domain, uri, displayName, inboxURI, sharedInbox, pubKeyURI, pubPEM string
			var isBot bool
			if err := rRows.Scan(&gtsID, &username, &domain, &uri, &displayName, &inboxURI, &sharedInbox, &pubKeyURI, &pubPEM, &isBot); err != nil {
				break
			}
			if uri == "" || inboxURI == "" {
				continue
			}
			ra := &store.RemoteActor{
				URI:            uri,
				Handle:         fmt.Sprintf("@%s@%s", strings.ToLower(username), strings.ToLower(domain)),
				Domain:         strings.ToLower(domain),
				DisplayName:    displayName,
				InboxURI:       inboxURI,
				SharedInboxURI: sharedInbox,
				PublicKeyID:    pubKeyURI,
				PublicKeyPEM:   pubPEM,
				IsBot:          isBot,
				FetchedAt:      time.Now().UTC(),
			}
			if err := dst.UpsertRemoteActor(ctx, ra); err == nil {
				gtsIDToRemoteURI[gtsID] = uri
				rep.RemoteActorsImported++
			}
		}
		rRows.Close()
	}

	// 3. Import follows (remote -> local inbound, local -> remote outbound)
	fRows, err := src.QueryContext(ctx, `SELECT account_id, target_account_id, COALESCE(uri, '') FROM follows`)
	if err == nil {
		for fRows.Next() {
			var srcAcct, tgtAcct, uri string
			if err := fRows.Scan(&srcAcct, &tgtAcct, &uri); err != nil {
				break
			}
			if localID, ok := gtsIDToLocalID[tgtAcct]; ok {
				if remoteURI, ok2 := gtsIDToRemoteURI[srcAcct]; ok2 {
					if err := dst.UpsertFollow(ctx, &store.Follow{
						ID:             uuid.NewString(),
						LocalActorID:   localID,
						RemoteActorURI: remoteURI,
						Direction:      "inbound",
						ActivityURI:    uri,
						State:          "accepted",
					}); err == nil {
						rep.FollowsImported++
					}
				}
			}
			if localID, ok := gtsIDToLocalID[srcAcct]; ok {
				if remoteURI, ok2 := gtsIDToRemoteURI[tgtAcct]; ok2 {
					if err := dst.UpsertFollow(ctx, &store.Follow{
						ID:             uuid.NewString(),
						LocalActorID:   localID,
						RemoteActorURI: remoteURI,
						Direction:      "outbound",
						ActivityURI:    uri,
						State:          "accepted",
					}); err == nil {
						rep.FollowsImported++
					}
				}
			}
		}
		fRows.Close()
	}

	return rep, nil
}
