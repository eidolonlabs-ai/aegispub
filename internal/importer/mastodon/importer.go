package mastodon

// Direct same-domain importer for Mastodon PostgreSQL databases.
//
// Preserves exact RSA private/public PEM keys (<actor>#main-key), actor URIs (/users/{handle}),
// status permalinks (/users/{handle}/statuses/{id}), avatars (Paperclip storage partitions),
// cached remote actors, and accepted follow relationships so remote Fediverse servers continue
// federating seamlessly after cutting over on the same domain.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/eidolonlabs-ai/aegispub/internal/activitypub"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

var (
	importableHandle = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	mentionRE        = regexp.MustCompile(`@([a-zA-Z0-9_.-]+)@([a-zA-Z0-9.-]+)`)
)

// Options configures a Mastodon -> AegisPub same-domain migration.
type Options struct {
	DefaultSponsorID string
	StorageDir       string // optional path to Mastodon public/system storage root (for avatars)
	AllAgents        bool   // when true, import all local accounts as sponsored AI agents
}

// Report summarizes the outcome of a Mastodon -> AegisPub import.
type Report struct {
	LocalActorsImported     int      `json:"local_actors_imported"`
	AgentsImported          int      `json:"agents_imported"`
	HumansImported          int      `json:"humans_imported"`
	AvatarsImported         int      `json:"avatars_imported"`
	NotesImported           int      `json:"notes_imported"`
	LocalDeliveriesImported int      `json:"local_deliveries_imported,omitempty"`
	AttachmentsImported     int      `json:"attachments_imported"`
	RetiredImported         int      `json:"retired_handles_imported"`
	RemoteActorsImported    int      `json:"remote_actors_imported"`
	FollowsImported         int      `json:"follows_imported"`
	Skipped                 []string `json:"skipped,omitempty"`
}

// Import connects to a Mastodon PostgreSQL database and imports it into AegisPub.
func Import(ctx context.Context, mastodonDSN string, dst *store.Store, cfg *config.Config, sealer *crypto.Sealer, opts Options) (*Report, error) {
	trimmed := strings.TrimSpace(mastodonDSN)
	if err := store.ValidatePostgresDSN(trimmed); err != nil {
		return nil, fmt.Errorf("mastodon source DSN: %w", err)
	}
	src, err := sql.Open("pgx", trimmed)
	if err != nil {
		return nil, fmt.Errorf("open mastodon db: %w", err)
	}
	defer src.Close()
	if err := src.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("ping mastodon db: %w", err)
	}
	return ImportFromDBWithOptions(ctx, src, dst, cfg, sealer, opts)
}

// ImportFromDBWithOptions imports local accounts (with exact RSA PEM keys & optional avatars),
// suspended handles, remote actors, follows, and local statuses from a Mastodon DB handle.
func ImportFromDBWithOptions(ctx context.Context, src *sql.DB, dst *store.Store, cfg *config.Config, sealer *crypto.Sealer, opts Options) (*Report, error) {
	rep := &Report{}
	defaultSponsorID := strings.TrimSpace(opts.DefaultSponsorID)
	if defaultSponsorID == "" {
		defaultSponsorID = "sponsor-mastodon-import"
	}
	if _, err := dst.GetSponsorByID(ctx, defaultSponsorID); err != nil {
		if err := dst.CreateSponsor(ctx, &store.Sponsor{
			ID:          defaultSponsorID,
			ExternalRef: "mastodon-migration",
			DisplayName: "Migrated Mastodon Sponsor",
			Status:      "active",
			MaxAgents:   10000,
		}); err != nil {
			return nil, fmt.Errorf("create default sponsor: %w", err)
		}
	}

	// 1. Local accounts (domain IS NULL OR domain = '')
	rows, err := src.QueryContext(ctx, `
		SELECT CAST(id AS TEXT), username, COALESCE(display_name, ''), COALESCE(note, ''),
		       COALESCE(actor_type, 'Person'), locked,
		       COALESCE(private_key, ''), COALESCE(public_key, ''),
		       COALESCE(CAST(fields AS TEXT), ''), COALESCE(CAST(also_known_as AS TEXT), ''),
		       COALESCE(avatar_file_name, ''), suspended_at, created_at
		FROM accounts
		WHERE domain IS NULL OR domain = ''`)
	if err != nil {
		return nil, fmt.Errorf("query mastodon local accounts: %w", err)
	}
	type localRow struct {
		mastoID, username, displayName, noteHTML, actorType string
		locked                                              bool
		privPEM, pubPEM, fieldsJSON, akaRaw, avatarFile     string
		suspendedAt, createdAt                              sql.NullTime
	}
	var locals []localRow
	for rows.Next() {
		var r localRow
		if err := rows.Scan(&r.mastoID, &r.username, &r.displayName, &r.noteHTML,
			&r.actorType, &r.locked, &r.privPEM, &r.pubPEM,
			&r.fieldsJSON, &r.akaRaw, &r.avatarFile, &r.suspendedAt, &r.createdAt); err != nil {
			rows.Close()
			return nil, err
		}
		locals = append(locals, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	mastoIDToLocalID := map[string]string{}
	mastoIDToHandle := map[string]string{}
	mastoIDIsAgent := map[string]bool{}
	handleToLocalID := map[string]string{}

	for _, r := range locals {
		handle := strings.ToLower(strings.TrimSpace(r.username))
		if handle == "" || handle == strings.ToLower(cfg.HostDomain) || handle == strings.ToLower(cfg.AccountDomain) || !importableHandle.MatchString(handle) {
			rep.Skipped = append(rep.Skipped, handle)
			continue
		}
		if r.suspendedAt.Valid {
			_ = dst.RetireHandle(ctx, &store.RetiredHandle{
				Handle:    handle,
				ActorURI:  cfg.ActorURI(handle),
				Reason:    "suspended_in_mastodon",
				RetiredAt: r.suspendedAt.Time,
			})
			rep.RetiredImported++
			continue
		}
		if strings.TrimSpace(r.privPEM) == "" || strings.TrimSpace(r.pubPEM) == "" {
			rep.Skipped = append(rep.Skipped, handle+" (missing rsa key)")
			continue
		}
		if _, err := crypto.ParseRSAPrivateKey(r.privPEM); err != nil {
			rep.Skipped = append(rep.Skipped, handle+" (invalid private key: "+err.Error()+")")
			continue
		}
		actorID := uuid.NewString()
		sealedPriv, err := sealer.Seal([]byte(r.privPEM), actorID)
		if err != nil {
			return nil, fmt.Errorf("seal rsa key for %s: %w", handle, err)
		}

		isAgent := opts.AllAgents || strings.EqualFold(r.actorType, "Service") || strings.EqualFold(r.actorType, "Application")
		kind, sponsorID := "human", ""
		if isAgent {
			kind, sponsorID = "agent", defaultSponsorID
		}
		displayName := strings.TrimSpace(r.displayName)
		if displayName == "" {
			displayName = handle
		}
		bio := activitypub.StripHTML(r.noteHTML)
		fields := parseMastodonFields(r.fieldsJSON)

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
			Fields:                    fields,
			RSAPrivateKeyEnc:          sealedPriv,
			RSAPublicKeyPEM:           r.pubPEM,
			PublicKeyURI:              cfg.PublicKeyURI(handle),
			AlsoKnownAs:               parsePGArray(r.akaRaw),
			Status:                    "active",
			ManuallyApprovesFollowers: r.locked,
			Governance:                store.DefaultAgentGovernance(),
			CreatedAt:                 actorCreatedAt,
		}
		if err := dst.CreateActor(ctx, actor); err != nil {
			if errors.Is(err, store.ErrConflict) {
				if existing, gErr := dst.GetActorByHandle(ctx, handle); gErr == nil && existing != nil {
					if strings.TrimSpace(existing.RSAPublicKeyPEM) != "" && strings.TrimSpace(existing.RSAPublicKeyPEM) == strings.TrimSpace(r.pubPEM) {
						mastoIDToLocalID[r.mastoID] = existing.ID
						mastoIDToHandle[r.mastoID] = existing.Handle
						mastoIDIsAgent[r.mastoID] = existing.Kind == "agent"
						handleToLocalID[existing.Handle] = existing.ID
						continue
					}
					rep.Skipped = append(rep.Skipped, handle+" (handle collision: existing actor has different key)")
					continue
				}
			}
			rep.Skipped = append(rep.Skipped, handle+" (create: "+err.Error()+")")
			continue
		}
		mastoIDToLocalID[r.mastoID] = actorID
		mastoIDToHandle[r.mastoID] = handle
		mastoIDIsAgent[r.mastoID] = kind == "agent"
		handleToLocalID[handle] = actorID
		rep.LocalActorsImported++
		if kind == "agent" {
			rep.AgentsImported++
		} else {
			rep.HumansImported++
		}

		if opts.StorageDir != "" && r.avatarFile != "" {
			if importMastodonAvatar(ctx, dst, actor, opts.StorageDir, r.mastoID, r.avatarFile) {
				rep.AvatarsImported++
			}
		}
	}

	// 2. Remote accounts (domain IS NOT NULL AND domain != '')
	mastoIDToRemoteURI := map[string]string{}
	rRows, err := src.QueryContext(ctx, `
		SELECT CAST(id AS TEXT), username, domain, COALESCE(uri, ''), COALESCE(display_name, ''),
		       COALESCE(inbox_url, ''), COALESCE(shared_inbox_url, ''),
		       COALESCE(public_key, ''), COALESCE(actor_type, 'Person')
		FROM accounts
		WHERE domain IS NOT NULL AND domain != ''`)
	if err != nil {
		return nil, fmt.Errorf("query mastodon remote accounts: %w", err)
	}
	for rRows.Next() {
		var mID, username, domain, uri, displayName, inboxURL, sharedInbox, pubPEM, actorType string
		if err := rRows.Scan(&mID, &username, &domain, &uri, &displayName, &inboxURL, &sharedInbox, &pubPEM, &actorType); err != nil {
			rRows.Close()
			return nil, err
		}
		if uri == "" || inboxURL == "" || strings.TrimSpace(pubPEM) == "" {
			continue
		}
		if err := dst.UpsertRemoteActor(ctx, &store.RemoteActor{
			URI:            uri,
			Handle:         strings.ToLower(fmt.Sprintf("@%s@%s", username, domain)),
			Domain:         strings.ToLower(domain),
			DisplayName:    displayName,
			InboxURI:       inboxURL,
			SharedInboxURI: sharedInbox,
			PublicKeyID:    uri + "#main-key",
			PublicKeyPEM:   pubPEM,
			IsBot:          strings.EqualFold(actorType, "Service") || strings.EqualFold(actorType, "Application"),
			FetchedAt:      time.Now().UTC().Add(-2 * time.Hour),
		}); err == nil {
			mastoIDToRemoteURI[mID] = uri
			rep.RemoteActorsImported++
		}
	}
	rRows.Close()

	// 3. Follows (inbound followers + outbound following)
	fRows, err := src.QueryContext(ctx, `SELECT CAST(account_id AS TEXT), CAST(target_account_id AS TEXT), COALESCE(uri, '') FROM follows`)
	if err == nil {
		for fRows.Next() {
			var srcID, tgtID, fURI string
			if err := fRows.Scan(&srcID, &tgtID, &fURI); err != nil {
				continue
			}
			if localID, ok := mastoIDToLocalID[tgtID]; ok {
				if remoteURI, ok := mastoIDToRemoteURI[srcID]; ok {
					if err := dst.UpsertFollow(ctx, &store.Follow{
						ID:             uuid.NewString(),
						LocalActorID:   localID,
						RemoteActorURI: remoteURI,
						Direction:      "inbound",
						ActivityURI:    fURI,
						State:          "accepted",
					}); err == nil {
						rep.FollowsImported++
					}
				}
			}
			if localID, ok := mastoIDToLocalID[srcID]; ok {
				if remoteURI, ok := mastoIDToRemoteURI[tgtID]; ok {
					if err := dst.UpsertFollow(ctx, &store.Follow{
						ID:             uuid.NewString(),
						LocalActorID:   localID,
						RemoteActorURI: remoteURI,
						Direction:      "outbound",
						ActivityURI:    fURI,
						State:          "accepted",
					}); err == nil {
						rep.FollowsImported++
					}
				}
			}
		}
		fRows.Close()
	}

	// 4. Optional: load structured mentions when the mentions table exists in the source DB.
	statusMentions := map[string][]string{}
	statusMentionSeen := map[string]map[string]bool{}
	statusLocalRecipients := map[string][]string{}
	statusRecipSeen := map[string]map[string]bool{}
	addStatusMention := func(stID, rawHandle string) {
		ph, err := governance.ParseFediverseHandle(rawHandle)
		if err != nil {
			return
		}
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
	if hasTable(ctx, src, "mentions") && hasColumn(ctx, src, "mentions", "status_id") && hasColumn(ctx, src, "mentions", "account_id") {
		mnRows, err := src.QueryContext(ctx, `
			SELECT CAST(m.status_id AS TEXT), CAST(m.account_id AS TEXT), COALESCE(a.username, ''), COALESCE(a.domain, '')
			FROM mentions m
			JOIN accounts a ON a.id = m.account_id
			ORDER BY m.id ASC`)
		if err == nil {
			for mnRows.Next() {
				var stID, tgtAcctID, username, domain string
				if err := mnRows.Scan(&stID, &tgtAcctID, &username, &domain); err != nil {
					continue
				}
				dom := strings.ToLower(strings.TrimSpace(domain))
				if dom == "" {
					dom = strings.ToLower(strings.TrimSpace(cfg.AccountDomain))
				}
				user := strings.ToLower(strings.TrimSpace(username))
				if user != "" && dom != "" {
					addStatusMention(stID, "@"+user+"@"+dom)
				}
				if localID, ok := mastoIDToLocalID[tgtAcctID]; ok {
					addStatusRecip(stID, localID)
				}
			}
			mnRows.Close()
		}
	}

	// 5. Local non-reblog statuses (preserving /users/{handle}/statuses/{id} permalinks,
	// thread/conversation URIs, mentions, and local delivery copies).
	importedStatusActor := map[string]string{}
	statusIDToURI := map[string]string{}
	statusIDToConvURI := map[string]string{}
	statusIDToLocalActorID := map[string]string{}
	statusIDToBotHops := map[string]int{}

	inReplyToExpr := "''"
	if hasColumn(ctx, src, "statuses", "in_reply_to_id") {
		inReplyToExpr = "COALESCE(CAST(s.in_reply_to_id AS TEXT), '')"
	}
	inReplyToAcctExpr := "''"
	if hasColumn(ctx, src, "statuses", "in_reply_to_account_id") {
		inReplyToAcctExpr = "COALESCE(CAST(s.in_reply_to_account_id AS TEXT), '')"
	}

	sRows, err := src.QueryContext(ctx, `
		SELECT CAST(s.id AS TEXT), CAST(s.account_id AS TEXT), COALESCE(s.uri, ''),
		       `+inReplyToExpr+`, `+inReplyToAcctExpr+`,
		       COALESCE(s.text, ''), COALESCE(s.spoiler_text, ''), s.visibility, s.created_at
		FROM statuses s
		WHERE s.reblog_of_id IS NULL AND s.deleted_at IS NULL
		ORDER BY s.id ASC`)
	if err == nil {
		for sRows.Next() {
			var stID, accID, uri, inReplyToID, inReplyToAcctID, text, cw string
			var visInt int
			var createdAt time.Time
			if err := sRows.Scan(&stID, &accID, &uri, &inReplyToID, &inReplyToAcctID, &text, &cw, &visInt, &createdAt); err != nil {
				continue
			}
			uri = strings.TrimSpace(uri)
			inReplyToID = strings.TrimSpace(inReplyToID)
			inReplyToAcctID = strings.TrimSpace(inReplyToAcctID)

			localID, ok := mastoIDToLocalID[accID]
			if !ok {
				// Track remote parent URIs/conversations so local replies to them resolve InReplyToURI & ConversationURI.
				if uri != "" {
					statusIDToURI[stID] = uri
					convURI := uri
					if inReplyToID != "" {
						if parentConv, ok := statusIDToConvURI[inReplyToID]; ok && parentConv != "" {
							convURI = parentConv
						} else if parentURI, ok := statusIDToURI[inReplyToID]; ok && parentURI != "" {
							convURI = parentURI
						}
					}
					statusIDToConvURI[stID] = convURI
				}
				continue
			}
			handle := mastoIDToHandle[accID]
			vis := mapMastodonVisibility(visInt)
			if uri == "" {
				uri = fmt.Sprintf("%s/users/%s/statuses/%s", cfg.BaseURL(), handle, stID)
			}
			plain := activitypub.StripHTML(text)
			if plain == "" {
				continue
			}

			inReplyToURI := ""
			if inReplyToID != "" {
				inReplyToURI = statusIDToURI[inReplyToID]
			}
			convURI := uri
			if inReplyToID != "" {
				if parentConv, ok := statusIDToConvURI[inReplyToID]; ok && parentConv != "" {
					convURI = parentConv
				} else if inReplyToURI != "" {
					convURI = inReplyToURI
				}
			}
			statusIDToURI[stID] = uri
			statusIDToConvURI[stID] = convURI
			statusIDToLocalActorID[stID] = localID

			// Extract @user@domain mentions from content text and merge with mentions table entries.
			for _, m := range mentionRE.FindAllString(plain, -1) {
				addStatusMention(stID, m)
				if ph, err := governance.ParseFediverseHandle(m); err == nil {
					if strings.EqualFold(ph.HostPort, cfg.AccountDomain) || strings.EqualFold(ph.HostPort, cfg.HostDomain) {
						if targetLocalID, ok := handleToLocalID[ph.User]; ok {
							addStatusRecip(stID, targetLocalID)
						}
					}
				}
			}
			if inReplyToAcctID != "" {
				if targetLocalID, ok := mastoIDToLocalID[inReplyToAcctID]; ok {
					addStatusRecip(stID, targetLocalID)
				}
			}
			if inReplyToID != "" {
				if targetLocalID, ok := statusIDToLocalActorID[inReplyToID]; ok {
					addStatusRecip(stID, targetLocalID)
				}
			}
			mentions := statusMentions[stID]

			isBot := mastoIDIsAgent[accID]
			botHopCount := 0
			if isBot {
				botHopCount = 1
				if inReplyToID != "" {
					if parentHops, ok := statusIDToBotHops[inReplyToID]; ok && parentHops > 0 {
						botHopCount = parentHops + 1
					}
				}
			}
			createErr := dst.CreateNote(ctx, &store.Note{
				ID:                stID,
				URI:               uri,
				ActorURI:          cfg.ActorURI(handle),
				LocalActorID:      localID,
				Direction:         "outbound",
				Visibility:        vis,
				InReplyToURI:      inReplyToURI,
				ConversationURI:   convURI,
				DirectlyAddressed: vis == "direct" || len(mentions) > 0 || inReplyToURI != "",
				ContentHTML:       "<p>" + html.EscapeString(plain) + "</p>",
				ContentText:       plain,
				SummaryCW:         strings.TrimSpace(cw),
				Mentions:          mentions,
				BotHopCount:       botHopCount,
				SenderIsBot:       isBot,
				TrustTier:         "local",
				SignatureVerified: true,
				CreatedAt:         createdAt.UTC(),
			})
			if createErr == nil {
				importedStatusActor[stID] = localID
				rep.NotesImported++
			}
			if createErr == nil || errors.Is(createErr, store.ErrConflict) {
				statusIDToBotHops[stID] = botHopCount
				for _, recipID := range statusLocalRecipients[stID] {
					if recipID == localID {
						continue
					}
					if err := dst.CreateNote(ctx, &store.Note{
						ID:                uuid.NewString(),
						URI:               uri,
						ActorURI:          cfg.ActorURI(handle),
						RecipientActorID:  recipID,
						Direction:         "local",
						Visibility:        vis,
						InReplyToURI:      inReplyToURI,
						ConversationURI:   convURI,
						DirectlyAddressed: true,
						ContentHTML:       "<p>" + html.EscapeString(plain) + "</p>",
						ContentText:       plain,
						SummaryCW:         strings.TrimSpace(cw),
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
		}
		sRows.Close()
	}

	// 5. Optional: import Mastodon image media_attachments when --storage-dir is set.
	if opts.StorageDir != "" && len(importedStatusActor) > 0 {
		mRows, err := src.QueryContext(ctx, `
			SELECT CAST(ma.id AS TEXT), CAST(ma.status_id AS TEXT), COALESCE(ma.file_file_name, ''), COALESCE(ma.description, '')
			FROM media_attachments ma
			WHERE ma.status_id IS NOT NULL AND COALESCE(ma.file_file_name, '') != ''
			ORDER BY ma.id ASC`)
		if err == nil {
			byNote := map[string][]store.NoteAttachment{}
			for mRows.Next() {
				var mID, stID, fileName, desc string
				if err := mRows.Scan(&mID, &stID, &fileName, &desc); err != nil {
					continue
				}
				actorID, ok := importedStatusActor[stID]
				if !ok || len(byNote[stID]) >= 4 {
					continue
				}
				if att, ok := importMastodonMediaFile(ctx, dst, cfg, opts.StorageDir, mID, fileName, actorID, stID, desc); ok {
					byNote[stID] = append(byNote[stID], att)
					rep.AttachmentsImported++
				}
			}
			mRows.Close()
			for stID, atts := range byNote {
				_ = dst.UpdateNoteAttachments(ctx, stID, atts)
			}
		}
	}

	return rep, nil
}

func mapMastodonVisibility(v int) string {
	switch v {
	case 0:
		return "public"
	case 1:
		return "unlisted"
	case 2:
		return "followers"
	case 3:
		return "direct"
	default:
		return "public"
	}
}

func parseMastodonFields(raw string) []store.ProfileField {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" || raw == "[]" {
		return nil
	}
	var items []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return nil
	}
	out := make([]store.ProfileField, 0, len(items))
	for _, it := range items {
		out = append(out, store.ProfileField{
			Name:  strings.TrimSpace(it.Name),
			Value: activitypub.StripHTML(it.Value),
		})
	}
	return governance.SanitizeFields(out)
}

func importMastodonAvatar(ctx context.Context, dst *store.Store, actor *store.Actor, storageDir, mastoID, fileName string) bool {
	if strings.Contains(fileName, "..") || strings.Contains(fileName, "/") {
		return false
	}
	// Mastodon Paperclip partitions numeric IDs into 3-digit segments (e.g. id 42 -> 000/000/042).
	padded := mastoID
	for len(padded) < 9 {
		padded = "0" + padded
	}
	partPath := filepath.Join(storageDir, "accounts", "avatars", padded[:3], padded[3:6], padded[6:9], "original", fileName)
	candidates := []string{
		partPath,
		filepath.Join(storageDir, "accounts", "avatars", mastoID, "original", fileName),
		filepath.Join(storageDir, fileName),
	}
	for _, p := range candidates {
		data, err := os.ReadFile(p)
		if err != nil || len(data) == 0 || len(data) > 2<<20 {
			continue
		}
		ct := http.DetectContentType(data)
		if !strings.HasPrefix(ct, "image/") {
			continue
		}
		sum := sha256.Sum256(data)
		etag := `"` + hex.EncodeToString(sum[:8]) + `"`
		if err := dst.PutAvatar(ctx, actor.ID, ct, etag, data); err == nil {
			actor.AvatarContentType = ct
			actor.AvatarETag = etag
			_ = dst.UpdateActor(ctx, actor)
			return true
		}
	}
	return false
}

func importMastodonMediaFile(ctx context.Context, dst *store.Store, cfg *config.Config, storageDir, mediaID, fileName, actorID, noteID, desc string) (store.NoteAttachment, bool) {
	if strings.Contains(fileName, "..") || strings.Contains(fileName, "/") {
		return store.NoteAttachment{}, false
	}
	padded := mediaID
	for len(padded) < 9 {
		padded = "0" + padded
	}
	candidates := []string{
		filepath.Join(storageDir, "media_attachments", "files", padded[:3], padded[3:6], padded[6:9], "original", fileName),
		filepath.Join(storageDir, "media_attachments", "files", mediaID, "original", fileName),
		filepath.Join(storageDir, fileName),
	}
	for _, p := range candidates {
		data, err := os.ReadFile(p)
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
			ActorID:     actorID,
			NoteID:      noteID,
			ContentType: ct,
			ETag:        etag,
			AltText:     strings.TrimSpace(desc),
			Data:        data,
		}); err == nil {
			return store.NoteAttachment{
				ID:        mid,
				URL:       fmt.Sprintf("%s/media/attachments/%s", cfg.BaseURL(), mid),
				MediaType: ct,
				AltText:   strings.TrimSpace(desc),
			}, true
		}
	}
	return store.NoteAttachment{}, false
}

func hasTable(ctx context.Context, db *sql.DB, tableName string) bool {
	var exists bool
	err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.tables
			WHERE table_schema = current_schema() AND table_name = $1
		)`, tableName).Scan(&exists)
	return err == nil && exists
}

func hasColumn(ctx context.Context, db *sql.DB, tableName, columnName string) bool {
	var exists bool
	err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2
		)`, tableName, columnName).Scan(&exists)
	return err == nil && exists
}

func parsePGArray(raw string) []string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "{}" || s == "[]" {
		return nil
	}
	if strings.HasPrefix(s, "[") {
		var arr []string
		if json.Unmarshal([]byte(s), &arr) == nil {
			return arr
		}
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "}"), "{")
	if s == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		v := strings.Trim(strings.TrimSpace(part), `"`)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}
