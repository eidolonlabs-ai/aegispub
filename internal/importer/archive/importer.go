package archive

// Universal ActivityPub Archive importer supporting standard ActivityPub data exports.
//
// Accepts either an extracted directory, a .zip archive, or a .tar.gz / .tgz archive containing:
//   - actor.json (profile metadata, original actor URI for alsoKnownAs / Account Move, avatar path)
//   - outbox.json (OrderedCollection of Create(Note) or Note items)
//   - avatar.{png,jpg,jpeg,webp,gif} (or the relative path referenced by actor.json icon.url)
//   - following_accounts.csv / following.json (optional list of @user@domain accounts to follow)

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/microcosm-cc/bluemonday"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

const (
	maxJSONBytes   = 64 << 20 // 64 MiB max for outbox.json
	maxAvatarBytes = 2 << 20  // 2 MiB max for avatar image
	maxMediaBytes  = 5 << 20  // 5 MiB max per post image attachment
	publicColl     = "https://www.w3.org/ns/activitystreams#Public"
)

var (
	tagRE       = regexp.MustCompile(`<[^>]+>`)
	blockTagRE  = regexp.MustCompile(`(?i)</?(?:p|div|br|li|blockquote|h[1-6])\b[^>]*>`)
	multiSpace  = regexp.MustCompile(`[ \t\r\n]+`)
	inlineURLRE = regexp.MustCompile(`https?://[^\s"'<>]+`)
	mentionRE   = regexp.MustCompile(`(?:^|[^a-zA-Z0-9_./@-])(@[a-zA-Z0-9_.-]+@[a-zA-Z0-9.:-]+)`)
)

// Options configures an ActivityPub archive import.
type Options struct {
	Path          string // directory, .zip, or .tar.gz/.tgz archive
	Handle        string // target local handle (defaults to actor.json preferredUsername)
	Kind          string // "agent" (default) or "human"
	SponsorID     string // required when Kind == "agent" (defaults to sponsor-archive-import)
	IncludeDirect bool   // include direct/DM posts from outbox.json (default false)
	MaxNotes      int    // optional cap on imported notes (0 = all)
}

// Report summarizes the outcome of an ActivityPub archive import.
type Report struct {
	Handle              string   `json:"handle"`
	ActorID             string   `json:"actor_id"`
	Kind                string   `json:"kind"`
	CreatedNewActor     bool     `json:"created_new_actor"`
	OldActorURI         string   `json:"old_actor_uri,omitempty"`
	AlsoKnownAs         []string `json:"also_known_as,omitempty"`
	AvatarImported      bool     `json:"avatar_imported"`
	NotesImported       int      `json:"notes_imported"`
	AttachmentsImported int      `json:"attachments_imported"`
	NotesSkipped        int      `json:"notes_skipped"`
	FollowingHandles    []string `json:"following_handles,omitempty"`
	MoveHint            string   `json:"move_hint,omitempty"`
}

type archiveReader interface {
	ReadFile(rel string, maxBytes int64) ([]byte, error)
	Close() error
}

// Import reads a standard ActivityPub export (directory, .zip, or .tar.gz) and imports it into AegisPub.
func Import(ctx context.Context, dst *store.Store, cfg *config.Config, sealer *crypto.Sealer, opts Options) (*Report, error) {
	if strings.TrimSpace(opts.Path) == "" {
		return nil, errors.New("archive path is required")
	}
	ar, err := openArchive(opts.Path)
	if err != nil {
		return nil, err
	}
	defer ar.Close()

	rawActor, err := ar.ReadFile("actor.json", 4<<20)
	if err != nil {
		return nil, fmt.Errorf("read actor.json: %w", err)
	}
	var actorDoc map[string]any
	if err := json.Unmarshal(rawActor, &actorDoc); err != nil {
		return nil, fmt.Errorf("parse actor.json: %w", err)
	}

	rawHandle := strings.TrimSpace(opts.Handle)
	if rawHandle == "" {
		rawHandle, _ = actorDoc["preferredUsername"].(string)
	}
	handle, err := governance.ValidateHandle(rawHandle)
	if err != nil {
		return nil, fmt.Errorf("invalid target handle: %w", err)
	}

	kind := strings.ToLower(strings.TrimSpace(opts.Kind))
	if kind == "" {
		kind = "agent"
	}
	if kind != "agent" && kind != "human" {
		return nil, fmt.Errorf("invalid kind %q (want agent|human)", kind)
	}

	sponsorID := strings.TrimSpace(opts.SponsorID)
	if kind == "agent" {
		if sponsorID == "" {
			sponsorID = "sponsor-archive-import"
		}
		if _, err := dst.GetSponsorByID(ctx, sponsorID); err != nil {
			if err := dst.CreateSponsor(ctx, &store.Sponsor{
				ID:          sponsorID,
				ExternalRef: "archive-migration",
				DisplayName: "Migrated Archive Sponsor",
				Status:      "active",
				MaxAgents:   10000,
			}); err != nil {
				return nil, fmt.Errorf("create sponsor: %w", err)
			}
		}
	}

	oldURI, _ := actorDoc["id"].(string)
	oldURI = strings.TrimSpace(oldURI)
	displayName, _ := actorDoc["name"].(string)
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = handle
	}
	summaryHTML, _ := actorDoc["summary"].(string)
	bio := stripHTML(summaryHTML)
	locked, _ := actorDoc["manuallyApprovesFollowers"].(bool)
	fields := parseProfileFields(actorDoc["attachment"])

	rep := &Report{
		Handle:      handle,
		Kind:        kind,
		OldActorURI: oldURI,
	}

	// Provision new actor or update existing actor idempotently.
	actor, err := dst.GetActorByHandle(ctx, handle)
	if err != nil {
		privPEM, pubPEM, err := crypto.GenerateRSAKeypair()
		if err != nil {
			return nil, fmt.Errorf("generate rsa keypair: %w", err)
		}
		actorID := uuid.NewString()
		sealedPriv, err := sealer.Seal([]byte(privPEM), actorID)
		if err != nil {
			return nil, fmt.Errorf("seal rsa key: %w", err)
		}
		var aka []string
		if oldURI != "" {
			aka = []string{oldURI}
		}
		actor = &store.Actor{
			ID:                        actorID,
			Handle:                    handle,
			Kind:                      kind,
			SponsorID:                 sponsorID,
			SponsorVisibility:         "private",
			DisplayName:               displayName,
			Bio:                       bio,
			Fields:                    fields,
			RSAPrivateKeyEnc:          sealedPriv,
			RSAPublicKeyPEM:           pubPEM,
			PublicKeyURI:              cfg.PublicKeyURI(handle),
			AlsoKnownAs:               aka,
			Status:                    "active",
			ManuallyApprovesFollowers: locked,
			Governance:                store.DefaultAgentGovernance(),
		}
		if err := dst.CreateActor(ctx, actor); err != nil {
			return nil, fmt.Errorf("create actor %s: %w", handle, err)
		}
		rep.CreatedNewActor = true
	} else {
		actor.DisplayName = displayName
		if bio != "" {
			actor.Bio = bio
		}
		if len(fields) > 0 {
			actor.Fields = fields
		}
		if oldURI != "" && !containsString(actor.AlsoKnownAs, oldURI) {
			actor.AlsoKnownAs = append(actor.AlsoKnownAs, oldURI)
		}
		if err := dst.UpdateActor(ctx, actor); err != nil {
			return nil, fmt.Errorf("update actor %s: %w", handle, err)
		}
	}
	rep.ActorID = actor.ID
	rep.AlsoKnownAs = actor.AlsoKnownAs

	// Import avatar image if present in actor.json icon.url or common top-level filenames.
	avatarCandidates := []string{}
	if icon, ok := actorDoc["icon"].(map[string]any); ok {
		if u, _ := icon["url"].(string); u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			avatarCandidates = append(avatarCandidates, strings.TrimPrefix(u, "/"))
		}
	}
	avatarCandidates = append(avatarCandidates, "avatar.png", "avatar.jpg", "avatar.jpeg", "avatar.webp", "avatar.gif")
	for _, cand := range avatarCandidates {
		data, err := ar.ReadFile(cand, maxAvatarBytes)
		if err != nil || len(data) == 0 {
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
			rep.AvatarImported = true
			break
		}
	}

	// Import outbox.json posts (if present).
	htmlSanitizer := bluemonday.UGCPolicy()
	if rawOutbox, err := ar.ReadFile("outbox.json", maxJSONBytes); err == nil && len(rawOutbox) > 0 {
		var outboxDoc map[string]any
		if err := json.Unmarshal(rawOutbox, &outboxDoc); err == nil {
			items := orderArchiveItems(extractItems(outboxDoc))
			origIDToNewURI := map[string]string{}
			origIDToConvURI := map[string]string{}
			origIDToBotHops := map[string]int{}
			for _, rawItem := range items {
				if opts.MaxNotes > 0 && rep.NotesImported >= opts.MaxNotes {
					break
				}
				m, ok := rawItem.(map[string]any)
				if !ok {
					continue
				}
				noteObj := unwrapNoteObject(m)
				if noteObj == nil {
					rep.NotesSkipped++
					continue
				}
				rawHTML, _ := noteObj["content"].(string)
				contentHTML := htmlSanitizer.Sanitize(rawHTML)
				contentText := stripHTML(contentHTML)
				if contentText == "" {
					rep.NotesSkipped++
					continue
				}
				vis := inferVisibility(m, noteObj, oldURI)
				if vis == "direct" && !opts.IncludeDirect {
					rep.NotesSkipped++
					continue
				}
				origID, _ := noteObj["id"].(string)
				origID = strings.TrimSpace(origID)
				noteID := uuid.NewString()
				if origID != "" {
					noteID = uuid.NewSHA1(uuid.NameSpaceURL, []byte(actor.ID+"\x00"+origID)).String()
				}
				noteURI := cfg.NoteURI(actor.Handle, noteID)
				if origID != "" {
					var existing *store.Note
					if n, err := dst.GetNoteByURI(ctx, noteURI); err == nil && n != nil {
						existing = n
					} else if origID != noteURI {
						if n, err := dst.GetNoteByURI(ctx, origID); err == nil && n != nil {
							existing = n
						}
					}
					if existing != nil {
						origIDToNewURI[origID] = existing.URI
						if existing.ConversationURI != "" {
							origIDToConvURI[origID] = existing.ConversationURI
							origIDToConvURI[existing.URI] = existing.ConversationURI
						}
						origIDToBotHops[origID] = existing.BotHopCount
						origIDToBotHops[existing.URI] = existing.BotHopCount
						rep.NotesSkipped++
						continue
					}
				}
				createdAt := time.Now().UTC()
				if pub, _ := noteObj["published"].(string); strings.TrimSpace(pub) != "" {
					if t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(pub)); err == nil {
						createdAt = t.UTC()
					}
				}
				summaryCW, _ := noteObj["summary"].(string)
				rawInReplyTo := extractURIString(noteObj["inReplyTo"])
				inReplyTo := rawInReplyTo
				if rawInReplyTo != "" {
					if mappedURI, ok := origIDToNewURI[rawInReplyTo]; ok && mappedURI != "" {
						inReplyTo = mappedURI
					}
				}
				mentions := extractNoteMentions(contentText, noteObj["tag"])

				convURI, _ := noteObj["context"].(string)
				convURI = strings.TrimSpace(convURI)
				if convURI == "" {
					convURI, _ = noteObj["conversation"].(string)
					convURI = strings.TrimSpace(convURI)
				}
				if convURI != "" {
					if origID != "" && convURI == origID {
						convURI = noteURI
					} else if mapped, ok := origIDToNewURI[convURI]; ok && mapped != "" {
						convURI = mapped
					}
				} else {
					if inReplyTo != "" {
						if parentConv, ok := origIDToConvURI[inReplyTo]; ok && parentConv != "" {
							convURI = parentConv
						} else if parentConv, ok := origIDToConvURI[rawInReplyTo]; ok && parentConv != "" {
							convURI = parentConv
						} else {
							convURI = inReplyTo
						}
					} else {
						convURI = noteURI
					}
				}

				botHopCount := 0
				if actor.Kind == "agent" {
					botHopCount = 1
					if inReplyTo != "" {
						if parentHops, ok := origIDToBotHops[inReplyTo]; ok && parentHops > 0 {
							botHopCount = parentHops + 1
						} else if parentHops, ok := origIDToBotHops[rawInReplyTo]; ok && parentHops > 0 {
							botHopCount = parentHops + 1
						}
					}
				}

				atts := importArchiveAttachments(ctx, dst, cfg, ar, actor.ID, noteID, noteObj["attachment"])
				if err := dst.CreateNote(ctx, &store.Note{
					ID:                noteID,
					URI:               noteURI,
					ActorURI:          cfg.ActorURI(actor.Handle),
					LocalActorID:      actor.ID,
					Direction:         "outbound",
					Visibility:        vis,
					InReplyToURI:      inReplyTo,
					ConversationURI:   convURI,
					DirectlyAddressed: vis == "direct" || len(mentions) > 0 || inReplyTo != "",
					ContentHTML:       contentHTML,
					ContentText:       contentText,
					SummaryCW:         strings.TrimSpace(summaryCW),
					Mentions:          mentions,
					Attachments:       atts,
					BotHopCount:       botHopCount,
					SenderIsBot:       actor.Kind == "agent",
					TrustTier:         "local",
					SignatureVerified: true,
					CreatedAt:         createdAt.UTC(),
				}); err != nil {
					rep.NotesSkipped++
					continue
				}
				if origID != "" {
					origIDToNewURI[origID] = noteURI
					origIDToConvURI[origID] = convURI
					origIDToBotHops[origID] = botHopCount
				}
				origIDToConvURI[noteURI] = convURI
				origIDToBotHops[noteURI] = botHopCount
				rep.NotesImported++
				rep.AttachmentsImported += len(atts)
			}
		}
	}

	// Parse following_accounts.csv or following.json for optional follow migration.
	rep.FollowingHandles = parseFollowing(ar)

	if oldURI != "" {
		rep.MoveHint = fmt.Sprintf(
			"alsoKnownAs now includes %s. On your old Fediverse server, open Settings -> Move to a different account and target %s to transfer followers cleanly.",
			oldURI, cfg.FullHandle(actor.Handle),
		)
	}
	return rep, nil
}

func importArchiveAttachments(ctx context.Context, dst *store.Store, cfg *config.Config, ar archiveReader, actorID, noteID string, raw any) []store.NoteAttachment {
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	var out []store.NoteAttachment
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		u, _ := m["url"].(string)
		u = strings.TrimSpace(strings.TrimPrefix(u, "/"))
		if u == "" || strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			continue
		}
		data, err := ar.ReadFile(u, maxMediaBytes+1)
		if err != nil || len(data) == 0 || len(data) > maxMediaBytes {
			continue
		}
		ct := http.DetectContentType(data)
		switch ct {
		case "image/png", "image/jpeg", "image/webp", "image/gif":
		default:
			continue
		}
		alt, _ := m["name"].(string)
		if alt == "" {
			alt, _ = m["summary"].(string)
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
			AltText:     strings.TrimSpace(alt),
			Data:        data,
		}); err != nil {
			continue
		}
		out = append(out, store.NoteAttachment{
			ID:        mid,
			URL:       fmt.Sprintf("%s/media/attachments/%s", cfg.BaseURL(), mid),
			MediaType: ct,
			AltText:   strings.TrimSpace(alt),
		})
		if len(out) == 4 {
			break
		}
	}
	return out
}

func unwrapNoteObject(item map[string]any) map[string]any {
	typ, _ := item["type"].(string)
	switch typ {
	case "Create":
		if obj, ok := item["object"].(map[string]any); ok {
			if ot, _ := obj["type"].(string); ot == "" || ot == "Note" || ot == "Article" {
				return obj
			}
		}
	case "Note", "Article":
		return item
	}
	return nil
}

func extractItems(doc map[string]any) []any {
	if arr, ok := doc["orderedItems"].([]any); ok {
		return arr
	}
	if arr, ok := doc["items"].([]any); ok {
		return arr
	}
	return nil
}

func inferVisibility(activity, obj map[string]any, oldActorURI string) string {
	to := append(strSlice(activity["to"]), strSlice(obj["to"])...)
	cc := append(strSlice(activity["cc"]), strSlice(obj["cc"])...)
	for _, u := range to {
		if u == publicColl || u == "as:Public" || u == "Public" {
			return "public"
		}
	}
	for _, u := range cc {
		if u == publicColl || u == "as:Public" || u == "Public" {
			return "unlisted"
		}
	}
	followersSuffix := "/followers"
	for _, u := range append(to, cc...) {
		if strings.HasSuffix(u, followersSuffix) || (oldActorURI != "" && u == oldActorURI+"/followers") {
			return "followers"
		}
	}
	return "direct"
}

func strSlice(v any) []string {
	switch x := v.(type) {
	case string:
		if x != "" {
			return []string{x}
		}
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func parseProfileFields(v any) []store.ProfileField {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	raw := make([]store.ProfileField, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if t, _ := m["type"].(string); t != "" && t != "PropertyValue" {
			continue
		}
		name, _ := m["name"].(string)
		val, _ := m["value"].(string)
		raw = append(raw, store.ProfileField{Name: strings.TrimSpace(name), Value: stripHTML(val)})
	}
	return governance.SanitizeFields(raw)
}

func parseFollowing(ar archiveReader) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" || strings.EqualFold(h, "Account address") {
			return
		}
		if !strings.HasPrefix(h, "@") {
			h = "@" + h
		}
		low := strings.ToLower(h)
		if !seen[low] && strings.Count(low, "@") == 2 {
			seen[low] = true
			out = append(out, low)
		}
	}
	if raw, err := ar.ReadFile("following_accounts.csv", 4<<20); err == nil {
		r := csv.NewReader(strings.NewReader(string(raw)))
		for {
			rec, err := r.Read()
			if err != nil {
				break
			}
			if len(rec) > 0 {
				add(rec[0])
			}
		}
	}
	return out
}

func stripHTML(s string) string {
	if s == "" {
		return ""
	}
	s = blockTagRE.ReplaceAllString(s, " ")
	s = tagRE.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	return strings.TrimSpace(multiSpace.ReplaceAllString(s, " "))
}

func extractNoteMentions(contentText string, rawTag any) []string {
	seen := map[string]bool{}
	var out []string
	addCanon := func(raw string) {
		if len(out) >= 64 {
			return
		}
		clean := trimTrailingMentionPunct(raw)
		if clean == "" {
			return
		}
		ph, err := governance.ParseFediverseHandle(clean)
		if err != nil {
			return
		}
		canon := ph.Canonical()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}

	for _, tm := range collectTagMaps(rawTag) {
		typ, _ := tm["type"].(string)
		if !strings.EqualFold(strings.TrimSpace(typ), "Mention") {
			continue
		}
		name, _ := tm["name"].(string)
		cleanName := trimTrailingMentionPunct(name)
		if cleanName != "" {
			if ph, err := governance.ParseFediverseHandle(cleanName); err == nil {
				addCanon(ph.Canonical())
				continue
			}
			bare := strings.TrimPrefix(cleanName, "@")
			if bare != "" && !strings.Contains(bare, "@") {
				if href, _ := tm["href"].(string); strings.TrimSpace(href) != "" {
					if u, err := url.Parse(strings.TrimSpace(href)); err == nil && u.Host != "" {
						addCanon("@" + bare + "@" + u.Host)
						continue
					}
				}
			}
		}
	}

	cleanedText := inlineURLRE.ReplaceAllString(contentText, " ")
	for _, sm := range mentionRE.FindAllStringSubmatch(cleanedText, -1) {
		if len(sm) >= 2 {
			addCanon(sm[1])
		}
	}
	return out
}

func trimTrailingMentionPunct(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), ".,;:!?)]}>\"'")
}

func collectTagMaps(v any) []map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return []map[string]any{x}
	case []any:
		out := make([]map[string]any, 0, len(x))
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func extractURIString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		if id, _ := x["id"].(string); id != "" {
			return strings.TrimSpace(id)
		}
	}
	return ""
}

func parseItemPublished(rawItem any) (time.Time, bool) {
	m, ok := rawItem.(map[string]any)
	if !ok {
		return time.Time{}, false
	}
	if noteObj := unwrapNoteObject(m); noteObj != nil {
		if pub, _ := noteObj["published"].(string); strings.TrimSpace(pub) != "" {
			if t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(pub)); err == nil {
				return t.UTC(), true
			}
		}
	}
	if pub, _ := m["published"].(string); strings.TrimSpace(pub) != "" {
		if t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(pub)); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// orderArchiveItems sorts archive items chronologically (oldest first by published timestamp,
// preserving relative order on ties) and ensures in-archive parents precede replies even when
// timestamps tie or suffer clock skew.
func orderArchiveItems(items []any) []any {
	if len(items) <= 1 {
		return items
	}
	sorted := make([]any, len(items))
	copy(sorted, items)
	sort.SliceStable(sorted, func(i, j int) bool {
		ti, okI := parseItemPublished(sorted[i])
		tj, okJ := parseItemPublished(sorted[j])
		if okI != okJ {
			return okI
		}
		if !okI {
			return false
		}
		return ti.Before(tj)
	})

	idxByOrigID := make(map[string]int, len(sorted))
	inReplyTos := make([]string, len(sorted))
	for idx, rawItem := range sorted {
		m, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		noteObj := unwrapNoteObject(m)
		if noteObj == nil {
			continue
		}
		if origID, _ := noteObj["id"].(string); strings.TrimSpace(origID) != "" {
			origID = strings.TrimSpace(origID)
			if _, exists := idxByOrigID[origID]; !exists {
				idxByOrigID[origID] = idx
			}
		}
		inReplyTos[idx] = extractURIString(noteObj["inReplyTo"])
	}

	out := make([]any, 0, len(sorted))
	state := make([]uint8, len(sorted)) // 0=unvisited, 1=visiting, 2=visited
	var visit func(int)
	visit = func(idx int) {
		if state[idx] != 0 {
			return
		}
		state[idx] = 1
		if parentID := inReplyTos[idx]; parentID != "" {
			if pIdx, ok := idxByOrigID[parentID]; ok && state[pIdx] == 0 {
				visit(pIdx)
			}
		}
		state[idx] = 2
		out = append(out, sorted[idx])
	}
	for idx := range sorted {
		visit(idx)
	}
	return out
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// --- Archive readers (directory, .zip, .tar.gz) ---

func openArchive(p string) (archiveReader, error) {
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return &dirArchive{root: p}, nil
	}
	low := strings.ToLower(p)
	switch {
	case strings.HasSuffix(low, ".zip"):
		zr, err := zip.OpenReader(p)
		if err != nil {
			return nil, fmt.Errorf("open zip: %w", err)
		}
		return &zipArchive{r: zr}, nil
	case strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz"):
		return loadTarGz(p)
	default:
		return nil, fmt.Errorf("unsupported archive format %q (expected directory, .zip, or .tar.gz)", p)
	}
}

type dirArchive struct{ root string }

func (d *dirArchive) ReadFile(rel string, maxBytes int64) ([]byte, error) {
	clean := filepath.Clean(rel)
	if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
		return nil, errors.New("invalid relative path")
	}
	f, err := os.Open(filepath.Join(d.root, clean))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func (d *dirArchive) Close() error { return nil }

type zipArchive struct{ r *zip.ReadCloser }

func (z *zipArchive) ReadFile(rel string, maxBytes int64) ([]byte, error) {
	want := path.Clean(strings.TrimPrefix(rel, "/"))
	for _, f := range z.r.File {
		name := path.Clean(strings.TrimPrefix(f.Name, "/"))
		if name == want || strings.HasSuffix(name, "/"+want) {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return io.ReadAll(io.LimitReader(rc, maxBytes))
		}
	}
	return nil, os.ErrNotExist
}

func (z *zipArchive) Close() error { return z.r.Close() }

type memArchive struct{ files map[string][]byte }

func loadTarGz(p string) (*memArchive, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	ma := &memArchive{files: map[string][]byte{}}
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if strings.HasPrefix(name, "..") || strings.HasPrefix(name, "/") {
			continue
		}
		if hdr.Size > maxJSONBytes || totalBytes+hdr.Size > 128<<20 {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxJSONBytes))
		if err != nil {
			return nil, err
		}
		totalBytes += int64(len(data))
		ma.files[name] = data
	}
	return ma, nil
}

func (m *memArchive) ReadFile(rel string, maxBytes int64) ([]byte, error) {
	want := path.Clean(strings.TrimPrefix(rel, "/"))
	for k, v := range m.files {
		if k == want || strings.HasSuffix(k, "/"+want) {
			if int64(len(v)) > maxBytes {
				return v[:maxBytes], nil
			}
			return v, nil
		}
	}
	return nil, os.ErrNotExist
}

func (m *memArchive) Close() error { return nil }
