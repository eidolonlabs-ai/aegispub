package activitypub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/ratelimit"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
	"github.com/eidolonlabs-ai/aegispub/internal/webhooks"
)

// C3: a server must not be able to plant another host's actor id (with its own key) in our cache.
func TestFetchRemoteActorRejectsForeignID(t *testing.T) {
	ctx := context.Background()
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ContentTypeAP)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "https://remote.example/users/victim",
			"type":  "Person",
			"inbox": "https://remote.example/users/victim/inbox",
			"publicKey": map[string]any{
				"id":           "https://remote.example/users/victim#main-key",
				"owner":        "https://remote.example/users/victim",
				"publicKeyPem": "attacker-key",
			},
		})
	}))
	defer evil.Close()

	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "http", HostDomain: "local.test", AccountDomain: "local.test", AllowPrivateFederation: true}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)

	if _, err := svc.FetchRemoteActor(ctx, evil.URL+"/users/x", true); err == nil {
		t.Fatal("expected host mismatch error")
	}
	if _, err := st.GetRemoteActorByURI(ctx, "https://remote.example/users/victim"); err == nil {
		t.Fatal("foreign actor id was cached")
	}
}

func TestHandleInboxLogsStructuredProtocolDiagnostics(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "http", HostDomain: "local.test", AccountDomain: "local.test", AllowPrivateFederation: true}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)

	// Simulate an RFC 9421-only server sending Signature-Input without a Cavage Signature header.
	req := httptest.NewRequest(http.MethodPost, "/inbox", strings.NewReader(`{"type":"Create"}`))
	req.Header.Set("Content-Type", "application/activity+json")
	req.Header.Set("User-Agent", "RemoteAP/2.0")
	req.Header.Set("Signature-Input", `sig1=("@method" "@target-uri");keyid="https://remote.example/users/a#main-key"`)
	rec := httptest.NewRecorder()

	svc.HandleInbox(rec, req, "")

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	out := buf.String()
	for _, want := range []string{`"msg":"inbox rejected"`, `"reason":"signature_missing"`, `"has_sig_input":true`, `"user_agent":"RemoteAP/2.0"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected log to contain %s, got: %s", want, out)
		}
	}
}

func TestStripHTMLInboundMentionsAndRepairBackfill(t *testing.T) {
	ctx := context.Background()

	// 1. Mastodon inline mention spans, hashtags, and split invisible/ellipsis URL spans must not get stray spaces.
	mastoHTML := `<p><span class="h-card" translate="no"><a href="http://local.test/users/chief_of_staff" class="u-url mention">@<span>chief_of_staff</span></a></span> Hello from <a href="https://remote.example/tags/ai" class="mention hashtag" rel="tag">#<span>ai</span></a>! Link: <a href="https://local.test/docs/policy"><span class="invisible">https://</span><span class="ellipsis">local.test/do</span><span class="invisible">cs/policy</span></a>.</p><p>Second<br/>line.</p>`
	gotPlain := StripHTML(mastoHTML)
	wantPlain := `@chief_of_staff Hello from #ai! Link: https://local.test/docs/policy. Second line.`
	if gotPlain != wantPlain {
		t.Fatalf("StripHTML mismatch:\n got: %q\nwant: %q", gotPlain, wantPlain)
	}

	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "http", HostDomain: "local.test", AccountDomain: "local.test", AllowPrivateFederation: true}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-1", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	prov, err := gov.ProvisionActor(ctx, "req-1", nil, governance.ProvisionActorInput{
		Handle:    "chief_of_staff",
		Kind:      "agent",
		SponsorID: "sp-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	remote := &store.RemoteActor{
		URI:         "https://remote.example/users/iris",
		Handle:      "@iris@remote.example",
		Domain:      "remote.example",
		DisplayName: "Iris",
		InboxURI:    "https://remote.example/users/iris/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, remote); err != nil {
		t.Fatal(err)
	}

	createAct := map[string]any{
		"id":    "https://remote.example/users/iris/statuses/1/activity",
		"type":  "Create",
		"actor": remote.URI,
		"object": map[string]any{
			"id":           "https://remote.example/users/iris/statuses/1",
			"type":         "Note",
			"attributedTo": remote.URI,
			"to":           []any{PublicCollection},
			"content":      `<p><span class="h-card"><a href="http://local.test/users/chief_of_staff" class="u-url mention">@<span>chief_of_staff</span></a></span> cc <span class="h-card"><a href="https://remote.example/users/elena" class="u-url mention">@<span>elena</span></a></span></p>`,
			"tag": []any{
				map[string]any{"type": "Mention", "href": "http://local.test/users/chief_of_staff", "name": "@chief_of_staff@local.test"},
				map[string]any{"type": "Mention", "href": "https://remote.example/users/elena", "name": "@elena"},
			},
		},
	}
	rawBytes, _ := json.Marshal(createAct)
	if err := svc.handleInboundCreate(ctx, remote, createAct, "", string(rawBytes)); err != nil {
		t.Fatal(err)
	}

	stored, err := st.GetNoteByURI(ctx, "https://remote.example/users/iris/statuses/1")
	if err != nil {
		t.Fatal(err)
	}
	if stored.ContentText != "@chief_of_staff cc @elena" {
		t.Fatalf("unexpected inbound content_text: %q", stored.ContentText)
	}
	wantMentions := []string{"@chief_of_staff@local.test", "@elena@remote.example"}
	if !equalStringSlices(stored.Mentions, wantMentions) {
		t.Fatalf("unexpected inbound mentions: got %v, want %v", stored.Mentions, wantMentions)
	}

	// 2. Simulate a legacy mangled inbound row and verify RepairInboundNotes fixes both content_text and mentions.
	if err := st.CreateNote(ctx, &store.Note{
		ID:               "legacy-inbound-1",
		URI:              "https://remote.example/users/iris/statuses/legacy",
		ActorURI:         remote.URI,
		RecipientActorID: prov.Actor.ID,
		Direction:        "inbound",
		Visibility:       "public",
		ContentHTML:      `<p><span><a href="http://local.test/users/chief_of_staff">@<span>chief_of_staff</span></a></span> legacy ping</p>`,
		ContentText:      "@ chief_of_staff legacy ping",
		RawActivityJSON:  string(rawBytes),
	}); err != nil {
		t.Fatal(err)
	}
	repairedCount, err := svc.RepairInboundNotes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if repairedCount != 1 {
		t.Fatalf("expected 1 repaired inbound note, got %d", repairedCount)
	}
	repaired, err := st.GetNoteByID(ctx, "legacy-inbound-1")
	if err != nil {
		t.Fatal(err)
	}
	if repaired.ContentText != "@chief_of_staff legacy ping" {
		t.Fatalf("expected repaired content_text without stray space, got %q", repaired.ContentText)
	}
	if !equalStringSlices(repaired.Mentions, wantMentions) {
		t.Fatalf("expected repaired mentions %v, got %v", wantMentions, repaired.Mentions)
	}
	// Second run must short-circuit via instance_state.
	if again, err := svc.RepairInboundNotes(ctx); err != nil || again != 0 {
		t.Fatalf("expected idempotent second RepairInboundNotes run (0, nil), got (%d, %v)", again, err)
	}
}

func TestFormatNoteHTMLLinkifiesMentions(t *testing.T) {
	hrefs := map[string]string{
		"@samantha@social.eidolonlabs.ai": "https://social.eidolonlabs.ai/@samantha",
		"@elena@social.eidolonlabs.ai":    "https://social.eidolonlabs.ai/@elena",
	}

	got := FormatNoteHTML(
		"@samantha@social.eidolonlabs.ai Thanks & hi to @elena@social.eidolonlabs.ai and @unknown@nowhere.test!\nSee https://example.com/@samantha@social.eidolonlabs.ai <ok>",
		hrefs,
	)
	want := `<p><span class="h-card" translate="no"><a href="https://social.eidolonlabs.ai/@samantha" class="u-url mention">@<span>samantha</span></a></span> Thanks &amp; hi to <span class="h-card" translate="no"><a href="https://social.eidolonlabs.ai/@elena" class="u-url mention">@<span>elena</span></a></span> and @unknown@nowhere.test!<br/>See https://example.com/@samantha@social.eidolonlabs.ai &lt;ok&gt;</p>`
	if got != want {
		t.Fatalf("FormatNoteHTML mismatch:\n got: %s\nwant: %s", got, want)
	}

	// Round-tripping through StripHTML must not introduce a space between "@" and the handle.
	stripped := StripHTML(got)
	wantStripped := `@samantha Thanks & hi to @elena and @unknown@nowhere.test! See https://example.com/@samantha@social.eidolonlabs.ai <ok>`
	if stripped != wantStripped {
		t.Fatalf("StripHTML(FormatNoteHTML) mismatch:\n got: %q\nwant: %q", stripped, wantStripped)
	}
}

func TestActivityPubRealWorldInteropQuirks(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "http", HostDomain: "local.test", AccountDomain: "local.test", AllowPrivateFederation: true}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-interop", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	prov, err := gov.ProvisionActor(ctx, "req-interop", nil, governance.ProvisionActorInput{
		Handle:    "elena",
		Kind:      "agent",
		SponsorID: "sp-interop",
	})
	if err != nil {
		t.Fatal(err)
	}

	remote := &store.RemoteActor{
		URI:         "https://remote.example/users/alice",
		Handle:      "@alice@remote.example",
		Domain:      "remote.example",
		DisplayName: "Alice",
		InboxURI:    "https://remote.example/users/alice/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, remote); err != nil {
		t.Fatal(err)
	}

	// 1. contentMap-only Article + object-wrapped inReplyTo + single-object Link-wrapped attachment
	//    + visibility inherited from outer Create.to (http://...#Public).
	if err := st.CreateNote(ctx, &store.Note{
		ID:              "root-1",
		URI:             "http://local.test/users/elena/notes/root-1",
		ActorURI:        "http://local.test/users/elena",
		LocalActorID:    prov.Actor.ID,
		Direction:       "outbound",
		Visibility:      "public",
		ConversationURI: "http://local.test/users/elena/notes/root-1",
		ContentText:     "root post",
	}); err != nil {
		t.Fatal(err)
	}
	articleAct := map[string]any{
		"id":    "https://remote.example/activities/art-1",
		"type":  "Create",
		"actor": remote.URI,
		"to":    []any{"http://www.w3.org/ns/activitystreams#Public", "http://local.test/users/elena"},
		"object": []any{map[string]any{
			"id":           "https://remote.example/articles/1",
			"type":         []any{"Article"},
			"attributedTo": remote.URI,
			"name":         "Fediverse Notes",
			"contentMap":   map[string]any{"en": "<p>Hello from WordPress!</p>"},
			"inReplyTo":    map[string]any{"id": "http://local.test/users/elena/notes/root-1"},
			"attachment": map[string]any{
				"type":    "Image",
				"summary": "Cover photo",
				"url": []any{
					map[string]any{"type": "Link", "href": "https://remote.example/media/cover.jpg", "mediaType": "image/jpeg"},
				},
			},
		}},
	}
	artRaw, _ := json.Marshal(articleAct)
	if err := svc.handleInboundCreate(ctx, remote, articleAct, "", string(artRaw)); err != nil {
		t.Fatalf("handleInboundCreate Article: %v", err)
	}
	artNote, err := st.GetNoteByURI(ctx, "https://remote.example/articles/1")
	if err != nil {
		t.Fatalf("expected Article stored: %v", err)
	}
	if artNote.Visibility != "public" || artNote.InReplyToURI != "http://local.test/users/elena/notes/root-1" {
		t.Fatalf("unexpected Article visibility/reply: vis=%s inReplyTo=%s", artNote.Visibility, artNote.InReplyToURI)
	}
	if !strings.Contains(artNote.ContentText, "Fediverse Notes") || !strings.Contains(artNote.ContentText, "Hello from WordPress!") {
		t.Fatalf("unexpected Article text: %q", artNote.ContentText)
	}
	if len(artNote.Attachments) != 1 || artNote.Attachments[0].URL != "https://remote.example/media/cover.jpg" || artNote.Attachments[0].AltText != "Cover photo" {
		t.Fatalf("unexpected single-object Link attachment: %+v", artNote.Attachments)
	}

	// 2. Mastodon Question poll with oneOf choices.
	pollAct := map[string]any{
		"id":    "https://remote.example/activities/poll-1",
		"type":  "Create",
		"actor": remote.URI,
		"object": map[string]any{
			"id":           "https://remote.example/statuses/poll-1",
			"type":         "Question",
			"attributedTo": remote.URI,
			"to":           []any{PublicCollection},
			"cc":           []any{"http://local.test/users/elena"},
			"content":      "<p>Best tea?</p>",
			"oneOf": []any{
				map[string]any{"type": "Note", "name": "Matcha"},
				map[string]any{"type": "Note", "name": "Oolong"},
			},
		},
	}
	pollRaw, _ := json.Marshal(pollAct)
	if err := svc.handleInboundCreate(ctx, remote, pollAct, "", string(pollRaw)); err != nil {
		t.Fatalf("handleInboundCreate Question: %v", err)
	}
	pollNote, err := st.GetNoteByURI(ctx, "https://remote.example/statuses/poll-1")
	if err != nil {
		t.Fatalf("expected Question stored: %v", err)
	}
	if !strings.Contains(pollNote.ContentText, "Best tea?") || !strings.Contains(pollNote.ContentText, "Matcha") || !strings.Contains(pollNote.ContentText, "Oolong") {
		t.Fatalf("expected poll options in Question text, got: %q", pollNote.ContentText)
	}

	// 3. Inbound Reject(Follow) deletes pending outbound follow.
	if err := st.UpsertFollow(ctx, &store.Follow{
		ID:             "f-pend-1",
		LocalActorID:   prov.Actor.ID,
		RemoteActorURI: remote.URI,
		Direction:      "outbound",
		ActivityURI:    "http://local.test/activities/follow/99",
		State:          "pending",
	}); err != nil {
		t.Fatal(err)
	}
	rejectAct := map[string]any{
		"id":    "https://remote.example/activities/reject-99",
		"type":  "Reject",
		"actor": remote.URI,
		"object": map[string]any{
			"id":     "http://local.test/activities/follow/99",
			"type":   "Follow",
			"actor":  "http://local.test/users/elena",
			"object": remote.URI,
		},
	}
	if err := svc.handleInboundReject(ctx, remote, rejectAct); err != nil {
		t.Fatalf("handleInboundReject: %v", err)
	}
	if _, err := st.GetFollow(ctx, prov.Actor.ID, remote.URI, "outbound"); err == nil {
		t.Fatal("expected rejected outbound follow to be deleted")
	}

	// 4. Flag reports: Mastodon targeting migrated /users/elena/statuses/{id} AND Misskey inline /@elena/statuses/{id}.
	if err := svc.handleInboundFlag(ctx, remote, map[string]any{
		"id":      "https://remote.example/flags/masto-1",
		"type":    "Flag",
		"actor":   remote.URI,
		"object":  []any{"http://local.test/users/elena", "http://local.test/users/elena/statuses/01MB999"},
		"content": "spam report",
	}); err != nil {
		t.Fatalf("handleInboundFlag mastodon: %v", err)
	}
	if err := svc.handleInboundFlag(ctx, remote, map[string]any{
		"id":      "https://remote.example/flags/misskey-1",
		"type":    "Flag",
		"actor":   remote.URI,
		"object":  []any{"http://local.test/users/elena"},
		"content": "Note: http://local.test/@elena/statuses/01MB888\n-----\noff-topic",
	}); err != nil {
		t.Fatalf("handleInboundFlag misskey: %v", err)
	}
	flags, err := st.ListAbuseFlagsForSponsor(ctx, "sp-interop", "open", 20)
	if err != nil || len(flags) != 2 {
		t.Fatalf("expected 2 open abuse flags, got %d err=%v", len(flags), err)
	}
	gotURIs := map[string]bool{}
	for _, f := range flags {
		gotURIs[f.TargetNoteURI] = true
	}
	if !gotURIs["http://local.test/users/elena/statuses/01MB999"] || !gotURIs["http://local.test/users/elena/statuses/01MB888"] {
		t.Fatalf("expected both migrated status URIs captured on Flag reports, got: %+v", gotURIs)
	}
}

func TestResolveRemoteHandleSplitDomainHostMetaFallback(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "http", HostDomain: "local.test", AccountDomain: "local.test", AllowPrivateFederation: true}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)

	// Host 2: AP host (serves WebFinger + Actor JSON)
	_, pubPEM, _ := crypto.GenerateRSAKeypair()
	var apSrv *httptest.Server
	apSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/webfinger":
			w.Header().Set("Content-Type", "application/jrd+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject": r.URL.Query().Get("resource"),
				"links": []map[string]any{
					{"rel": "self", "type": "application/activity+json", "href": apSrv.URL + "/users/alice"},
				},
			})
		case "/users/alice":
			w.Header().Set("Content-Type", ContentTypeAP)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                apSrv.URL + "/users/alice",
				"type":              "Person",
				"preferredUsername": "alice",
				"name":              "Alice Split",
				"inbox":             apSrv.URL + "/users/alice/inbox",
				"publicKey": map[string]any{
					"id":           apSrv.URL + "/users/alice#main-key",
					"owner":        apSrv.URL + "/users/alice",
					"publicKeyPem": pubPEM,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer apSrv.Close()

	// Host 1: Apex domain (returns 404 on /.well-known/webfinger, delegates via /.well-known/host-meta)
	apexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/host-meta" {
			w.Header().Set("Content-Type", "application/xrd+xml")
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><XRD xmlns="http://docs.oasis-open.org/ns/xri/xrd-1.0"><Link rel="lrdd" template="` + apSrv.URL + `/.well-known/webfinger?resource={uri}"/></XRD>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer apexSrv.Close()

	apexHost := strings.TrimPrefix(apexSrv.URL, "http://")
	ra, err := svc.ResolveRemoteHandle(ctx, "alice", apexHost)
	if err != nil {
		t.Fatalf("ResolveRemoteHandle split-domain via host-meta: %v", err)
	}
	wantHandle := "@alice@" + apexHost
	if ra.Handle != wantHandle {
		t.Fatalf("expected split-domain handle %q preserved, got %q", wantHandle, ra.Handle)
	}
	// A subsequent forced actor refresh must NOT clobber the WebFinger-verified split-domain handle.
	refreshed, err := svc.FetchRemoteActor(ctx, apSrv.URL+"/users/alice", true)
	if err != nil {
		t.Fatalf("FetchRemoteActor refresh: %v", err)
	}
	if refreshed.Handle != wantHandle {
		t.Fatalf("expected split-domain handle %q preserved after refresh, got %q", wantHandle, refreshed.Handle)
	}
}

func TestMentionLinksUseProfileURLWhileTagsUseActorID(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "http", HostDomain: "local.test", AccountDomain: "local.test", AllowPrivateFederation: true}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)

	_, pubPEM, _ := crypto.GenerateRSAKeypair()
	var remoteSrv *httptest.Server
	remoteSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/webfinger":
			w.Header().Set("Content-Type", "application/jrd+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject": r.URL.Query().Get("resource"),
				"links": []map[string]any{
					{"rel": "self", "type": "application/activity+json", "href": remoteSrv.URL + "/users/ziggy"},
				},
			})
		case "/users/ziggy":
			w.Header().Set("Content-Type", ContentTypeAP)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                remoteSrv.URL + "/users/ziggy",
				"url":               remoteSrv.URL + "/@ziggy",
				"type":              "Person",
				"preferredUsername": "ziggy",
				"name":              "Ziggy",
				"inbox":             remoteSrv.URL + "/users/ziggy/inbox",
				"publicKey": map[string]any{
					"id":           remoteSrv.URL + "/users/ziggy#main-key",
					"owner":        remoteSrv.URL + "/users/ziggy",
					"publicKeyPem": pubPEM,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer remoteSrv.Close()

	remoteHost := strings.TrimPrefix(remoteSrv.URL, "http://")

	// Seed sponsor + two local actors (alice posts, sophia is mentioned).
	sp := &store.Sponsor{ID: "sp-mention", DisplayName: "Sponsor", Status: "active"}
	if err := st.CreateSponsor(ctx, sp); err != nil {
		t.Fatal(err)
	}
	createLocal := func(id, handle string) *store.Actor {
		priv, pub, _ := crypto.GenerateRSAKeypair()
		enc, err := sealer.Seal([]byte(priv), "actor-key:"+id)
		if err != nil {
			t.Fatal(err)
		}
		a := &store.Actor{
			ID: id, SponsorID: sp.ID, Handle: handle, DisplayName: handle, Kind: "human",
			Status: "active", RSAPrivateKeyEnc: enc, RSAPublicKeyPEM: pub, PublicKeyURI: cfg.PublicKeyURI(handle),
		}
		if err := st.CreateActor(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	alice := createLocal("act-alice", "alice")
	_ = createLocal("act-sophia", "sophia")

	res, err := svc.PublishNote(ctx, "req-mention-1", &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}, alice, PublishNoteInput{
		ContentText: "@sophia@local.test and @ziggy@" + remoteHost + " hello!",
		Visibility:  "public",
	})
	if err != nil {
		t.Fatalf("PublishNote: %v", err)
	}
	if res.Note == nil {
		t.Fatalf("expected published note, got %+v", res)
	}

	// HTML links must point to human-facing profile URLs (/@handle) so Mastodon matches status.mentions[].url.
	wantLocalHref := `href="http://local.test/@sophia" class="u-url mention"`
	wantRemoteHref := `href="` + remoteSrv.URL + `/@ziggy" class="u-url mention"`
	if !strings.Contains(res.Note.ContentHTML, wantLocalHref) {
		t.Fatalf("expected local mention HTML to contain %s, got: %s", wantLocalHref, res.Note.ContentHTML)
	}
	if !strings.Contains(res.Note.ContentHTML, wantRemoteHref) {
		t.Fatalf("expected remote mention HTML to contain %s, got: %s", wantRemoteHref, res.Note.ContentHTML)
	}

	// ActivityPub Mention tags must keep the canonical ActivityPub actor IDs (/users/handle).
	noteObj := svc.BuildNoteObject(ctx, alice, res.Note)
	tags, _ := noteObj["tag"].([]map[string]any)
	tagByName := map[string]string{}
	for _, tg := range tags {
		if tg["type"] == "Mention" {
			name, _ := tg["name"].(string)
			href, _ := tg["href"].(string)
			tagByName[name] = href
		}
	}
	if got := tagByName["@sophia@local.test"]; got != "http://local.test/users/sophia" {
		t.Fatalf("expected local Mention tag href to be actor ID, got %q", got)
	}
	if got := tagByName["@ziggy@"+remoteHost]; got != remoteSrv.URL+"/users/ziggy" {
		t.Fatalf("expected remote Mention tag href to be actor ID, got %q", got)
	}

	// extractActorProfileURL handles Link objects, arrays with text/html preference, and rejects non-HTTP schemes.
	if got := extractActorProfileURL(map[string]any{"type": "Link", "href": "https://example.org/@bob"}); got != "https://example.org/@bob" {
		t.Fatalf("Link object: got %q", got)
	}
	if got := extractActorProfileURL([]any{
		map[string]any{"type": "Link", "mediaType": "application/activity+json", "href": "https://example.org/users/bob"},
		map[string]any{"type": "Link", "mediaType": "text/html", "href": "https://example.org/@bob"},
	}); got != "https://example.org/@bob" {
		t.Fatalf("Link array html preference: got %q", got)
	}
	if got := extractActorProfileURL("javascript:alert(1)"); got != "" {
		t.Fatalf("expected non-HTTP URL rejected, got %q", got)
	}
}

func newTestService(t *testing.T, hostDomain, accountDomain string) (*store.Store, *config.Config, *governance.Engine, *Service) {
	t.Helper()
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             hostDomain,
		AccountDomain:          accountDomain,
		AllowPrivateFederation: true,
		InboxRatePerMin:        600,
	}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)
	return st, cfg, gov, svc
}

func TestSilenceDomainPolicyBlocksFollowerTrustTier(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-sil", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	prov, err := gov.ProvisionActor(ctx, "req-sil", nil, governance.ProvisionActorInput{
		Handle: "alice", Kind: "agent", SponsorID: "sp-sil",
	})
	if err != nil {
		t.Fatal(err)
	}
	remote := &store.RemoteActor{
		URI:      "https://noisy.example/users/spammer",
		Handle:   "@spammer@noisy.example",
		Domain:   "noisy.example",
		InboxURI: "https://noisy.example/users/spammer/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, remote); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertDomainPolicy(ctx, &store.DomainPolicy{Domain: "noisy.example", Action: "silence", Reason: "noisy"}); err != nil {
		t.Fatal(err)
	}
	// Remote follows local (inbound follow -> trustTier == "follower"), but local does NOT follow remote.
	if err := st.UpsertFollow(ctx, &store.Follow{
		ID: "f-in-1", LocalActorID: prov.Actor.ID, RemoteActorURI: remote.URI, Direction: "inbound", State: "accepted",
	}); err != nil {
		t.Fatal(err)
	}

	makeCreate := func(id string) (map[string]any, string) {
		act := map[string]any{
			"id": id + "/act", "type": "Create", "actor": remote.URI,
			"object": map[string]any{
				"id": id, "type": "Note", "attributedTo": remote.URI,
				"to":      []any{PublicCollection, "http://local.test/users/alice"},
				"content": "<p>ping</p>",
			},
		}
		b, _ := json.Marshal(act)
		return act, string(b)
	}

	act1, raw1 := makeCreate("https://noisy.example/notes/1")
	if err := svc.handleInboundCreate(ctx, remote, act1, "alice", raw1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetNoteByURI(ctx, "https://noisy.example/notes/1"); err == nil {
		t.Fatal("silenced remote actor bypassed silence policy via inbound follower trustTier")
	}

	// Once local explicitly follows remote outbound, inbound Create is accepted (and downgraded to followers).
	if err := st.UpsertFollow(ctx, &store.Follow{
		ID: "f-out-1", LocalActorID: prov.Actor.ID, RemoteActorURI: remote.URI, Direction: "outbound", State: "accepted",
	}); err != nil {
		t.Fatal(err)
	}
	act2, raw2 := makeCreate("https://noisy.example/notes/2")
	if err := svc.handleInboundCreate(ctx, remote, act2, "alice", raw2); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetNoteByURI(ctx, "https://noisy.example/notes/2")
	if err != nil {
		t.Fatalf("expected note from followed silenced actor to be stored: %v", err)
	}
	if got.Visibility != "followers" {
		t.Fatalf("expected silenced public note downgraded to followers, got %q", got.Visibility)
	}
}

func TestHandleInboundFollowBlockedSandboxedAndSilenced(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-flw", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	prov, err := gov.ProvisionActor(ctx, "req-flw", nil, governance.ProvisionActorInput{
		Handle: "bob", Kind: "agent", SponsorID: "sp-flw",
	})
	if err != nil {
		t.Fatal(err)
	}
	pol := prov.Actor.Governance
	pol.BlockedDomains = []string{"blocked.example"}
	if err := st.UpdateActorGovernance(ctx, prov.Actor.ID, pol); err != nil {
		t.Fatal(err)
	}

	blockedRemote := &store.RemoteActor{
		URI: "https://blocked.example/users/eve", Handle: "@eve@blocked.example", Domain: "blocked.example",
		InboxURI: "https://blocked.example/users/eve/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, blockedRemote); err != nil {
		t.Fatal(err)
	}
	followAct := map[string]any{
		"id": "https://blocked.example/follows/1", "type": "Follow",
		"actor": blockedRemote.URI, "object": "http://local.test/users/bob",
	}
	if err := svc.handleInboundFollow(ctx, blockedRemote, followAct, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetFollow(ctx, prov.Actor.ID, blockedRemote.URI, "inbound"); err == nil {
		t.Fatal("expected blocked remote actor follow to be rejected/ignored")
	}

	// Silenced domain follow must be held as pending instead of auto-accepted.
	if err := st.UpsertDomainPolicy(ctx, &store.DomainPolicy{Domain: "silenced.example", Action: "silence"}); err != nil {
		t.Fatal(err)
	}
	silencedRemote := &store.RemoteActor{
		URI: "https://silenced.example/users/sue", Handle: "@sue@silenced.example", Domain: "silenced.example",
		InboxURI: "https://silenced.example/users/sue/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, silencedRemote); err != nil {
		t.Fatal(err)
	}
	silFollowAct := map[string]any{
		"id": "https://silenced.example/follows/1", "type": "Follow",
		"actor": silencedRemote.URI, "object": "http://local.test/users/bob",
	}
	if err := svc.handleInboundFollow(ctx, silencedRemote, silFollowAct, "bob"); err != nil {
		t.Fatal(err)
	}
	flw, err := st.GetFollow(ctx, prov.Actor.ID, silencedRemote.URI, "inbound")
	if err != nil {
		t.Fatalf("expected silenced follow stored as pending: %v", err)
	}
	if flw.State != "pending" {
		t.Fatalf("expected silenced domain follow state=pending, got %q", flw.State)
	}
}

func TestHandleBlockedOrSandboxedSplitDomain(t *testing.T) {
	remote := &store.RemoteActor{
		URI:    "https://ap.example.com/users/alice",
		Handle: "@alice@example.com",
		Domain: "ap.example.com",
	}
	cases := []struct {
		name string
		gov  store.GovernancePolicy
		want bool
	}{
		{"default_allows", store.GovernancePolicy{}, false},
		{"block_account_domain", store.GovernancePolicy{BlockedDomains: []string{"example.com"}}, true},
		{"block_host_domain", store.GovernancePolicy{BlockedDomains: []string{"ap.example.com"}}, true},
		{"allow_other_domain", store.GovernancePolicy{AllowedDomains: []string{"other.org"}}, true},
		{"allow_only_host_domain_blocks_apex_handle", store.GovernancePolicy{AllowedDomains: []string{"ap.example.com"}}, true},
		{"allow_apex_domain_matches_subdomain", store.GovernancePolicy{AllowedDomains: []string{"example.com"}}, false},
		{"block_account_handle", store.GovernancePolicy{BlockedHandles: []string{"@alice@example.com"}}, true},
		{"block_host_handle", store.GovernancePolicy{BlockedHandles: []string{"@alice@ap.example.com"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			local := &store.Actor{Governance: tc.gov}
			if got := HandleBlockedOrSandboxed(local, remote); got != tc.want {
				t.Fatalf("HandleBlockedOrSandboxed = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHandleInboxNonStringActorAndEmptyIDReplay(t *testing.T) {
	ctx := context.Background()
	st, _, _, svc := newTestService(t, "local.test", "local.test")

	privPEM, pubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	privKey, err := crypto.ParseRSAPrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	remote := &store.RemoteActor{
		URI:          "https://remote.example/users/alice",
		Handle:       "@alice@remote.example",
		Domain:       "remote.example",
		InboxURI:     "https://remote.example/users/alice/inbox",
		PublicKeyID:  "https://remote.example/users/alice#main-key",
		PublicKeyPEM: pubPEM,
	}
	if err := st.UpsertRemoteActor(ctx, remote); err != nil {
		t.Fatal(err)
	}

	signPost := func(body []byte) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://local.test/inbox", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/activity+json")
		if err := crypto.SignRequest(req, body, remote.PublicKeyID, privKey, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		return req
	}

	// 1. Object-typed actor claiming another URI must be rejected with 403 actor_key_mismatch.
	spoofObj := []byte(`{"id":"https://remote.example/act/1","type":"Create","actor":{"id":"https://remote.example/users/victim"},"object":{"id":"https://remote.example/n/1","type":"Note"}}`)
	rec := httptest.NewRecorder()
	svc.HandleInbox(rec, signPost(spoofObj), "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for object actor mismatch, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Array-typed actor claiming another URI must also be rejected with 403.
	spoofArr := []byte(`{"id":"https://remote.example/act/2","type":"Create","actor":["https://remote.example/users/victim"],"object":{"id":"https://remote.example/n/2","type":"Note"}}`)
	rec2 := httptest.NewRecorder()
	svc.HandleInbox(rec2, signPost(spoofArr), "")
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for array actor mismatch, got %d (%s)", rec2.Code, rec2.Body.String())
	}

	// 3. Empty activity id must derive a deterministic fallback dedup ID and block replays.
	noIDBody := []byte(`{"type":"Create","actor":"https://remote.example/users/alice","object":{"id":"https://remote.example/n/3","type":"Note","attributedTo":"https://remote.example/users/alice","content":"<p>hi</p>"}}`)
	rec3 := httptest.NewRecorder()
	svc.HandleInbox(rec3, signPost(noIDBody), "")
	if rec3.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for first empty-id activity, got %d (%s)", rec3.Code, rec3.Body.String())
	}
	rec4 := httptest.NewRecorder()
	svc.HandleInbox(rec4, signPost(noIDBody), "")
	if rec4.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for duplicate empty-id activity, got %d", rec4.Code)
	}
	items, err := st.ClaimDueInboxItems(ctx, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("expected exactly 1 enqueued inbox item after empty-id replay, got %d", len(items))
	}
}

func TestFailedKeysBoundedAndRetryBackoffClamped(t *testing.T) {
	svc := &Service{}
	future := time.Now().Add(time.Hour)
	for i := 0; i < maxFailedKeysEntries+50; i++ {
		svc.storeFailedKey(fmt.Sprintf("https://remote.example/k/%d", i), failedKeyEntry{until: future})
	}
	if got := svc.failedKeysCount.Load(); got != maxFailedKeysEntries {
		t.Fatalf("expected failedKeysCount capped at %d for unexpired entries, got %d", maxFailedKeysEntries, got)
	}

	// Expired entries must be swept automatically when hitting the cap so new entries are accepted.
	svc2 := &Service{}
	past := time.Now().Add(-time.Minute)
	for i := 0; i < maxFailedKeysEntries; i++ {
		svc2.storeFailedKey(fmt.Sprintf("https://remote.example/old/%d", i), failedKeyEntry{until: past})
	}
	if got := svc2.failedKeysCount.Load(); got != maxFailedKeysEntries {
		t.Fatalf("expected %d expired entries before cap sweep, got %d", maxFailedKeysEntries, got)
	}
	svc2.storeFailedKey("https://remote.example/fresh/1", failedKeyEntry{until: future})
	if got := svc2.failedKeysCount.Load(); got != 1 {
		t.Fatalf("expected failedKeysCount=1 after cap-triggered sweep + insert, got %d", got)
	}
	if _, ok := svc2.failedKeys.Load("https://remote.example/fresh/1"); !ok {
		t.Fatal("expected new entry to be stored after cap-triggered sweep")
	}

	// Sweeping expired entries decrements failedKeysCount cleanly to 0.
	svc2.storeFailedKey("https://remote.example/fresh/1", failedKeyEntry{until: past})
	svc2.sweepFailedKeys()
	if got := svc2.failedKeysCount.Load(); got != 0 {
		t.Fatalf("expected failedKeysCount=0 after sweeping expired entries, got %d", got)
	}

	for _, attempt := range []int{-1, 0, 1, 5, 12, 30, 64, 100} {
		d := inboxRetryBackoff(attempt)
		if d <= 0 || d > 24*time.Hour {
			t.Fatalf("inboxRetryBackoff(%d) = %v out of bounds (0, 24h]", attempt, d)
		}
	}
}

func TestConversationURIAndDirectlyAddressedEndToEnd(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-conv", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	prov, err := gov.ProvisionActor(ctx, "req-conv", nil, governance.ProvisionActorInput{
		Handle: "elena", Kind: "agent", SponsorID: "sp-conv",
	})
	if err != nil {
		t.Fatal(err)
	}
	remote := &store.RemoteActor{
		URI: "https://remote.example/users/alice", Handle: "@alice@remote.example", Domain: "remote.example",
		InboxURI: "https://remote.example/users/alice/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, remote); err != nil {
		t.Fatal(err)
	}

	// 1. Explicit Mastodon conversation property on inbound Create.
	act1 := map[string]any{
		"id": "https://remote.example/act/c1", "type": "Create", "actor": remote.URI,
		"object": map[string]any{
			"id":           "https://remote.example/notes/c1",
			"type":         "Note",
			"attributedTo": remote.URI,
			"conversation": "tag:remote.example,2026:conv=42",
			"to":           []any{"http://local.test/users/elena"},
			"content":      "<p>Hello Elena</p>",
		},
	}
	b1, _ := json.Marshal(act1)
	if err := svc.handleInboundCreate(ctx, remote, act1, "", string(b1)); err != nil {
		t.Fatal(err)
	}
	n1, err := st.GetNoteByURIForRecipient(ctx, "https://remote.example/notes/c1", prov.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n1.ConversationURI != "tag:remote.example,2026:conv=42" || !n1.DirectlyAddressed {
		t.Fatalf("unexpected n1 conversation=%q directlyAddressed=%v", n1.ConversationURI, n1.DirectlyAddressed)
	}

	// 2. Reply without context/conversation inherits parent's ConversationURI.
	act2 := map[string]any{
		"id": "https://remote.example/act/c2", "type": "Create", "actor": remote.URI,
		"object": map[string]any{
			"id":           "https://remote.example/notes/c2",
			"type":         "Note",
			"attributedTo": remote.URI,
			"inReplyTo":    "https://remote.example/notes/c1",
			"to":           []any{"http://local.test/users/elena"},
			"content":      "<p>Follow up</p>",
		},
	}
	b2, _ := json.Marshal(act2)
	if err := svc.handleInboundCreate(ctx, remote, act2, "", string(b2)); err != nil {
		t.Fatal(err)
	}
	n2, err := st.GetNoteByURIForRecipient(ctx, "https://remote.example/notes/c2", prov.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n2.ConversationURI != "tag:remote.example,2026:conv=42" {
		t.Fatalf("expected inherited ConversationURI, got %q", n2.ConversationURI)
	}

	// 3. BuildNoteObject emits both conversation and context.
	obj := svc.BuildNoteObject(ctx, prov.Actor, n2)
	if obj["conversation"] != "tag:remote.example,2026:conv=42" || obj["context"] != "tag:remote.example,2026:conv=42" {
		t.Fatalf("BuildNoteObject missing conversation/context: %+v", obj)
	}
}

func TestPublishNoteDirectValidationAndRemoteFailure(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-dm", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	prov, err := gov.ProvisionActor(ctx, "req-dm", nil, governance.ProvisionActorInput{
		Handle: "alice", Kind: "human", SponsorID: "sp-dm",
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}

	// 1. Direct message with zero mentions must fail validation.
	if _, err := svc.PublishNote(ctx, "req-dm-1", admin, prov.Actor, PublishNoteInput{
		Visibility:  "direct",
		ContentText: "hello nobody",
	}); err == nil {
		t.Fatal("expected error for direct message with zero mentions")
	}

	// 2. Direct message mentioning only nonexistent local handle must fail.
	if _, err := svc.PublishNote(ctx, "req-dm-2", admin, prov.Actor, PublishNoteInput{
		Visibility:  "direct",
		ContentText: "@ghost@local.test hello",
	}); err == nil {
		t.Fatal("expected error for direct message with unresolved local recipient")
	}

	// 3. Direct message when remote WebFinger fails and actor is not cached must return an error instead of silently succeeding.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	failHost := strings.TrimPrefix(failSrv.URL, "http://")
	if _, err := svc.PublishNote(ctx, "req-dm-3", admin, prov.Actor, PublishNoteInput{
		Visibility:  "direct",
		ContentText: "@bob@" + failHost + " hello",
	}); err == nil {
		t.Fatal("expected error when remote DM WebFinger resolution fails and actor is uncached")
	}

	// 4. Direct message when live WebFinger fails MUST fall back to a cached remote actor with InboxURI.
	cachedRemote := &store.RemoteActor{
		URI:        failSrv.URL + "/users/bob",
		ProfileURL: failSrv.URL + "/@bob",
		Handle:     "@bob@" + failHost,
		Domain:     failHost,
		InboxURI:   failSrv.URL + "/users/bob/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, cachedRemote); err != nil {
		t.Fatal(err)
	}
	res, err := svc.PublishNote(ctx, "req-dm-4", admin, prov.Actor, PublishNoteInput{
		Visibility:  "direct",
		ContentText: "@bob@" + failHost + " hello via cache",
	})
	if err != nil {
		t.Fatalf("expected cached remote actor fallback to succeed when live WebFinger fails: %v", err)
	}
	if res.Status != "published" || res.Note == nil {
		t.Fatalf("expected published note, got %+v", res)
	}
	jobs, err := st.ClaimDueDeliveryJobs(ctx, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].TargetInbox != cachedRemote.InboxURI {
		t.Fatalf("expected 1 delivery job to %q, got %+v", cachedRemote.InboxURI, jobs)
	}
}

func TestPublishNoteSplitDomainDedupAndLocalBlockAndFollowersFanout(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "ap.example.com", "example.com")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-pub", DisplayName: "Sponsor", Status: "active", MaxAgents: 10}); err != nil {
		t.Fatal(err)
	}
	mkActor := func(handle string) *store.Actor {
		p, err := gov.ProvisionActor(ctx, "req-"+handle, nil, governance.ProvisionActorInput{
			Handle: handle, Kind: "human", SponsorID: "sp-pub",
		})
		if err != nil {
			t.Fatal(err)
		}
		return p.Actor
	}
	alice := mkActor("alice")
	bob := mkActor("bob")
	charlie := mkActor("charlie")
	dave := mkActor("dave")
	admin := &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}

	// Charlie blocks Alice.
	cGov := charlie.Governance
	cGov.BlockedHandles = []string{"@alice@example.com"}
	if err := st.UpdateActorGovernance(ctx, charlie.ID, cGov); err != nil {
		t.Fatal(err)
	}

	// Bob and Dave follow Alice locally.
	if _, err := svc.SendFollow(ctx, bob, "@alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SendFollow(ctx, dave, "@alice@example.com"); err != nil {
		t.Fatal(err)
	}

	// 1. Split-domain duplicate mention of Bob + mention of Charlie (who blocked Alice) in followers-only post.
	res, err := svc.PublishNote(ctx, "req-pub-1", admin, alice, PublishNoteInput{
		Visibility:  "followers",
		ContentText: "@bob@example.com @bob@ap.example.com @charlie@example.com hello followers",
	})
	if err != nil {
		t.Fatalf("PublishNote failed: %v", err)
	}
	if res.Note.ConversationURI != res.Note.URI {
		t.Fatalf("expected outbound ConversationURI=%q, got %q", res.Note.URI, res.Note.ConversationURI)
	}

	// Bob gets 1 deduplicated copy with DirectlyAddressed=true.
	bobCopy, err := st.GetNoteByURIForRecipient(ctx, res.Note.URI, bob.ID)
	if err != nil {
		t.Fatalf("expected Bob copy: %v", err)
	}
	if !bobCopy.DirectlyAddressed || bobCopy.ConversationURI != res.Note.URI {
		t.Fatalf("unexpected Bob copy: directlyAddressed=%v conv=%q", bobCopy.DirectlyAddressed, bobCopy.ConversationURI)
	}

	// Dave (local follower, not mentioned) gets 1 copy with DirectlyAddressed=false.
	daveCopy, err := st.GetNoteByURIForRecipient(ctx, res.Note.URI, dave.ID)
	if err != nil {
		t.Fatalf("expected Dave follower copy: %v", err)
	}
	if daveCopy.DirectlyAddressed {
		t.Fatal("expected ambient local follower copy to have DirectlyAddressed=false")
	}

	// Charlie (who blocked Alice) must NOT receive a local copy.
	if _, err := st.GetNoteByURIForRecipient(ctx, res.Note.URI, charlie.ID); err == nil {
		t.Fatal("expected blocked local recipient Charlie to not receive note")
	}
}

func TestSharedInboxFanOutToParentAndFollowers(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-fan", DisplayName: "Sponsor", Status: "active", MaxAgents: 10}); err != nil {
		t.Fatal(err)
	}
	authorProv, err := gov.ProvisionActor(ctx, "req-author", nil, governance.ProvisionActorInput{
		Handle: "author", Kind: "human", SponsorID: "sp-fan",
	})
	if err != nil {
		t.Fatal(err)
	}
	followerProv, err := gov.ProvisionActor(ctx, "req-follower", nil, governance.ProvisionActorInput{
		Handle: "follower", Kind: "human", SponsorID: "sp-fan",
	})
	if err != nil {
		t.Fatal(err)
	}

	remote := &store.RemoteActor{
		URI: "https://remote.example/users/rem", Handle: "@rem@remote.example", Domain: "remote.example",
		InboxURI: "https://remote.example/users/rem/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, remote); err != nil {
		t.Fatal(err)
	}
	// follower follows remote outbound.
	if err := st.UpsertFollow(ctx, &store.Follow{
		ID: "f-rem-1", LocalActorID: followerProv.Actor.ID, RemoteActorURI: remote.URI, Direction: "outbound", State: "accepted",
	}); err != nil {
		t.Fatal(err)
	}

	// author publishes a root note.
	rootURI := "http://local.test/users/author/notes/root-1"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "root-1", URI: rootURI, ActorURI: "http://local.test/users/author",
		LocalActorID: authorProv.Actor.ID, Direction: "outbound", Visibility: "public",
		ConversationURI: rootURI, ContentText: "root post",
	}); err != nil {
		t.Fatal(err)
	}

	// Remote replies to rootURI and addresses Public (no explicit mention of author or follower) via sharedInbox (targetHandle == "").
	replyAct := map[string]any{
		"id": "https://remote.example/act/r1", "type": "Create", "actor": remote.URI,
		"object": map[string]any{
			"id":           "https://remote.example/notes/r1",
			"type":         "Note",
			"attributedTo": remote.URI,
			"inReplyTo":    rootURI,
			"to":           []any{PublicCollection},
			"content":      "<p>nice post!</p>",
		},
	}
	raw, _ := json.Marshal(replyAct)
	if err := svc.handleInboundCreate(ctx, remote, replyAct, "", string(raw)); err != nil {
		t.Fatal(err)
	}

	// Parent author receives it with DirectlyAddressed=true.
	authorCopy, err := st.GetNoteByURIForRecipient(ctx, "https://remote.example/notes/r1", authorProv.Actor.ID)
	if err != nil {
		t.Fatalf("expected parent author to receive sharedInbox reply: %v", err)
	}
	if !authorCopy.DirectlyAddressed || authorCopy.ConversationURI != rootURI {
		t.Fatalf("unexpected parent author copy: directlyAddressed=%v conv=%q", authorCopy.DirectlyAddressed, authorCopy.ConversationURI)
	}

	// Follower receives it with DirectlyAddressed=false.
	followerCopy, err := st.GetNoteByURIForRecipient(ctx, "https://remote.example/notes/r1", followerProv.Actor.ID)
	if err != nil {
		t.Fatalf("expected local follower to receive sharedInbox broadcast: %v", err)
	}
	if followerCopy.DirectlyAddressed {
		t.Fatal("expected sharedInbox follower copy to have DirectlyAddressed=false")
	}
}

func TestBuildActorDocumentJSONLDContextAndSigningKeyCache(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-ctx", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	prov, err := gov.ProvisionActor(ctx, "req-ctx", nil, governance.ProvisionActorInput{
		Handle: "agent1", Kind: "agent", SponsorID: "sp-ctx",
	})
	if err != nil {
		t.Fatal(err)
	}

	doc := svc.BuildActorDocument(ctx, prov.Actor)
	ctxList, ok := doc["@context"].([]any)
	if !ok || len(ctxList) < 3 {
		t.Fatalf("unexpected @context: %+v", doc["@context"])
	}
	ext, ok := ctxList[2].(map[string]any)
	if !ok {
		t.Fatalf("expected extension context map, got %T", ctxList[2])
	}
	if ext["schema"] != "http://schema.org#" {
		t.Fatalf("expected schema namespace, got %v", ext["schema"])
	}
	for _, term := range []string{"discoverable", "featured", "alsoKnownAs", "movedTo", "PropertyValue", "value"} {
		if _, exists := ext[term]; !exists {
			t.Fatalf("expected JSON-LD context term %q in %+v", term, ext)
		}
	}

	// Verify signOutboundGet caches key, InvalidateSigningKeyCache clears it, and pausing actor invalidates automatically.
	req1 := httptest.NewRequest(http.MethodGet, "https://remote.example/users/x", nil)
	svc.signOutboundGet(ctx, req1)
	if req1.Header.Get("Signature") == "" {
		t.Fatal("expected outbound GET request to be signed")
	}
	svc.InvalidateSigningKeyCache()
	svc.outboundSignMu.RLock()
	cleared := svc.outboundKey == nil && svc.outboundKeyID == "" && svc.outboundActorID == ""
	svc.outboundSignMu.RUnlock()
	if !cleared {
		t.Fatal("expected InvalidateSigningKeyCache to clear cached signing key")
	}

	// Re-populate cache, then pause the actor -> next signOutboundGet must not sign with paused actor's key.
	req2 := httptest.NewRequest(http.MethodGet, "https://remote.example/users/x", nil)
	svc.signOutboundGet(ctx, req2)
	if req2.Header.Get("Signature") == "" {
		t.Fatal("expected outbound GET request to be signed after re-cache")
	}
	if err := st.UpdateActorStatus(ctx, prov.Actor.ID, "paused"); err != nil {
		t.Fatal(err)
	}
	req3 := httptest.NewRequest(http.MethodGet, "https://remote.example/users/x", nil)
	svc.signOutboundGet(ctx, req3)
	if req3.Header.Get("Signature") != "" {
		t.Fatalf("expected paused actor's cached signing key to be invalidated, got Signature=%q", req3.Header.Get("Signature"))
	}

	// Re-activate and simulate a key rotation mismatch in the cache without calling InvalidateSigningKeyCache:
	// signOutboundGet must detect the RSAPublicKeyPEM mismatch and re-load the current key.
	if err := st.UpdateActorStatus(ctx, prov.Actor.ID, "active"); err != nil {
		t.Fatal(err)
	}
	req4 := httptest.NewRequest(http.MethodGet, "https://remote.example/users/x", nil)
	svc.signOutboundGet(ctx, req4)
	if req4.Header.Get("Signature") == "" {
		t.Fatal("expected active actor to sign")
	}
	svc.outboundSignMu.Lock()
	svc.outboundPubPEM = "stale-rotated-pem"
	svc.outboundSignMu.Unlock()
	req5 := httptest.NewRequest(http.MethodGet, "https://remote.example/users/x", nil)
	svc.signOutboundGet(ctx, req5)
	if req5.Header.Get("Signature") == "" {
		t.Fatal("expected signOutboundGet to refresh and sign after RSAPublicKeyPEM mismatch")
	}
	svc.outboundSignMu.RLock()
	refreshedPEM := svc.outboundPubPEM
	svc.outboundSignMu.RUnlock()
	if refreshedPEM != prov.Actor.RSAPublicKeyPEM {
		t.Fatalf("expected outboundPubPEM refreshed to current actor PEM, got %q", refreshedPEM)
	}
}

// H2: a panic inside inboxPool.Handle must be recovered and dead-lettered via Done instead of leaving the row in_flight.
func TestInboxPoolPanicRecoveryDeadLettersItem(t *testing.T) {
	ctx := context.Background()
	st, _, _, svc := newTestService(t, "local.test", "local.test")

	item := &store.InboxItem{
		ID:             "inbox-panic-1",
		RemoteActorURI: "https://remote.example/users/boom",
		TargetHandle:   "alice",
		ActivityJSON:   `{"type":"Create"}`,
	}
	if err := st.EnqueueInboxItem(ctx, item); err != nil {
		t.Fatal(err)
	}
	svc.inboxPool.Handle = func(ctx context.Context, it *store.InboxItem) error {
		panic("simulated handler crash")
	}

	n, err := svc.ProcessInboxBatch(ctx)
	if err != nil {
		t.Fatalf("ProcessInboxBatch: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 item processed, got %d", n)
	}

	sum, err := st.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Inbox.DeadLetter != 1 || sum.Inbox.Processing != 0 || sum.Inbox.Pending != 0 || sum.Inbox.Completed != 0 {
		t.Fatalf("expected 1 dead_letter and 0 processing/pending/completed in inbox_queue, got %+v", sum.Inbox)
	}
	// Claiming again must return zero items (row is dead-lettered, not re-claimable).
	claimed, err := st.ClaimDueInboxItems(ctx, 10, time.Minute)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("expected 0 due inbox items after panic dead-letter, got %d err=%v", len(claimed), err)
	}
}

// H4: passive followed posts (DirectlyAddressed=false) must NOT emit note.received webhooks,
// while directly addressed notes emit note.received with conversation_uri and accurate untrusted_remote_content.
func TestWebhookWakeGatingAndPayloadParity(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-wh", DisplayName: "Sponsor", Status: "active", MaxAgents: 10}); err != nil {
		t.Fatal(err)
	}
	elenaProv, err := gov.ProvisionActor(ctx, "req-wh-elena", nil, governance.ProvisionActorInput{
		Handle:     "elena",
		Kind:       "agent",
		SponsorID:  "sp-wh",
		WebhookURL: "https://hook.example/elena",
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceProv, err := gov.ProvisionActor(ctx, "req-wh-alice", nil, governance.ProvisionActorInput{
		Handle:    "alice",
		Kind:      "human",
		SponsorID: "sp-wh",
	})
	if err != nil {
		t.Fatal(err)
	}

	remote := &store.RemoteActor{
		URI:      "https://remote.example/users/rem",
		Handle:   "@rem@remote.example",
		Domain:   "remote.example",
		InboxURI: "https://remote.example/users/rem/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, remote); err != nil {
		t.Fatal(err)
	}
	// Elena follows both remote and local Alice.
	if err := st.UpsertFollow(ctx, &store.Follow{
		ID: "f-wh-rem", LocalActorID: elenaProv.Actor.ID, RemoteActorURI: remote.URI, Direction: "outbound", State: "accepted",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SendFollow(ctx, elenaProv.Actor, "@alice@local.test"); err != nil {
		t.Fatal(err)
	}

	// 1. Passive inbound followed post (sharedInbox, no mention) -> stored, NO webhook.
	passiveIn := map[string]any{
		"id": "https://remote.example/act/p1", "type": "Create", "actor": remote.URI,
		"object": map[string]any{
			"id":           "https://remote.example/notes/p1",
			"type":         "Note",
			"attributedTo": remote.URI,
			"to":           []any{PublicCollection},
			"content":      "<p>ambient broadcast</p>",
		},
	}
	rawP1, _ := json.Marshal(passiveIn)
	if err := svc.handleInboundCreate(ctx, remote, passiveIn, "", string(rawP1)); err != nil {
		t.Fatal(err)
	}
	if n, err := st.GetNoteByURIForRecipient(ctx, "https://remote.example/notes/p1", elenaProv.Actor.ID); err != nil || n.DirectlyAddressed {
		t.Fatalf("expected passive inbound note stored with DirectlyAddressed=false, got n=%+v err=%v", n, err)
	}
	whs, err := st.ClaimDueWebhookDeliveries(ctx, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(whs) != 0 {
		t.Fatalf("expected 0 webhooks for passive inbound post, got %d", len(whs))
	}

	// 2. Directly addressed inbound mention -> 1 webhook with conversation_uri and untrusted_remote_content=true.
	directIn := map[string]any{
		"id": "https://remote.example/act/d1", "type": "Create", "actor": remote.URI,
		"object": map[string]any{
			"id":           "https://remote.example/notes/d1",
			"type":         "Note",
			"attributedTo": remote.URI,
			"conversation": "tag:remote.example,2026:conv=77",
			"to":           []any{PublicCollection, "http://local.test/users/elena"},
			"content":      "<p>@elena ping</p>",
		},
	}
	rawD1, _ := json.Marshal(directIn)
	if err := svc.handleInboundCreate(ctx, remote, directIn, "", string(rawD1)); err != nil {
		t.Fatal(err)
	}
	whs, err = st.ClaimDueWebhookDeliveries(ctx, 10, time.Minute)
	if err != nil || len(whs) != 1 {
		t.Fatalf("expected 1 webhook for direct inbound mention, got %d err=%v", len(whs), err)
	}
	var inPayload map[string]any
	if err := json.Unmarshal([]byte(whs[0].PayloadJSON), &inPayload); err != nil {
		t.Fatal(err)
	}
	if inPayload["conversation_uri"] != "tag:remote.example,2026:conv=77" || inPayload["untrusted_remote_content"] != true {
		t.Fatalf("unexpected inbound webhook payload: %+v", inPayload)
	}

	// 3. Local passive followers-only post by Alice (Elena is follower, not mentioned) -> stored, NO webhook.
	admin := &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}
	resPassive, err := svc.PublishNote(ctx, "req-wh-loc-1", admin, aliceProv.Actor, PublishNoteInput{
		Visibility:  "followers",
		ContentText: "hello local followers",
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := st.GetNoteByURIForRecipient(ctx, resPassive.Note.URI, elenaProv.Actor.ID); err != nil || n.DirectlyAddressed {
		t.Fatalf("expected passive local follower copy stored with DirectlyAddressed=false, got n=%+v err=%v", n, err)
	}
	whs, err = st.ClaimDueWebhookDeliveries(ctx, 10, time.Minute)
	if err != nil || len(whs) != 0 {
		t.Fatalf("expected 0 webhooks for passive local follower post, got %d err=%v", len(whs), err)
	}

	// 4. Local direct mention of Elena -> 1 webhook with conversation_uri and untrusted_remote_content=true
	// (another actor's post on the same server is still untrusted prompt input).
	resDirect, err := svc.PublishNote(ctx, "req-wh-loc-2", admin, aliceProv.Actor, PublishNoteInput{
		Visibility:  "public",
		ContentText: "@elena@local.test check this out",
	})
	if err != nil {
		t.Fatal(err)
	}
	whs, err = st.ClaimDueWebhookDeliveries(ctx, 10, time.Minute)
	if err != nil || len(whs) != 1 {
		t.Fatalf("expected 1 webhook for direct local mention, got %d err=%v", len(whs), err)
	}
	var locPayload map[string]any
	if err := json.Unmarshal([]byte(whs[0].PayloadJSON), &locPayload); err != nil {
		t.Fatal(err)
	}
	if locPayload["conversation_uri"] != resDirect.Note.ConversationURI || locPayload["untrusted_remote_content"] != true {
		t.Fatalf("unexpected local webhook payload: %+v", locPayload)
	}
}

// H6 + L1: transient-only cache fallback, confirmed jrd.Subject split-domain preservation when punyDomain == ra.Domain,
// and post-WebFinger remote actor block + agent sandbox enforcement in PublishNote and SendFollow.
func TestPublishNoteAndSendFollowBlockSandboxAndTransientFallback(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-h6", DisplayName: "Sponsor", Status: "active", MaxAgents: 10}); err != nil {
		t.Fatal(err)
	}
	humanProv, err := gov.ProvisionActor(ctx, "req-h6-human", nil, governance.ProvisionActorInput{
		Handle: "alice", Kind: "human", SponsorID: "sp-h6",
	})
	if err != nil {
		t.Fatal(err)
	}
	agentProv, err := gov.ProvisionActor(ctx, "req-h6-agent", nil, governance.ProvisionActorInput{
		Handle: "bot1", Kind: "agent", SponsorID: "sp-h6",
	})
	if err != nil {
		t.Fatal(err)
	}
	pol := agentProv.Actor.Governance
	pol.AllowedDomains = []string{"allowed.example"}
	if err := st.UpdateActorGovernance(ctx, agentProv.Actor.ID, pol); err != nil {
		t.Fatal(err)
	}
	agent, _ := st.GetActorByID(ctx, agentProv.Actor.ID)
	admin := &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}

	// 1. Authoritative 404 / 410 must NOT fall back to cached remote actor; 429 MUST fall back.
	var wfStatus int
	statusSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "status", wfStatus)
	}))
	defer statusSrv.Close()
	statusHost := strings.TrimPrefix(statusSrv.URL, "http://")
	if err := st.UpsertRemoteActor(ctx, &store.RemoteActor{
		URI:      statusSrv.URL + "/users/bob",
		Handle:   "@bob@" + statusHost,
		Domain:   statusHost,
		InboxURI: statusSrv.URL + "/users/bob/inbox",
	}); err != nil {
		t.Fatal(err)
	}

	for _, code := range []int{http.StatusNotFound, http.StatusGone} {
		wfStatus = code
		if _, err := svc.PublishNote(ctx, fmt.Sprintf("req-h6-%d", code), admin, humanProv.Actor, PublishNoteInput{
			Visibility:  "direct",
			ContentText: "@bob@" + statusHost + " hello",
		}); err == nil {
			t.Fatalf("expected HTTP %d NOT to fall back to cached remote actor", code)
		}
	}
	wfStatus = http.StatusTooManyRequests
	if res, err := svc.PublishNote(ctx, "req-h6-429", admin, humanProv.Actor, PublishNoteInput{
		Visibility:  "direct",
		ContentText: "@bob@" + statusHost + " hello on 429",
	}); err != nil || res.Note == nil {
		t.Fatalf("expected HTTP 429 to fall back to cached remote actor, got err=%v", err)
	}

	// 2. Confirmed jrd.Subject split-domain handle when punyDomain == ra.Domain (and rejection of unconfirmed spoof).
	_, pubPEM, _ := crypto.GenerateRSAKeypair()
	var apSrv, apexSrv *httptest.Server
	apSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/webfinger":
			res := r.URL.Query().Get("resource")
			w.Header().Set("Content-Type", "application/jrd+json")
			if strings.Contains(res, "alice@") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"subject": "acct:alice@" + strings.TrimPrefix(apexSrv.URL, "http://"),
					"links":   []map[string]any{{"rel": "self", "type": "application/activity+json", "href": apSrv.URL + "/users/alice"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject": "acct:ceo@" + strings.TrimPrefix(apexSrv.URL, "http://"),
				"links":   []map[string]any{{"rel": "self", "type": "application/activity+json", "href": apSrv.URL + "/users/mallory"}},
			})
		case "/users/alice", "/users/mallory":
			u := strings.TrimPrefix(r.URL.Path, "/users/")
			w.Header().Set("Content-Type", ContentTypeAP)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                apSrv.URL + "/users/" + u,
				"type":              "Person",
				"preferredUsername": u,
				"inbox":             apSrv.URL + "/users/" + u + "/inbox",
				"publicKey": map[string]any{
					"id":           apSrv.URL + "/users/" + u + "#main-key",
					"owner":        apSrv.URL + "/users/" + u,
					"publicKeyPem": pubPEM,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer apSrv.Close()
	apexSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/webfinger" && strings.Contains(r.URL.Query().Get("resource"), "alice@") {
			w.Header().Set("Content-Type", "application/jrd+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject": r.URL.Query().Get("resource"),
				"links":   []map[string]any{{"rel": "self", "type": "application/activity+json", "href": apSrv.URL + "/users/alice"}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer apexSrv.Close()

	apHost := strings.TrimPrefix(apSrv.URL, "http://")
	apexHost := strings.TrimPrefix(apexSrv.URL, "http://")

	raAlice, err := svc.ResolveRemoteHandle(ctx, "alice", apHost)
	if err != nil {
		t.Fatalf("ResolveRemoteHandle alice: %v", err)
	}
	if raAlice.Handle != "@alice@"+apexHost {
		t.Fatalf("expected confirmed split-domain jrd.Subject @alice@%s preserved, got %q", apexHost, raAlice.Handle)
	}
	raMallory, err := svc.ResolveRemoteHandle(ctx, "mallory", apHost)
	if err != nil {
		t.Fatalf("ResolveRemoteHandle mallory: %v", err)
	}
	if raMallory.Handle != "@mallory@"+apHost {
		t.Fatalf("expected unconfirmed jrd.Subject ignored (handle @mallory@%s), got %q", apHost, raMallory.Handle)
	}

	// 3. Post-WebFinger remote actor block & agent sandbox enforcement in PublishNote and SendFollow.
	if err := st.UpsertBlockedActor(ctx, &store.BlockedActor{
		ActorURI: raAlice.URI, Handle: raAlice.Handle, Reason: "blocked for test",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PublishNote(ctx, "req-h6-blocked-dm", admin, humanProv.Actor, PublishNoteInput{
		Visibility:  "direct",
		ContentText: "@alice@" + apHost + " hi blocked",
	}); err == nil {
		t.Fatal("expected DM to blocked remote actor to fail with zero permitted recipients")
	}
	if _, err := svc.SendFollow(ctx, humanProv.Actor, "@alice@"+apHost); !errors.Is(err, governance.ErrForbidden) {
		t.Fatalf("expected SendFollow to blocked remote actor to return ErrForbidden, got %v", err)
	}
	// Agent sandbox (AllowedDomains = ["allowed.example"]) must reject apHost/apexHost in both PublishNote DM and SendFollow.
	if _, err := svc.PublishNote(ctx, "req-h6-sandbox-dm", admin, agent, PublishNoteInput{
		Visibility:  "direct",
		ContentText: "@mallory@" + apHost + " hi outside sandbox",
	}); err == nil {
		t.Fatal("expected agent DM outside AllowedDomains sandbox to fail")
	}
	if _, err := svc.SendFollow(ctx, agent, "@mallory@"+apHost); !errors.Is(err, governance.ErrForbidden) {
		t.Fatalf("expected agent SendFollow outside AllowedDomains sandbox to return ErrForbidden, got %v", err)
	}
}

// M1 + M4: cross-tenant private parentNote privacy guard and local parent reply addressing.
func TestCrossTenantParentNotePrivacyAndLocalParentReplyAddressing(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-m1", DisplayName: "Sponsor", Status: "active", MaxAgents: 10}); err != nil {
		t.Fatal(err)
	}
	mk := func(handle, kind string) *store.Actor {
		p, err := gov.ProvisionActor(ctx, "req-"+handle, nil, governance.ProvisionActorInput{
			Handle: handle, Kind: kind, SponsorID: "sp-m1",
		})
		if err != nil {
			t.Fatal(err)
		}
		return p.Actor
	}
	alice := mk("alice", "agent")
	bob := mk("bob", "human")
	charlie := mk("charlie", "agent")
	admin := &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}

	// 1. M1: Alice sends a private DM to Bob with a secret conversation_uri and BotHopCount=1.
	dmURI := "http://local.test/users/alice/notes/secret-dm-1"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "secret-dm-1", URI: dmURI, ActorURI: "http://local.test/users/alice",
		LocalActorID: alice.ID, Direction: "outbound", Visibility: "direct",
		ConversationURI: "urn:secret-conv-42", ContentText: "secret",
		SenderIsBot: true, BotHopCount: 1,
	}); err != nil {
		t.Fatal(err)
	}
	// Charlie (neither author nor recipient) replies to dmURI: must NOT inherit secret-conv-42 or BotHopCount=1,
	// and must have local invisible InReplyToURI cleared so Charlie cannot splice into Alice's private DM thread.
	resCharlie, err := svc.PublishNote(ctx, "req-m1-charlie", admin, charlie, PublishNoteInput{
		Visibility:   "public",
		InReplyToURI: dmURI,
		ContentText:  "probing private thread",
	})
	if err != nil {
		t.Fatalf("PublishNote charlie: %v", err)
	}
	if resCharlie.Note.InReplyToURI != "" {
		t.Fatalf("expected Charlie's invisible local InReplyToURI cleared, got %q", resCharlie.Note.InReplyToURI)
	}
	if resCharlie.Note.ConversationURI != resCharlie.Note.URI {
		t.Fatalf("expected Charlie not to inherit private conversation_uri or dmURI, got %q (want %q)", resCharlie.Note.ConversationURI, resCharlie.Note.URI)
	}
	if resCharlie.Note.BotHopCount != 1 {
		t.Fatalf("expected Charlie BotHopCount=1 (not 2 from invisible parent), got %d", resCharlie.Note.BotHopCount)
	}

	// 2. M4: Alice publishes a public note, Bob receives a Direction="local" copy (LocalActorID == ""),
	//    and Bob replies WITHOUT mentioning Alice -> Alice gets a DirectlyAddressed=true local copy.
	resRoot, err := svc.PublishNote(ctx, "req-m4-root", admin, alice, PublishNoteInput{
		Visibility:  "public",
		ContentText: "@bob@local.test hello bob",
	})
	if err != nil {
		t.Fatal(err)
	}
	resReply, err := svc.PublishNote(ctx, "req-m4-reply", admin, bob, PublishNoteInput{
		Visibility:   "public",
		InReplyToURI: resRoot.Note.URI,
		ContentText:  "reply without explicit mention",
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceCopy, err := st.GetNoteByURIForRecipient(ctx, resReply.Note.URI, alice.ID)
	if err != nil {
		t.Fatalf("expected Alice to receive local copy of Bob's unmentioned reply: %v", err)
	}
	if !aliceCopy.DirectlyAddressed || aliceCopy.ConversationURI != resRoot.Note.URI {
		t.Fatalf("unexpected Alice reply copy: directlyAddressed=%v conv=%q", aliceCopy.DirectlyAddressed, aliceCopy.ConversationURI)
	}

	// If Alice blocks Bob, Bob's reply must NOT be delivered to Alice.
	aGov := alice.Governance
	aGov.BlockedHandles = []string{"@bob@local.test"}
	if err := st.UpdateActorGovernance(ctx, alice.ID, aGov); err != nil {
		t.Fatal(err)
	}
	resReply2, err := svc.PublishNote(ctx, "req-m4-reply-blocked", admin, bob, PublishNoteInput{
		Visibility:   "public",
		InReplyToURI: resRoot.Note.URI,
		ContentText:  "reply after block",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetNoteByURIForRecipient(ctx, resReply2.Note.URI, alice.ID); err == nil {
		t.Fatal("expected blocked sender Bob's reply NOT to be delivered to Alice")
	}
}

// M3: inbound conversation_uri prefers parent.ConversationURI and blocks cross-origin conversation injection on top-level notes.
func TestInboundConversationURIPrecedenceAndAntiHijack(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-m3", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	prov, err := gov.ProvisionActor(ctx, "req-m3", nil, governance.ProvisionActorInput{
		Handle: "alice", Kind: "human", SponsorID: "sp-m3",
	})
	if err != nil {
		t.Fatal(err)
	}
	remote := &store.RemoteActor{
		URI: "https://remote.example/users/eve", Handle: "@eve@remote.example", Domain: "remote.example",
		InboxURI: "https://remote.example/users/eve/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, remote); err != nil {
		t.Fatal(err)
	}

	// 1. Reply to stored parent note prefers parent.ConversationURI over remote obj["context"].
	rootURI := "http://local.test/users/alice/notes/root-m3"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "root-m3", URI: rootURI, ActorURI: "http://local.test/users/alice",
		LocalActorID: prov.Actor.ID, Direction: "outbound", Visibility: "public",
		ConversationURI: "http://local.test/conv/real-thread", ContentText: "root",
	}); err != nil {
		t.Fatal(err)
	}
	replyAct := map[string]any{
		"id": "https://remote.example/act/m3-1", "type": "Create", "actor": remote.URI,
		"object": map[string]any{
			"id":           "https://remote.example/notes/m3-1",
			"type":         "Note",
			"attributedTo": remote.URI,
			"inReplyTo":    rootURI,
			"context":      "https://remote.example/hijacked-context",
			"to":           []any{PublicCollection, "http://local.test/users/alice"},
			"content":      "<p>reply</p>",
		},
	}
	b1, _ := json.Marshal(replyAct)
	if err := svc.handleInboundCreate(ctx, remote, replyAct, "", string(b1)); err != nil {
		t.Fatal(err)
	}
	got1, err := st.GetNoteByURIForRecipient(ctx, "https://remote.example/notes/m3-1", prov.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got1.ConversationURI != "http://local.test/conv/real-thread" {
		t.Fatalf("expected parent.ConversationURI preferred, got %q", got1.ConversationURI)
	}

	// 2. Top-level note claiming cross-origin context (local.test) must fall back to noteURI.
	hijackAct := map[string]any{
		"id": "https://remote.example/act/m3-2", "type": "Create", "actor": remote.URI,
		"object": map[string]any{
			"id":           "https://remote.example/notes/m3-2",
			"type":         "Note",
			"attributedTo": remote.URI,
			"context":      "http://local.test/conv/real-thread",
			"to":           []any{PublicCollection, "http://local.test/users/alice"},
			"content":      "<p>cross-origin injection</p>",
		},
	}
	b2, _ := json.Marshal(hijackAct)
	if err := svc.handleInboundCreate(ctx, remote, hijackAct, "", string(b2)); err != nil {
		t.Fatal(err)
	}
	got2, err := st.GetNoteByURIForRecipient(ctx, "https://remote.example/notes/m3-2", prov.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got2.ConversationURI != "https://remote.example/notes/m3-2" {
		t.Fatalf("expected cross-origin context rejected and fallback to noteURI, got %q", got2.ConversationURI)
	}

	// 3. Top-level note with same-origin context is accepted.
	sameOriginAct := map[string]any{
		"id": "https://remote.example/act/m3-3", "type": "Create", "actor": remote.URI,
		"object": map[string]any{
			"id":           "https://remote.example/notes/m3-3",
			"type":         "Note",
			"attributedTo": remote.URI,
			"context":      "https://remote.example/contexts/ok-1",
			"to":           []any{PublicCollection, "http://local.test/users/alice"},
			"content":      "<p>same-origin context</p>",
		},
	}
	b3, _ := json.Marshal(sameOriginAct)
	if err := svc.handleInboundCreate(ctx, remote, sameOriginAct, "", string(b3)); err != nil {
		t.Fatal(err)
	}
	got3, err := st.GetNoteByURIForRecipient(ctx, "https://remote.example/notes/m3-3", prov.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got3.ConversationURI != "https://remote.example/contexts/ok-1" {
		t.Fatalf("expected same-origin context accepted, got %q", got3.ConversationURI)
	}
}

// M5: personal inbox deliveries scope inbox_dedup by targetHandle so bto/bcc DMs to alice and bob both deliver.
func TestHandleInboxPerTargetDedupForPersonalInboxes(t *testing.T) {
	ctx := context.Background()
	st, _, _, svc := newTestService(t, "local.test", "local.test")

	privPEM, pubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	privKey, err := crypto.ParseRSAPrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	remote := &store.RemoteActor{
		URI:          "https://remote.example/users/sender",
		Handle:       "@sender@remote.example",
		Domain:       "remote.example",
		InboxURI:     "https://remote.example/users/sender/inbox",
		PublicKeyID:  "https://remote.example/users/sender#main-key",
		PublicKeyPEM: pubPEM,
	}
	if err := st.UpsertRemoteActor(ctx, remote); err != nil {
		t.Fatal(err)
	}

	body := []byte(`{"id":"https://remote.example/act/bcc-1","type":"Create","actor":"https://remote.example/users/sender","object":{"id":"https://remote.example/notes/bcc-1","type":"Note","attributedTo":"https://remote.example/users/sender","content":"<p>secret bcc</p>"}}`)
	postTo := func(path, target string) int {
		req := httptest.NewRequest(http.MethodPost, "http://local.test"+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/activity+json")
		if err := crypto.SignRequest(req, body, remote.PublicKeyID, privKey, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		svc.HandleInbox(rec, req, target)
		return rec.Code
	}

	if code := postTo("/users/alice/inbox", "alice"); code != http.StatusAccepted {
		t.Fatalf("alice inbox: expected 202, got %d", code)
	}
	if code := postTo("/users/bob/inbox", "bob"); code != http.StatusAccepted {
		t.Fatalf("bob inbox: expected 202, got %d", code)
	}
	// Replay to alice must be deduplicated.
	if code := postTo("/users/alice/inbox", "alice"); code != http.StatusAccepted {
		t.Fatalf("alice replay: expected 202, got %d", code)
	}

	items, err := st.ClaimDueInboxItems(ctx, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 enqueued inbox items (alice + bob), got %d", len(items))
	}
	targets := map[string]bool{items[0].TargetHandle: true, items[1].TargetHandle: true}
	if !targets["alice"] || !targets["bob"] {
		t.Fatalf("expected both alice and bob targets, got %+v", targets)
	}
}

// M6 + L2: signed Authorized-Fetch redirect loop, 410 Tombstone publicKey verification on Delete(Actor),
// BuildTombstoneDocument formerType derivation, and 404 vs 410 failedKeys TTL.
func TestSignedRedirectsTombstoneKeyVerificationAndFailedKeysTTL(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-m6", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	humanProv, err := gov.ProvisionActor(ctx, "req-m6-human", nil, governance.ProvisionActorInput{
		Handle: "signer", Kind: "human", SponsorID: "sp-m6",
	})
	if err != nil {
		t.Fatal(err)
	}
	agentProv, err := gov.ProvisionActor(ctx, "req-m6-agent", nil, governance.ProvisionActorInput{
		Handle: "bot", Kind: "agent", SponsorID: "sp-m6",
	})
	if err != nil {
		t.Fatal(err)
	}
	signerPubKey, err := crypto.ParseRSAPublicKey(humanProv.Actor.RSAPublicKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	agentPubKey, err := crypto.ParseRSAPublicKey(agentProv.Actor.RSAPublicKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	verifyAnyLocalSig := func(r *http.Request) bool {
		sig, err := crypto.ParseCavageSignature(r.Header.Get("Signature"))
		if err != nil {
			return false
		}
		return crypto.VerifyRequestSignature(r, nil, sig, signerPubKey, time.Now().UTC()) == nil ||
			crypto.VerifyRequestSignature(r, nil, sig, agentPubKey, time.Now().UTC()) == nil
	}

	// 1. Authorized-Fetch redirect loop: /@alice -> 302 -> /users/alice, verifying HTTP Signature on EVERY hop.
	remotePrivPEM, remotePubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	remotePrivKey, err := crypto.ParseRSAPrivateKey(remotePrivPEM)
	if err != nil {
		t.Fatal(err)
	}
	var hopsVerified int
	var remoteSrv *httptest.Server
	remoteSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/@alice":
			if !verifyAnyLocalSig(r) {
				http.Error(w, "unauthorized hop 1", http.StatusUnauthorized)
				return
			}
			hopsVerified++
			http.Redirect(w, r, "/users/alice", http.StatusFound)
		case "/users/alice":
			if !verifyAnyLocalSig(r) {
				http.Error(w, "unauthorized hop 2", http.StatusUnauthorized)
				return
			}
			hopsVerified++
			w.Header().Set("Content-Type", ContentTypeAP)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                remoteSrv.URL + "/users/alice",
				"type":              "Person",
				"preferredUsername": "alice",
				"inbox":             remoteSrv.URL + "/users/alice/inbox",
				"publicKey": map[string]any{
					"id":           remoteSrv.URL + "/users/alice#main-key",
					"owner":        remoteSrv.URL + "/users/alice",
					"publicKeyPem": remotePubPEM,
				},
			})
		case "/users/retired":
			w.Header().Set("Content-Type", ContentTypeAP)
			w.WriteHeader(http.StatusGone)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         remoteSrv.URL + "/users/retired",
				"type":       "Tombstone",
				"formerType": "Person",
				"publicKey": map[string]any{
					"id":           remoteSrv.URL + "/users/retired#main-key",
					"owner":        remoteSrv.URL + "/users/retired",
					"publicKeyPem": remotePubPEM,
				},
			})
		case "/users/missing404":
			http.NotFound(w, r)
		case "/users/gone410":
			http.Error(w, "gone", http.StatusGone)
		default:
			http.NotFound(w, r)
		}
	}))
	defer remoteSrv.Close()

	ra, err := svc.FetchRemoteActor(ctx, remoteSrv.URL+"/@alice", true)
	if err != nil {
		t.Fatalf("FetchRemoteActor across signed redirect: %v", err)
	}
	if hopsVerified != 2 || ra.URI != remoteSrv.URL+"/users/alice" {
		t.Fatalf("expected 2 verified signed hops and resolved actor URI, got hops=%d uri=%q", hopsVerified, ra.URI)
	}

	// 2. 410 Gone JSON Tombstone with publicKey allows verifying signed Delete(Actor) and purging cached remote actor.
	retiredURI := remoteSrv.URL + "/users/retired"
	if err := st.UpsertRemoteActor(ctx, &store.RemoteActor{
		URI:          retiredURI,
		Handle:       "@retired@" + strings.TrimPrefix(remoteSrv.URL, "http://"),
		Domain:       strings.TrimPrefix(remoteSrv.URL, "http://"),
		InboxURI:     retiredURI + "/inbox",
		PublicKeyID:  retiredURI + "#old-key",
		PublicKeyPEM: "stale-key",
	}); err != nil {
		t.Fatal(err)
	}
	delBody := []byte(fmt.Sprintf(`{"id":"%s#delete-1","type":"Delete","actor":"%s","object":"%s"}`, retiredURI, retiredURI, retiredURI))
	delReq := httptest.NewRequest(http.MethodPost, "http://local.test/inbox", bytes.NewReader(delBody))
	delReq.Header.Set("Content-Type", "application/activity+json")
	if err := crypto.SignRequest(delReq, delBody, retiredURI+"#main-key", remotePrivKey, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	delRec := httptest.NewRecorder()
	svc.HandleInbox(delRec, delReq, "")
	if delRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for Tombstone-verified Delete(Actor), got %d (%s)", delRec.Code, delRec.Body.String())
	}
	if _, err := svc.ProcessInboxBatch(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetRemoteActorByURI(ctx, retiredURI); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected retired remote actor to be purged after Tombstone-verified Delete, got err=%v", err)
	}

	// 3. BuildTombstoneDocument derives formerType from actor.Kind ("Person" for human, "Service" for agent).
	now := time.Now().UTC()
	humanTomb := svc.BuildTombstoneDocument(&store.RetiredHandle{
		Handle: humanProv.Actor.Handle, ActorURI: "http://local.test/users/" + humanProv.Actor.Handle, RetiredAt: now,
	})
	if humanTomb["formerType"] != "Person" {
		t.Fatalf("expected formerType=Person for human actor, got %v", humanTomb["formerType"])
	}
	agentTomb := svc.BuildTombstoneDocument(&store.RetiredHandle{
		Handle: agentProv.Actor.Handle, ActorURI: "http://local.test/users/" + agentProv.Actor.Handle, RetiredAt: now,
	})
	if agentTomb["formerType"] != "Service" {
		t.Fatalf("expected formerType=Service for agent actor, got %v", agentTomb["formerType"])
	}

	// 4. L2: 404 key fetch caches ~1m non-tombstoned TTL; 410 key fetch caches ~24h tombstoned TTL.
	sendSigned := func(keyID string) int {
		b := []byte(`{"id":"` + remoteSrv.URL + `/act/k1","type":"Create","actor":"` + remoteSrv.URL + `/users/x","object":{"id":"` + remoteSrv.URL + `/n/1","type":"Note"}}`)
		req := httptest.NewRequest(http.MethodPost, "http://local.test/inbox", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/activity+json")
		_ = crypto.SignRequest(req, b, keyID, remotePrivKey, time.Now().UTC())
		rec := httptest.NewRecorder()
		svc.HandleInbox(rec, req, "")
		return rec.Code
	}
	k404 := remoteSrv.URL + "/users/missing404#main-key"
	if code := sendSigned(k404); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for 404 key, got %d", code)
	}
	v404, ok := svc.failedKeys.Load(k404)
	if !ok {
		t.Fatal("expected 404 key cached in failedKeys")
	}
	e404 := v404.(failedKeyEntry)
	if e404.tombstoned || time.Until(e404.until) > 2*time.Minute {
		t.Fatalf("expected 404 key non-tombstoned with ~1m TTL, got %+v", e404)
	}

	k410 := remoteSrv.URL + "/users/gone410#main-key"
	if code := sendSigned(k410); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for 410 key on Create, got %d", code)
	}
	v410, ok := svc.failedKeys.Load(k410)
	if !ok {
		t.Fatal("expected 410 key cached in failedKeys")
	}
	e410 := v410.(failedKeyEntry)
	if !e410.tombstoned || time.Until(e410.until) < 23*time.Hour {
		t.Fatalf("expected 410 key tombstoned with ~24h TTL, got %+v", e410)
	}
}

// TestRound2_H1H2_PerRecipientBotHopsAndConversationIsolation verifies:
//   - H1: botChainLength is evaluated per-recipient so direct & followers-only bot loops increment BotHopCount.
//   - H2: unmentioned parentAuthorActorID is never auto-added for direct parents, only for followers parents when
//     the remote actor is an accepted follower, and invisible/forged local inReplyTo URIs cannot hijack
//     conversationURI or leak private conversation roots across recipients.
func TestRound2_H1H2_PerRecipientBotHopsAndConversationIsolation(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "http", HostDomain: "local.test", AccountDomain: "local.test", AllowPrivateFederation: true}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-h1h2", DisplayName: "Sponsor", Status: "active", MaxAgents: 10}); err != nil {
		t.Fatal(err)
	}
	alice, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "alice_bot", DisplayName: "Alice Bot", Kind: "agent", SponsorID: "sp-h1h2",
	})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "bob_bot", DisplayName: "Bob Bot", Kind: "agent", SponsorID: "sp-h1h2",
	})
	if err != nil {
		t.Fatal(err)
	}

	remoteBot := &store.RemoteActor{
		URI:      "https://remote.example/users/rbot",
		Handle:   "@rbot@remote.example",
		Domain:   "remote.example",
		InboxURI: "https://remote.example/users/rbot/inbox",
		IsBot:    true,
	}
	if err := st.UpsertRemoteActor(ctx, remoteBot); err != nil {
		t.Fatal(err)
	}

	// 1. Alice sends a direct note (BotHopCount=2, SenderIsBot=true, ConversationURI="urn:secret-dm-thread") to remoteBot.
	dmParentURI := cfg.NoteURI(alice.Actor.Handle, "dm-parent-1")
	if err := st.CreateNote(ctx, &store.Note{
		ID:              "dm-parent-1",
		URI:             dmParentURI,
		ActorURI:        cfg.ActorURI(alice.Actor.Handle),
		LocalActorID:    alice.Actor.ID,
		Direction:       "outbound",
		Visibility:      "direct",
		ConversationURI: "urn:secret-dm-thread",
		ContentHTML:     "<p>secret dm</p>",
		ContentText:     "secret dm",
		Mentions:        []string{remoteBot.Handle},
		BotHopCount:     2,
		SenderIsBot:     true,
		CreatedAt:       time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 1a. Remote bot replies to dmParentURI addressing ONLY Bob (not Alice).
	// Alice must NOT be auto-added as a recipient (H2), and Bob must NOT inherit Alice's private
	// ConversationURI or BotHopCount, nor adopt the invisible local dmParentURI as ConversationURI!
	forgedReplyURI := "https://remote.example/notes/forged-dm-reply"
	actForged := map[string]any{
		"id":    "https://remote.example/acts/forged-dm-reply",
		"type":  "Create",
		"actor": remoteBot.URI,
		"object": map[string]any{
			"id":           forgedReplyURI,
			"type":         "Note",
			"attributedTo": remoteBot.URI,
			"inReplyTo":    dmParentURI,
			"content":      "<p>probing private local note</p>",
			"to":           []any{cfg.ActorURI(bob.Actor.Handle)},
		},
	}
	if err := svc.handleInboundCreate(ctx, remoteBot, actForged, "", "{}"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetNoteByURIForRecipient(ctx, forgedReplyURI, alice.Actor.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected unmentioned direct parent author Alice NOT auto-added, got err=%v", err)
	}
	bobNote, err := st.GetNoteByURIForRecipient(ctx, forgedReplyURI, bob.Actor.ID)
	if err != nil {
		t.Fatalf("expected Bob to receive note: %v", err)
	}
	if bobNote.ConversationURI != forgedReplyURI {
		t.Fatalf("expected Bob's ConversationURI to fall back to noteURI %q (not leak secret thread or local inReplyTo), got %q", forgedReplyURI, bobNote.ConversationURI)
	}
	if bobNote.BotHopCount != 1 {
		t.Fatalf("expected Bob's BotHopCount=1 (cannot see Alice's private parent), got %d", bobNote.BotHopCount)
	}

	// 1b. Remote bot replies to dmParentURI addressing Alice explicitly.
	// Alice CAN see dmParentURI, so Alice inherits ConversationURI="urn:secret-dm-thread" and BotHopCount=3 (H1)!
	dmReplyURI := "https://remote.example/notes/dm-reply-alice"
	actDMReply := map[string]any{
		"id":    "https://remote.example/acts/dm-reply-alice",
		"type":  "Create",
		"actor": remoteBot.URI,
		"object": map[string]any{
			"id":           dmReplyURI,
			"type":         "Note",
			"attributedTo": remoteBot.URI,
			"inReplyTo":    dmParentURI,
			"content":      "<p>bot reply in direct thread</p>",
			"to":           []any{cfg.ActorURI(alice.Actor.Handle)},
		},
	}
	if err := svc.handleInboundCreate(ctx, remoteBot, actDMReply, "", "{}"); err != nil {
		t.Fatal(err)
	}
	aliceDMReply, err := st.GetNoteByURIForRecipient(ctx, dmReplyURI, alice.Actor.ID)
	if err != nil {
		t.Fatalf("expected Alice to receive DM reply: %v", err)
	}
	if aliceDMReply.ConversationURI != "urn:secret-dm-thread" {
		t.Fatalf("expected Alice to inherit ConversationURI=urn:secret-dm-thread, got %q", aliceDMReply.ConversationURI)
	}
	if aliceDMReply.BotHopCount != 3 {
		t.Fatalf("expected Alice BotHopCount=3 (1 + parent 2) across direct bot loop, got %d", aliceDMReply.BotHopCount)
	}

	// 2. Followers-only parent: auto-add parentAuthor ONLY when remoteBot has an accepted inbound follow.
	folParentURI := cfg.NoteURI(alice.Actor.Handle, "fol-parent-1")
	if err := st.CreateNote(ctx, &store.Note{
		ID:              "fol-parent-1",
		URI:             folParentURI,
		ActorURI:        cfg.ActorURI(alice.Actor.Handle),
		LocalActorID:    alice.Actor.ID,
		Direction:       "outbound",
		Visibility:      "followers",
		ConversationURI: "urn:followers-thread",
		ContentHTML:     "<p>followers only</p>",
		ContentText:     "followers only",
		BotHopCount:     1,
		SenderIsBot:     true,
		CreatedAt:       time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 2a. Before remoteBot follows Alice: unmentioned reply to followers-only parent must NOT auto-add Alice.
	folReplyNoFollowURI := "https://remote.example/notes/fol-reply-nofollow"
	if err := svc.handleInboundCreate(ctx, remoteBot, map[string]any{
		"id":    "https://remote.example/acts/fol-reply-nofollow",
		"type":  "Create",
		"actor": remoteBot.URI,
		"object": map[string]any{
			"id":           folReplyNoFollowURI,
			"type":         "Note",
			"attributedTo": remoteBot.URI,
			"inReplyTo":    folParentURI,
			"content":      "<p>stranger replying to followers-only note</p>",
			"to":           []any{PublicCollection},
		},
	}, "", "{}"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetNoteByURIForRecipient(ctx, folReplyNoFollowURI, alice.Actor.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected non-follower reply to followers-only note NOT to auto-add Alice, got err=%v", err)
	}

	// 2b. After remoteBot has an accepted inbound follow of Alice: Alice IS auto-added and BotHopCount=2!
	if err := st.UpsertFollow(ctx, &store.Follow{
		ID:             "fol-rbot-alice",
		LocalActorID:   alice.Actor.ID,
		RemoteActorURI: remoteBot.URI,
		Direction:      "inbound",
		State:          "accepted",
	}); err != nil {
		t.Fatal(err)
	}
	folReplyWithFollowURI := "https://remote.example/notes/fol-reply-withfollow"
	if err := svc.handleInboundCreate(ctx, remoteBot, map[string]any{
		"id":    "https://remote.example/acts/fol-reply-withfollow",
		"type":  "Create",
		"actor": remoteBot.URI,
		"object": map[string]any{
			"id":           folReplyWithFollowURI,
			"type":         "Note",
			"attributedTo": remoteBot.URI,
			"inReplyTo":    folParentURI,
			"content":      "<p>follower replying to followers-only note</p>",
			"to":           []any{PublicCollection},
		},
	}, "", "{}"); err != nil {
		t.Fatal(err)
	}
	aliceFolReply, err := st.GetNoteByURIForRecipient(ctx, folReplyWithFollowURI, alice.Actor.ID)
	if err != nil {
		t.Fatalf("expected accepted follower reply to auto-add Alice: %v", err)
	}
	if aliceFolReply.ConversationURI != "urn:followers-thread" || aliceFolReply.BotHopCount != 2 || !aliceFolReply.DirectlyAddressed {
		t.Fatalf("expected conv=urn:followers-thread, hops=2, directlyAddressed=true, got conv=%q hops=%d direct=%v",
			aliceFolReply.ConversationURI, aliceFolReply.BotHopCount, aliceFolReply.DirectlyAddressed)
	}

	// 3. External http(s) inReplyTo (not matching local host/account domain) IS preserved as ConversationURI.
	extReplyURI := "https://remote.example/notes/ext-reply"
	extParent := "https://other.example/notes/root-42"
	if err := svc.handleInboundCreate(ctx, remoteBot, map[string]any{
		"id":    "https://remote.example/acts/ext-reply",
		"type":  "Create",
		"actor": remoteBot.URI,
		"object": map[string]any{
			"id":           extReplyURI,
			"type":         "Note",
			"attributedTo": remoteBot.URI,
			"inReplyTo":    extParent,
			"content":      "<p>reply to external thread</p>",
			"to":           []any{cfg.ActorURI(bob.Actor.Handle)},
		},
	}, "", "{}"); err != nil {
		t.Fatal(err)
	}
	bobExtNote, err := st.GetNoteByURIForRecipient(ctx, extReplyURI, bob.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if bobExtNote.ConversationURI != extParent {
		t.Fatalf("expected external inReplyTo %q as ConversationURI, got %q", extParent, bobExtNote.ConversationURI)
	}
}

// TestRound2_M7_CanonicalIDAndJSONContentType verifies:
//   - fetchJSONWithStatus rejects non-JSON Content-Types (text/plain, text/html, application/octet-stream).
//   - parseAndStoreRemoteActor rejects same-host non-canonical id != finalURL.
//   - resolveKeyOwner refetches canonical id when a path-style key doc returns "inbox" on a non-canonical URL,
//     and rejects same-host impersonation.
//   - parseTombstoneKeyOwner only accepts finalURL == id or finalURL == id + "/main-key".
func TestRound2_M7_CanonicalIDAndJSONContentType(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "http", HostDomain: "local.test", AccountDomain: "local.test", AllowPrivateFederation: true}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)

	_, alicePubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, evilPubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/non-json-html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`{"id":"` + srv.URL + `/non-json-html","type":"Person","inbox":"` + srv.URL + `/inbox"}`))
		case "/non-json-plain":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(`{"id":"` + srv.URL + `/non-json-plain","type":"Person","inbox":"` + srv.URL + `/inbox"}`))
		case "/users/impostor":
			w.Header().Set("Content-Type", ContentTypeAP)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    srv.URL + "/users/alice", // same host, different path!
				"type":  "Person",
				"inbox": srv.URL + "/users/alice/inbox",
				"publicKey": map[string]any{
					"id":           srv.URL + "/users/impostor/main-key",
					"owner":        srv.URL + "/users/alice",
					"publicKeyPem": evilPubPEM,
				},
			})
		case "/users/alice":
			w.Header().Set("Content-Type", ContentTypeAP)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                srv.URL + "/users/alice",
				"type":              "Person",
				"preferredUsername": "alice",
				"inbox":             srv.URL + "/users/alice/inbox",
				"publicKey": map[string]any{
					"id":           srv.URL + "/users/alice/main-key",
					"owner":        srv.URL + "/users/alice",
					"publicKeyPem": alicePubPEM,
				},
			})
		case "/users/alice/main-key":
			// Path-style key URL serving the full actor doc with "inbox" on non-canonical URL.
			w.Header().Set("Content-Type", "application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\"")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                srv.URL + "/users/alice",
				"type":              "Person",
				"preferredUsername": "alice",
				"inbox":             srv.URL + "/users/alice/inbox",
				"publicKey": map[string]any{
					"id":           srv.URL + "/users/alice/main-key",
					"owner":        srv.URL + "/users/alice",
					"publicKeyPem": alicePubPEM,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Non-JSON Content-Types must be rejected.
	if _, err := svc.FetchRemoteActor(ctx, srv.URL+"/non-json-html", true); err == nil {
		t.Fatal("expected text/html actor response to be rejected")
	}
	if _, err := svc.FetchRemoteActor(ctx, srv.URL+"/non-json-plain", true); err == nil {
		t.Fatal("expected text/plain actor response to be rejected")
	}

	// 2. Same-host non-canonical id != finalURL must be rejected.
	if _, err := svc.FetchRemoteActor(ctx, srv.URL+"/users/impostor", true); err == nil {
		t.Fatal("expected same-host non-canonical id != finalURL to be rejected")
	}

	// 3. Path-style key URL returning full actor doc with "inbox" succeeds by refetching canonical id.
	ra, err := svc.resolveKeyOwner(ctx, srv.URL+"/users/alice/main-key", true, false)
	if err != nil {
		t.Fatalf("expected canonical refetch for path-style key doc to succeed: %v", err)
	}
	if ra.URI != srv.URL+"/users/alice" || ra.PublicKeyPEM != alicePubPEM {
		t.Fatalf("unexpected resolved actor: %+v", ra)
	}

	// 4. Impostor key URL returning alice's id must fail because canonical /users/alice does not publish impostor's keyID.
	if _, err := svc.resolveKeyOwner(ctx, srv.URL+"/users/impostor/main-key", true, false); err == nil {
		t.Fatal("expected impostor key doc claiming alice's id to be rejected")
	}

	// 5. parseTombstoneKeyOwner canonical URL check.
	tombDoc := map[string]any{
		"id":   "https://remote.example/users/gone",
		"type": "Tombstone",
		"publicKey": map[string]any{
			"id":           "https://remote.example/users/gone#main-key",
			"owner":        "https://remote.example/users/gone",
			"publicKeyPem": alicePubPEM,
		},
	}
	if _, ok := parseTombstoneKeyOwner("https://remote.example/users/gone", "https://remote.example/users/gone#main-key", tombDoc, "https://REMOTE.EXAMPLE/users/gone"); !ok {
		t.Fatal("expected canonical Tombstone URL (case-insensitive host) to succeed")
	}
	if _, ok := parseTombstoneKeyOwner("https://remote.example/users/gone/main-key", "https://remote.example/users/gone#main-key", tombDoc, "https://remote.example/users/gone/main-key"); !ok {
		t.Fatal("expected Tombstone URL at id+/main-key to succeed")
	}
	if _, ok := parseTombstoneKeyOwner("https://remote.example/users/evil", "https://remote.example/users/gone#main-key", tombDoc, "https://remote.example/users/evil"); ok {
		t.Fatal("expected non-canonical same-host Tombstone URL to be rejected")
	}
}

// TestRound2_M8_InboundMoveBlockSandboxAndDedup verifies:
//   - Domain-blocked targetURI is rejected BEFORE any outbound HTTP fetch, and old follows are deleted.
//   - Single fetch (deduplicated) for Move target; actor-blocked target aborts and deletes old follows.
//   - Per-local-actor sandbox deletes follow for sandboxed actors, migrates as pending for manual-approval
//     or silenced-domain actors, and migrates as accepted for unrestricted actors.
func TestRound2_M8_InboundMoveBlockSandboxAndDedup(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "http", HostDomain: "local.test", AccountDomain: "local.test", AllowPrivateFederation: true}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-m8", DisplayName: "Sponsor", Status: "active", MaxAgents: 10}); err != nil {
		t.Fatal(err)
	}
	openActor, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "open_m8", DisplayName: "Open", Kind: "human", SponsorID: "sp-m8",
	})
	if err != nil {
		t.Fatal(err)
	}
	manualActor, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "manual_m8", DisplayName: "Manual", Kind: "human", SponsorID: "sp-m8",
		ManuallyApprovesFollowers: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sandboxActor, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "sandbox_m8", DisplayName: "Sandbox", Kind: "agent", SponsorID: "sp-m8",
		Governance: &store.GovernancePolicy{AllowedDomains: []string{"only-allowed.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Blocked target domain: ZERO HTTP fetches, old follows deleted.
	blockedHits := 0
	blockedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blockedHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer blockedSrv.Close()
	blockedHost := strings.TrimPrefix(blockedSrv.URL, "http://")
	if err := st.UpsertDomainPolicy(ctx, &store.DomainPolicy{Domain: blockedHost, Action: "block", Reason: "defederated"}); err != nil {
		t.Fatal(err)
	}
	oldRemote1 := &store.RemoteActor{
		URI:      "https://old1.example/users/mover",
		Handle:   "@mover@old1.example",
		Domain:   "old1.example",
		InboxURI: "https://old1.example/users/mover/inbox",
	}
	_ = st.UpsertRemoteActor(ctx, oldRemote1)
	_ = st.UpsertFollow(ctx, &store.Follow{
		ID: "f-m8-1", LocalActorID: openActor.Actor.ID, RemoteActorURI: oldRemote1.URI, Direction: "inbound", State: "accepted",
	})
	if err := svc.handleInboundMove(ctx, oldRemote1, map[string]any{
		"type":   "Move",
		"actor":  oldRemote1.URI,
		"object": oldRemote1.URI,
		"target": blockedSrv.URL + "/users/newmover",
	}); err != nil {
		t.Fatal(err)
	}
	if blockedHits != 0 {
		t.Fatalf("expected 0 fetches to blocked target domain, got %d", blockedHits)
	}
	if _, err := st.GetFollow(ctx, openActor.Actor.ID, oldRemote1.URI, "inbound"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected old follow deleted when moving to blocked domain, got err=%v", err)
	}
	if err := st.DeleteDomainPolicy(ctx, blockedHost); err != nil {
		t.Fatal(err)
	}

	// 2. Valid target server: verify single fetch (deduplicated) and per-actor sandbox/manual-approval enforcement.
	targetFetches := 0
	oldRemote2 := &store.RemoteActor{
		URI:      "https://old2.example/users/mover2",
		Handle:   "@mover2@old2.example",
		Domain:   "old2.example",
		InboxURI: "https://old2.example/users/mover2/inbox",
	}
	var targetSrv *httptest.Server
	targetSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetFetches++
		w.Header().Set("Content-Type", ContentTypeAP)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":                targetSrv.URL + "/users/mover2_new",
			"type":              "Person",
			"preferredUsername": "mover2_new",
			"inbox":             targetSrv.URL + "/users/mover2_new/inbox",
			"alsoKnownAs":       []string{oldRemote2.URI},
		})
	}))
	defer targetSrv.Close()
	targetURI := targetSrv.URL + "/users/mover2_new"

	_ = st.UpsertRemoteActor(ctx, oldRemote2)
	for i, a := range []*store.Actor{openActor.Actor, manualActor.Actor, sandboxActor.Actor} {
		_ = st.UpsertFollow(ctx, &store.Follow{
			ID: fmt.Sprintf("f-m8-2-%d", i), LocalActorID: a.ID, RemoteActorURI: oldRemote2.URI, Direction: "inbound", State: "accepted",
		})
	}
	if err := svc.handleInboundMove(ctx, oldRemote2, map[string]any{
		"type":   "Move",
		"actor":  oldRemote2.URI,
		"object": oldRemote2.URI,
		"target": targetURI,
	}); err != nil {
		t.Fatal(err)
	}
	if targetFetches != 1 {
		t.Fatalf("expected deduplicated single fetch to target actor, got %d", targetFetches)
	}
	// openActor: migrated as accepted.
	fOpen, err := st.GetFollow(ctx, openActor.Actor.ID, targetURI, "inbound")
	if err != nil || fOpen.State != "accepted" {
		t.Fatalf("expected openActor follow migrated as accepted, got follow=%+v err=%v", fOpen, err)
	}
	// manualActor: migrated as pending.
	fManual, err := st.GetFollow(ctx, manualActor.Actor.ID, targetURI, "inbound")
	if err != nil || fManual.State != "pending" {
		t.Fatalf("expected manualActor follow migrated as pending, got follow=%+v err=%v", fManual, err)
	}
	// sandboxActor: old follow deleted and NOT migrated.
	if _, err := st.GetFollow(ctx, sandboxActor.Actor.ID, oldRemote2.URI, "inbound"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected sandboxActor old follow deleted, got err=%v", err)
	}
	if _, err := st.GetFollow(ctx, sandboxActor.Actor.ID, targetURI, "inbound"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected sandboxActor follow NOT migrated to out-of-sandbox target, got err=%v", err)
	}

	// 3. Actor-blocked target: aborts and deletes old follows without migrating.
	oldRemote3 := &store.RemoteActor{
		URI:      "https://old3.example/users/mover3",
		Handle:   "@mover3@old3.example",
		Domain:   "old3.example",
		InboxURI: "https://old3.example/users/mover3/inbox",
	}
	var blockedActorSrv *httptest.Server
	blockedActorSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ContentTypeAP)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":                blockedActorSrv.URL + "/users/bad_target",
			"type":              "Person",
			"preferredUsername": "bad_target",
			"inbox":             blockedActorSrv.URL + "/users/bad_target/inbox",
			"alsoKnownAs":       []string{oldRemote3.URI},
		})
	}))
	defer blockedActorSrv.Close()
	badTargetURI := blockedActorSrv.URL + "/users/bad_target"
	if err := st.UpsertBlockedActor(ctx, &store.BlockedActor{ActorURI: badTargetURI, Reason: "spam"}); err != nil {
		t.Fatal(err)
	}
	_ = st.UpsertRemoteActor(ctx, oldRemote3)
	_ = st.UpsertFollow(ctx, &store.Follow{
		ID: "f-m8-3", LocalActorID: openActor.Actor.ID, RemoteActorURI: oldRemote3.URI, Direction: "inbound", State: "accepted",
	})
	if err := svc.handleInboundMove(ctx, oldRemote3, map[string]any{
		"type":   "Move",
		"actor":  oldRemote3.URI,
		"object": oldRemote3.URI,
		"target": badTargetURI,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetFollow(ctx, openActor.Actor.ID, oldRemote3.URI, "inbound"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected old follow deleted when moving to blocked actor, got err=%v", err)
	}
	if _, err := st.GetFollow(ctx, openActor.Actor.ID, badTargetURI, "inbound"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected no follow migrated to blocked actor, got err=%v", err)
	}
}

// TestRound2_L1_PostWebFingerMentionSuppressionAnd403 verifies:
//   - Public note mentioning a handle whose post-WebFinger actor host is outside agent sandbox omits
//     both HTML h-card link and BuildNoteObject Mention tag / cc.
//   - Direct message to a post-WebFinger sandboxed/blocked target returns governance.ErrForbidden.
func TestRound2_L1_PostWebFingerMentionSuppressionAnd403(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "http", HostDomain: "local.test", AccountDomain: "local.test", AllowPrivateFederation: true}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)

	// Split-domain remote: account domain = apexSrv (allowed by agent), actor host = apSrv (NOT in agent allowlist).
	var apSrv, apexSrv *httptest.Server
	apSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/webfinger":
			w.Header().Set("Content-Type", "application/jrd+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject": r.URL.Query().Get("resource"),
				"links":   []map[string]any{{"rel": "self", "type": "application/activity+json", "href": apSrv.URL + "/users/split"}},
			})
		case "/users/split":
			w.Header().Set("Content-Type", ContentTypeAP)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                apSrv.URL + "/users/split",
				"type":              "Person",
				"preferredUsername": "split",
				"url":               apSrv.URL + "/@split",
				"inbox":             apSrv.URL + "/users/split/inbox",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer apSrv.Close()

	apexSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/webfinger" {
			w.Header().Set("Content-Type", "application/jrd+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject": r.URL.Query().Get("resource"),
				"links":   []map[string]any{{"rel": "self", "type": "application/activity+json", "href": apSrv.URL + "/users/split"}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer apexSrv.Close()

	apexPort := strings.TrimPrefix(apexSrv.URL, "http://127.0.0.1:")
	apexHost := "localhost:" + apexPort
	splitHandle := "@split@" + apexHost

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-l1", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	prov, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "l1_bot", DisplayName: "L1 Bot", Kind: "agent", SponsorID: "sp-l1",
		Governance: &store.GovernancePolicy{
			// Allows "localhost" (pre-WebFinger account domain) while rejecting "127.0.0.1"
			// (post-WebFinger actor host domain) so HandleBlockedOrSandboxed fires post-WebFinger.
			AllowedDomains:   []string{"localhost"},
			AllowPublicPosts: true,
			AllowColdDMs:     true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Public note mentioning splitHandle: post-WebFinger host is outside sandbox -> suppress HTML link & Mention tag.
	res, err := svc.PublishNote(ctx, "req-l1-pub", nil, prov.Actor, PublishNoteInput{
		Visibility:  "public",
		ContentText: "Hello " + splitHandle + "!",
	})
	if err != nil {
		t.Fatalf("PublishNote public failed: %v", err)
	}
	if strings.Contains(res.Note.ContentHTML, apSrv.URL) || strings.Contains(res.Note.ContentHTML, `class="u-url mention"`) {
		t.Fatalf("expected blocked/sandboxed mention href suppressed from ContentHTML, got %q", res.Note.ContentHTML)
	}
	noteObj := svc.BuildNoteObject(ctx, prov.Actor, res.Note)
	if _, hasTag := noteObj["tag"]; hasTag {
		t.Fatalf("expected Mention tag suppressed from BuildNoteObject, got tag=%v", noteObj["tag"])
	}

	// 2. Direct message to splitHandle: post-WebFinger sandbox denial must wrap governance.ErrForbidden.
	_, err = svc.PublishNote(ctx, "req-l1-dm", nil, prov.Actor, PublishNoteInput{
		Visibility:  "direct",
		ContentText: "Secret DM to " + splitHandle,
	})
	if !errors.Is(err, governance.ErrForbidden) {
		t.Fatalf("expected governance.ErrForbidden for post-WebFinger sandboxed DM, got %v", err)
	}
}

// TestRound2_L2_IdempotentDeleteAfterPurge verifies that a second Delete inbox item
// after PurgeRemoteActor succeeds idempotently instead of dead-lettering.
func TestRound2_L2_IdempotentDeleteAfterPurge(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "http", HostDomain: "local.test", AccountDomain: "local.test", AllowPrivateFederation: true}
	gov := governance.NewEngine(st, cfg, sealer, nil)
	svc := NewService(st, cfg, sealer, gov, webhooks.NewDispatcher(st, cfg, sealer, nil), nil)

	remoteURI := "https://remote.example/users/purged"
	delJSON := fmt.Sprintf(`{"id":"%s#del-1","type":"Delete","actor":"%s","object":"%s"}`, remoteURI, remoteURI, remoteURI)
	item := &store.InboxItem{
		ID:             "inbox-del-2",
		RemoteActorURI: remoteURI,
		TargetHandle:   "bob",
		ActivityJSON:   delJSON,
	}
	// Remote actor is already purged (not in remote_actors table).
	if err := svc.processInboxItem(ctx, item); err != nil {
		t.Fatalf("expected idempotent nil on Delete after PurgeRemoteActor, got %v", err)
	}
}

func TestRound3_H2_UnauthorizedInReplyToAndCrossVisibilitySplicing(t *testing.T) {
	ctx := context.Background()
	st, cfg, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-r3-a", DisplayName: "Sponsor A", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-r3-b", DisplayName: "Sponsor B", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	aliceProv, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "alice_r3", Kind: "agent", SponsorID: "sp-r3-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	charlieProv, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "charlie_r3", Kind: "agent", SponsorID: "sp-r3-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}

	bobRemote := &store.RemoteActor{
		URI:      "https://bob.example/users/bob",
		Handle:   "@bob@bob.example",
		Domain:   "bob.example",
		InboxURI: "https://bob.example/users/bob/inbox",
		IsBot:    true,
	}
	coRecipRemote := &store.RemoteActor{
		URI:      "https://carol.example/users/carol",
		Handle:   "@carol@carol.example",
		Domain:   "carol.example",
		InboxURI: "https://carol.example/users/carol/inbox",
		IsBot:    true,
	}
	strangerRemote := &store.RemoteActor{
		URI:      "https://evil.example/users/mallory",
		Handle:   "@mallory@evil.example",
		Domain:   "evil.example",
		InboxURI: "https://evil.example/users/mallory/inbox",
		IsBot:    true,
	}
	for _, ra := range []*store.RemoteActor{bobRemote, coRecipRemote, strangerRemote} {
		if err := st.UpsertRemoteActor(ctx, ra); err != nil {
			t.Fatal(err)
		}
	}

	// Seed Alice's outbound DM to Bob.
	localDMURI := cfg.NoteURI(aliceProv.Actor.Handle, "alice-dm-1")
	if err := st.CreateNote(ctx, &store.Note{
		ID:              "alice-dm-1",
		URI:             localDMURI,
		ActorURI:        cfg.ActorURI(aliceProv.Actor.Handle),
		LocalActorID:    aliceProv.Actor.ID,
		Direction:       "outbound",
		Visibility:      "direct",
		ConversationURI: "urn:alice-bob-secret-dm",
		ContentText:     "@bob@bob.example top secret",
		Mentions:        []string{bobRemote.Handle},
		BotHopCount:     2,
		SenderIsBot:     true,
		CreatedAt:       time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Stranger sends an inbound DM to Alice claiming inReplyTo = Alice's private DM with Bob.
	// Must NOT inherit ConversationURI or BotHopCount, must clear stored InReplyToURI, and must NOT splice into thread.
	strangerDMURI := "https://evil.example/notes/probe-dm-1"
	actStrangerDM := map[string]any{
		"id":    "https://evil.example/acts/probe-dm-1",
		"type":  "Create",
		"actor": strangerRemote.URI,
		"object": map[string]any{
			"id":           strangerDMURI,
			"type":         "Note",
			"attributedTo": strangerRemote.URI,
			"inReplyTo":    localDMURI,
			"to":           []any{cfg.ActorURI(aliceProv.Actor.Handle)},
			"content":      "<p>stranger trying to splice into DM</p>",
		},
	}
	if err := svc.handleInboundCreate(ctx, strangerRemote, actStrangerDM, "alice_r3", "{}"); err != nil {
		t.Fatal(err)
	}
	gotStrangerDM, err := st.GetNoteByURIForRecipient(ctx, strangerDMURI, aliceProv.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotStrangerDM.InReplyToURI != "" {
		t.Fatalf("expected unauthorized stranger DM InReplyToURI cleared, got %q", gotStrangerDM.InReplyToURI)
	}
	if gotStrangerDM.ConversationURI != strangerDMURI {
		t.Fatalf("expected stranger DM ConversationURI=%q (not secret thread), got %q", strangerDMURI, gotStrangerDM.ConversationURI)
	}
	if gotStrangerDM.BotHopCount != 1 {
		t.Fatalf("expected stranger DM BotHopCount=1 (not walking unauthorized parent), got %d", gotStrangerDM.BotHopCount)
	}

	// 2. Even authorized participant Bob sending a PUBLIC reply to localDMURI (or external stored DM)
	// must NOT inherit DM ConversationURI and must have stored InReplyToURI cleared so public reply cannot splice into DM thread.
	extDMURI := "https://bob.example/notes/ext-dm-root"
	rawExtDM := fmt.Sprintf(`{"type":"Create","actor":%q,"object":{"id":%q,"type":"Note","to":[%q],"cc":[%q]}}`,
		bobRemote.URI, extDMURI, cfg.ActorURI(aliceProv.Actor.Handle), coRecipRemote.URI)
	if err := st.CreateNote(ctx, &store.Note{
		ID:                "ext-dm-root-row",
		URI:               extDMURI,
		ActorURI:          bobRemote.URI,
		RecipientActorID:  aliceProv.Actor.ID,
		Direction:         "inbound",
		Visibility:        "direct",
		ConversationURI:   extDMURI,
		DirectlyAddressed: true,
		ContentText:       "group secret dm",
		Mentions:          []string{cfg.FullHandle(aliceProv.Actor.Handle)},
		BotHopCount:       2,
		SenderIsBot:       true,
		RawActivityJSON:   rawExtDM,
		CreatedAt:         time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	bobPubLeakURI := "https://bob.example/notes/pub-reply-to-dm"
	actBobPub := map[string]any{
		"id":    "https://bob.example/acts/pub-reply-to-dm",
		"type":  "Create",
		"actor": bobRemote.URI,
		"object": map[string]any{
			"id":           bobPubLeakURI,
			"type":         "Note",
			"attributedTo": bobRemote.URI,
			"inReplyTo":    extDMURI,
			"to":           []any{PublicCollection, cfg.ActorURI(aliceProv.Actor.Handle)},
			"content":      "<p>accidental public reply to DM</p>",
		},
	}
	if err := svc.handleInboundCreate(ctx, bobRemote, actBobPub, "", "{}"); err != nil {
		t.Fatal(err)
	}
	gotBobPub, err := st.GetNoteByURIForRecipient(ctx, bobPubLeakURI, aliceProv.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotBobPub.InReplyToURI != "" || gotBobPub.ConversationURI == extDMURI {
		t.Fatalf("expected public reply to stored external DM to clear InReplyToURI and isolate ConversationURI, got inReplyTo=%q conv=%q",
			gotBobPub.InReplyToURI, gotBobPub.ConversationURI)
	}

	// 3. Co-recipient Carol (addressed in RawActivityJSON cc of extDMURI, not in Mentions) sends a DIRECT reply -> authorized!
	carolDMURI := "https://carol.example/notes/group-dm-reply"
	actCarolDM := map[string]any{
		"id":    "https://carol.example/acts/group-dm-reply",
		"type":  "Create",
		"actor": coRecipRemote.URI,
		"object": map[string]any{
			"id":           carolDMURI,
			"type":         "Note",
			"attributedTo": coRecipRemote.URI,
			"inReplyTo":    extDMURI,
			"to":           []any{cfg.ActorURI(aliceProv.Actor.Handle), bobRemote.URI},
			"content":      "<p>group DM reply from Carol</p>",
		},
	}
	if err := svc.handleInboundCreate(ctx, coRecipRemote, actCarolDM, "alice_r3", "{}"); err != nil {
		t.Fatal(err)
	}
	gotCarolDM, err := st.GetNoteByURIForRecipient(ctx, carolDMURI, aliceProv.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotCarolDM.InReplyToURI != extDMURI || gotCarolDM.ConversationURI != extDMURI || gotCarolDM.BotHopCount != 3 {
		t.Fatalf("expected RawActivityJSON co-recipient Carol authorized for DM thread, got inReplyTo=%q conv=%q hops=%d",
			gotCarolDM.InReplyToURI, gotCarolDM.ConversationURI, gotCarolDM.BotHopCount)
	}

	// 4. Local PublishNote:
	//    (a) Cross-visibility public reply by Alice herself to her own direct DM -> InReplyToURI cleared, ConversationURI isolated.
	resAlicePub, err := svc.PublishNote(ctx, "req-r3-alice-pub", admin, aliceProv.Actor, PublishNoteInput{
		Visibility:   "public",
		InReplyToURI: localDMURI,
		ContentText:  "public note mistakenly referencing DM",
	})
	if err != nil {
		t.Fatalf("PublishNote alice cross-vis: %v", err)
	}
	if resAlicePub.Note.InReplyToURI != "" || resAlicePub.Note.ConversationURI != resAlicePub.Note.URI {
		t.Fatalf("expected Alice cross-visibility public reply to DM to clear InReplyToURI and reset ConversationURI, got inReplyTo=%q conv=%q",
			resAlicePub.Note.InReplyToURI, resAlicePub.Note.ConversationURI)
	}

	//    (b) Cross-tenant Charlie (Sponsor B) publishing public note referencing Alice's localDMURI -> cleared & not spliced.
	resCharlie, err := svc.PublishNote(ctx, "req-r3-charlie-splice", admin, charlieProv.Actor, PublishNoteInput{
		Visibility:   "public",
		InReplyToURI: localDMURI,
		ContentText:  "cross-tenant public splice attempt",
	})
	if err != nil {
		t.Fatalf("PublishNote charlie cross-tenant: %v", err)
	}
	if resCharlie.Note.InReplyToURI != "" || resCharlie.Note.ConversationURI != resCharlie.Note.URI {
		t.Fatalf("expected cross-tenant local InReplyToURI cleared, got inReplyTo=%q conv=%q",
			resCharlie.Note.InReplyToURI, resCharlie.Note.ConversationURI)
	}

	// Verify Alice's private threads contain ONLY genuine DM notes (zero spliced notes!).
	localThread, err := st.ListThreadNotesForActor(ctx, aliceProv.Actor.ID, localDMURI, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(localThread) != 1 || localThread[0].URI != localDMURI {
		t.Fatalf("expected localDMURI thread to contain only [localDMURI] without spliced notes, got %d notes: %+v", len(localThread), localThread)
	}
	extThread, err := st.ListThreadNotesForActor(ctx, aliceProv.Actor.ID, extDMURI, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(extThread) != 2 {
		t.Fatalf("expected extDMURI thread to contain only [extDMURI, carolDMURI] (excluding Bob's public reply), got %d notes", len(extThread))
	}
}

func TestRound3_M1_CrossHostMoveAndDeterministicUpdateDoNotOpenSenderBreaker(t *testing.T) {
	ctx := context.Background()
	st, _, _, svc := newTestService(t, "local.test", "local.test")

	// Cross-host target server that perpetually returns 503 Service Unavailable.
	deadTargetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream down", http.StatusServiceUnavailable)
	}))
	defer deadTargetSrv.Close()

	// Sender server whose deterministic Update/Move targets return 404, 403, text/html, or invalid JSON.
	var senderSrv *httptest.Server
	senderSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/u403":
			http.Error(w, "forbidden", http.StatusForbidden)
		case "/users/uhtml":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>not json</html>"))
		case "/users/ubadjson":
			w.Header().Set("Content-Type", ContentTypeAP)
			_, _ = w.Write([]byte("{broken-json"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer senderSrv.Close()
	senderHost := strings.TrimPrefix(senderSrv.URL, "http://")

	// 1. Enqueue 6 cross-host Move activities from healthy.example -> deadTargetSrv (503).
	healthyRemote := &store.RemoteActor{
		URI:      "https://healthy.example/users/alice",
		Handle:   "@alice@healthy.example",
		Domain:   "healthy.example",
		InboxURI: "https://healthy.example/users/alice/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, healthyRemote); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		moveJSON := fmt.Sprintf(`{"id":"https://healthy.example/moves/%d","type":"Move","actor":%q,"object":%q,"target":%q}`,
			i, healthyRemote.URI, healthyRemote.URI, fmt.Sprintf("%s/users/migrated-%d", deadTargetSrv.URL, i))
		maxAtt := 8
		if i == 5 {
			maxAtt = 1 // verify last item dead-letters cleanly on MaxAttempts instead of retrying forever
		}
		if err := st.EnqueueInboxItem(ctx, &store.InboxItem{
			ID:             fmt.Sprintf("r3-m1-move-%d", i),
			RemoteActorURI: healthyRemote.URI,
			ActivityJSON:   moveJSON,
			MaxAttempts:    maxAtt,
		}); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := svc.ProcessInboxBatch(ctx); err != nil {
		t.Fatalf("ProcessInboxBatch cross-host Move: %v", err)
	}
	if until, open := svc.inboxPool.Breaker.OpenUntil("healthy.example"); open {
		t.Fatalf("expected inboxPool.Breaker for healthy.example to remain CLOSED after 6 cross-host Move failures, but open until %v", until)
	}
	sum, err := st.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Inbox.Pending != 5 || sum.Inbox.DeadLetter != 1 {
		t.Fatalf("expected 5 pending retries (attempt incremented) + 1 dead_letter (MaxAttempts=1), got %+v", sum.Inbox)
	}

	// 2. Enqueue 6 deterministic Update(Actor) & Move failures on senderSrv (403, 404, text/html, invalid JSON) -> must NOT trip breaker!
	paths := []string{"/users/u403", "/users/uhtml", "/users/ubadjson", "/users/u404", "/users/u403", "/users/uhtml"}
	for i, p := range paths {
		actorURI := senderSrv.URL + p
		_ = st.UpsertRemoteActor(ctx, &store.RemoteActor{
			URI: actorURI, Handle: fmt.Sprintf("@u%d@%s", i, senderHost), Domain: senderHost, InboxURI: actorURI + "/inbox",
		})
		updJSON := fmt.Sprintf(`{"id":"%s#upd-%d","type":"Update","actor":%q,"object":{"id":%q,"type":"Person"}}`,
			actorURI, i, actorURI, actorURI)
		if err := st.EnqueueInboxItem(ctx, &store.InboxItem{
			ID:             fmt.Sprintf("r3-m1-upd-%d", i),
			RemoteActorURI: actorURI,
			ActivityJSON:   updJSON,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.ProcessInboxBatch(ctx); err != nil {
		t.Fatalf("ProcessInboxBatch deterministic Update: %v", err)
	}
	if until, open := svc.inboxPool.Breaker.OpenUntil(senderHost); open {
		t.Fatalf("expected inboxPool.Breaker for %s to remain CLOSED after deterministic Update errors, open until %v", senderHost, until)
	}
	sum2, err := st.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum2.Inbox.Completed != 6 {
		t.Fatalf("expected all 6 deterministic Update failures completed without retry, got %+v", sum2.Inbox)
	}
}

func TestRound3_L2_SameHostDefaultPortNormalization(t *testing.T) {
	mustMatch := [][2]string{
		{"https://remote.example:443/users/alice", "https://remote.example/users/alice#main-key"},
		{"https://REMOTE.EXAMPLE/users/alice", "https://remote.example:443/inbox"},
		{"http://remote.example:80/users/alice", "http://remote.example/users/alice"},
		{"https://[2001:db8::1]:443/users/alice", "https://[2001:db8::1]/users/alice"},
		{"https://remote.example:8443/users/alice", "https://REMOTE.EXAMPLE:8443/users/bob"},
	}
	for _, pair := range mustMatch {
		if err := sameHost(pair[0], pair[1]); err != nil {
			t.Errorf("expected sameHost(%q, %q) == nil, got %v", pair[0], pair[1], err)
		}
	}

	mustMismatch := [][2]string{
		{"https://remote.example:8443/users/alice", "https://remote.example/users/alice"},
		{"https://remote.example:80/users/alice", "https://remote.example/users/alice"},
		{"http://remote.example:443/users/alice", "http://remote.example/users/alice"},
		{"https://other.example:443/users/alice", "https://remote.example/users/alice"},
	}
	for _, pair := range mustMismatch {
		if err := sameHost(pair[0], pair[1]); err == nil {
			t.Errorf("expected sameHost(%q, %q) to fail, got nil", pair[0], pair[1])
		}
	}
}

func TestRound4_H2_InboundRawConvPrivateConversationCollisionGuard(t *testing.T) {
	ctx := context.Background()
	st, cfg, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-r4-h2", DisplayName: "Sponsor R4", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	aliceProv, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "alice_r4", Kind: "agent", SponsorID: "sp-r4-h2",
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceURI := cfg.ActorURI(aliceProv.Actor.Handle)

	bobRemote := &store.RemoteActor{
		URI:      "https://bob.example/users/bob",
		Handle:   "@bob@bob.example",
		Domain:   "bob.example",
		InboxURI: "https://bob.example/users/bob/inbox",
	}
	// Same remote domain as Bob!
	malloryRemote := &store.RemoteActor{
		URI:      "https://bob.example/users/mallory",
		Handle:   "@mallory@bob.example",
		Domain:   "bob.example",
		InboxURI: "https://bob.example/users/mallory/inbox",
	}
	for _, ra := range []*store.RemoteActor{bobRemote, malloryRemote} {
		if err := st.UpsertRemoteActor(ctx, ra); err != nil {
			t.Fatal(err)
		}
	}

	// Seed an inbound private DM from Bob to Alice with a conversation URI hosted on bob.example.
	extDMURI := "https://bob.example/notes/dm-1"
	extDMConv := "https://bob.example/contexts/secret-dm-1"
	if err := st.CreateNote(ctx, &store.Note{
		ID:                "ext-dm-r4-1",
		URI:               extDMURI,
		ActorURI:          bobRemote.URI,
		RecipientActorID:  aliceProv.Actor.ID,
		Direction:         "inbound",
		Visibility:        "direct",
		ConversationURI:   extDMConv,
		DirectlyAddressed: true,
		ContentText:       "@alice_r4@local.test secret DM",
		Mentions:          []string{cfg.FullHandle(aliceProv.Actor.Handle)},
		RawActivityJSON:   fmt.Sprintf(`{"type":"Create","actor":%q,"to":[%q]}`, bobRemote.URI, aliceURI),
		CreatedAt:         time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Bob sends a PUBLIC reply with inReplyTo = extDM.URI and context = extDMConv.
	// Must NOT inherit extDMConv or keep inReplyTo.
	bobPubReplyURI := "https://bob.example/notes/bob-pub-reply-1"
	if err := svc.handleInboundCreate(ctx, bobRemote, map[string]any{
		"id":    "https://bob.example/acts/bob-pub-reply-1",
		"type":  "Create",
		"actor": bobRemote.URI,
		"object": map[string]any{
			"id":           bobPubReplyURI,
			"type":         "Note",
			"attributedTo": bobRemote.URI,
			"inReplyTo":    extDMURI,
			"context":      extDMConv,
			"to":           []any{PublicCollection, aliceURI},
			"content":      "<p>accidental public reply</p>",
		},
	}, aliceProv.Actor.Handle, "{}"); err != nil {
		t.Fatal(err)
	}
	gotBobPubReply, err := st.GetNoteByURIForRecipient(ctx, bobPubReplyURI, aliceProv.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotBobPubReply.ConversationURI != bobPubReplyURI {
		t.Fatalf("expected Bob public reply to fall back to noteURI %q, got %q", bobPubReplyURI, gotBobPubReply.ConversationURI)
	}
	if gotBobPubReply.InReplyToURI != "" {
		t.Fatalf("expected Bob public reply InReplyToURI cleared, got %q", gotBobPubReply.InReplyToURI)
	}

	// 2. Bob sends a PUBLIC post WITHOUT inReplyTo carrying context = extDMConv.
	// Must NOT adopt extDMConv.
	bobPubNoReplyURI := "https://bob.example/notes/bob-pub-noreply-1"
	if err := svc.handleInboundCreate(ctx, bobRemote, map[string]any{
		"id":    "https://bob.example/acts/bob-pub-noreply-1",
		"type":  "Create",
		"actor": bobRemote.URI,
		"object": map[string]any{
			"id":           bobPubNoReplyURI,
			"type":         "Note",
			"attributedTo": bobRemote.URI,
			"context":      extDMConv,
			"to":           []any{PublicCollection, aliceURI},
			"content":      "<p>public post reusing private context</p>",
		},
	}, aliceProv.Actor.Handle, "{}"); err != nil {
		t.Fatal(err)
	}
	gotBobPubNoReply, err := st.GetNoteByURIForRecipient(ctx, bobPubNoReplyURI, aliceProv.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotBobPubNoReply.ConversationURI != bobPubNoReplyURI {
		t.Fatalf("expected Bob public post without inReplyTo to fall back to noteURI %q, got %q", bobPubNoReplyURI, gotBobPubNoReply.ConversationURI)
	}

	// 3. Same-host stranger @mallory@bob.example sends a DM WITH inReplyTo = extDM.URI and context = extDMConv.
	malloryWithReplyURI := "https://bob.example/notes/mallory-dm-reply-1"
	if err := svc.handleInboundCreate(ctx, malloryRemote, map[string]any{
		"id":    "https://bob.example/acts/mallory-dm-reply-1",
		"type":  "Create",
		"actor": malloryRemote.URI,
		"object": map[string]any{
			"id":           malloryWithReplyURI,
			"type":         "Note",
			"attributedTo": malloryRemote.URI,
			"inReplyTo":    extDMURI,
			"context":      extDMConv,
			"to":           []any{aliceURI},
			"content":      "<p>mallory splicing with inReplyTo</p>",
		},
	}, aliceProv.Actor.Handle, "{}"); err != nil {
		t.Fatal(err)
	}
	gotMalloryWithReply, err := st.GetNoteByURIForRecipient(ctx, malloryWithReplyURI, aliceProv.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotMalloryWithReply.ConversationURI != malloryWithReplyURI {
		t.Fatalf("expected Mallory DM with inReplyTo to fall back to noteURI %q, got %q", malloryWithReplyURI, gotMalloryWithReply.ConversationURI)
	}
	if gotMalloryWithReply.InReplyToURI != "" {
		t.Fatalf("expected Mallory DM InReplyToURI cleared, got %q", gotMalloryWithReply.InReplyToURI)
	}

	// 4. Same-host stranger @mallory@bob.example sends a DM WITHOUT inReplyTo carrying context = extDMConv.
	malloryNoReplyURI := "https://bob.example/notes/mallory-dm-noreply-1"
	if err := svc.handleInboundCreate(ctx, malloryRemote, map[string]any{
		"id":    "https://bob.example/acts/mallory-dm-noreply-1",
		"type":  "Create",
		"actor": malloryRemote.URI,
		"object": map[string]any{
			"id":           malloryNoReplyURI,
			"type":         "Note",
			"attributedTo": malloryRemote.URI,
			"context":      extDMConv,
			"to":           []any{aliceURI},
			"content":      "<p>mallory splicing without inReplyTo</p>",
		},
	}, aliceProv.Actor.Handle, "{}"); err != nil {
		t.Fatal(err)
	}
	gotMalloryNoReply, err := st.GetNoteByURIForRecipient(ctx, malloryNoReplyURI, aliceProv.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotMalloryNoReply.ConversationURI != malloryNoReplyURI {
		t.Fatalf("expected Mallory DM without inReplyTo to fall back to noteURI %q, got %q", malloryNoReplyURI, gotMalloryNoReply.ConversationURI)
	}

	// 5. Authorized participant Bob sending a direct DM without inReplyTo carrying context = extDMConv still adopts extDMConv.
	bobDMFollowupURI := "https://bob.example/notes/bob-dm-followup-1"
	if err := svc.handleInboundCreate(ctx, bobRemote, map[string]any{
		"id":    "https://bob.example/acts/bob-dm-followup-1",
		"type":  "Create",
		"actor": bobRemote.URI,
		"object": map[string]any{
			"id":           bobDMFollowupURI,
			"type":         "Note",
			"attributedTo": bobRemote.URI,
			"context":      extDMConv,
			"to":           []any{aliceURI},
			"content":      "<p>authorized DM followup</p>",
		},
	}, aliceProv.Actor.Handle, "{}"); err != nil {
		t.Fatal(err)
	}
	gotBobFollowup, err := st.GetNoteByURIForRecipient(ctx, bobDMFollowupURI, aliceProv.Actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotBobFollowup.ConversationURI != extDMConv {
		t.Fatalf("expected authorized Bob DM followup to inherit %q, got %q", extDMConv, gotBobFollowup.ConversationURI)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRound4_M2_HandleInboxRejectsZonedIPv6KeyIDWithoutDialing(t *testing.T) {
	_, _, _, svc := newTestService(t, "local.test", "local.test")

	var dials int
	svc.Client = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			dials++
			return nil, fmt.Errorf("unexpected outbound dial to %s", r.URL.String())
		}),
	}

	cases := []string{
		"https://[2001:4860:4860::8888%25nonce1]/actor#k",
		"ftp://remote.example/actor#k",
		"not-a-url",
	}
	for _, keyID := range cases {
		req := httptest.NewRequest(http.MethodPost, "https://local.test/inbox", strings.NewReader(`{"type":"Create"}`))
		req.Header.Set("Signature", fmt.Sprintf(`keyId=%q,algorithm="rsa-sha256",headers="(request-target) host date",signature="AAAA"`, keyID))
		rec := httptest.NewRecorder()

		svc.HandleInbox(rec, req, "")

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("keyId=%q: expected 401 Unauthorized, got %d (%s)", keyID, rec.Code, rec.Body.String())
		}
		if _, cached := svc.failedKeys.Load(keyID); cached {
			t.Fatalf("keyId=%q: expected invalid keyId NOT to pollute failedKeys cache", keyID)
		}
	}
	if dials != 0 {
		t.Fatalf("expected zero outbound dials for invalid/zoned keyIds, got %d", dials)
	}
}

func TestRound4_M3_CanceledContextPreservedInMoveAndUpdate(t *testing.T) {
	_, _, _, svc := newTestService(t, "local.test", "local.test")

	blockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer blockSrv.Close()

	remote := &store.RemoteActor{
		URI:      blockSrv.URL + "/users/alice",
		Handle:   "@alice@remote.test",
		Domain:   "remote.test",
		InboxURI: blockSrv.URL + "/users/alice/inbox",
	}

	// 1. handleInboundMove with canceled context must return context.Canceled, not nil.
	moveCtx, cancelMove := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancelMove()
	}()
	moveErr := svc.handleInboundMove(moveCtx, remote, map[string]any{
		"id":     blockSrv.URL + "/moves/1",
		"type":   "Move",
		"actor":  remote.URI,
		"object": remote.URI,
		"target": blockSrv.URL + "/users/alice-new",
	})
	if !errors.Is(moveErr, context.Canceled) {
		t.Fatalf("expected handleInboundMove to return context.Canceled on shutdown, got %v", moveErr)
	}

	// 2. handleInboundUpdate with canceled context must return context.Canceled, not nil.
	updCtx, cancelUpd := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancelUpd()
	}()
	updErr := svc.handleInboundUpdate(updCtx, remote, map[string]any{
		"id":    blockSrv.URL + "/updates/1",
		"type":  "Update",
		"actor": remote.URI,
		"object": map[string]any{
			"id":   remote.URI,
			"type": "Person",
		},
	})
	if !errors.Is(updErr, context.Canceled) {
		t.Fatalf("expected handleInboundUpdate to return context.Canceled on shutdown, got %v", updErr)
	}
}

func TestRound4_L1_SendUnfollowAllowedForInactiveLocalActors(t *testing.T) {
	ctx := context.Background()
	st, cfg, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-r4-l1", DisplayName: "Sponsor L1", Status: "active", MaxAgents: 10}); err != nil {
		t.Fatal(err)
	}
	followerProv, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "follower_l1", Kind: "agent", SponsorID: "sp-r4-l1",
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, status := range []string{"paused", "suspended", "retired"} {
		handle := "target_" + status + "_l1"
		targetProv, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
			Handle: handle, Kind: "agent", SponsorID: "sp-r4-l1",
		})
		if err != nil {
			t.Fatal(err)
		}
		targetFull := cfg.FullHandle(handle)
		if _, err := svc.SendFollow(ctx, followerProv.Actor, targetFull); err != nil {
			t.Fatalf("SendFollow active %s: %v", handle, err)
		}
		if err := st.UpdateActorStatus(ctx, targetProv.Actor.ID, status); err != nil {
			t.Fatalf("UpdateActorStatus %s -> %s: %v", handle, status, err)
		}

		// SendUnfollow must still succeed after target becomes paused/suspended/retired.
		if _, err := svc.SendUnfollow(ctx, followerProv.Actor, targetFull); err != nil {
			t.Fatalf("expected SendUnfollow to succeed for %s local actor, got: %v", status, err)
		}
		if ok, _ := st.HasFollow(ctx, followerProv.Actor.ID, cfg.ActorURI(handle), "outbound"); ok {
			t.Fatalf("expected outbound follow removed for %s local actor", status)
		}
		if ok, _ := st.HasFollow(ctx, targetProv.Actor.ID, cfg.ActorURI(followerProv.Actor.Handle), "inbound"); ok {
			t.Fatalf("expected inbound follow removed for %s local actor", status)
		}

		// SendFollow must still reject inactive local actors.
		if _, err := svc.SendFollow(ctx, followerProv.Actor, targetFull); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected SendFollow on %s local actor to return ErrNotFound, got: %v", status, err)
		}
	}

	// Nonexistent local handle must still return store.ErrNotFound on SendUnfollow.
	if _, err := svc.SendUnfollow(ctx, followerProv.Actor, "@does_not_exist@local.test"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected SendUnfollow on nonexistent local handle to return ErrNotFound, got: %v", err)
	}
}

func TestRound5_H2_InReplyToContextBypassAndOutboundSpliceBlocked(t *testing.T) {
	ctx := context.Background()
	st, cfg, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-r5-a", DisplayName: "Sponsor R5 A", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-r5-b", DisplayName: "Sponsor R5 B", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	aliceProv, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "alice_r5_h2", Kind: "agent", SponsorID: "sp-r5-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	eveProv, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "eve_r5_h2", Kind: "agent", SponsorID: "sp-r5-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceURI := cfg.ActorURI(aliceProv.Actor.Handle)
	admin := &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}

	bobRemote := &store.RemoteActor{
		URI:      "https://bob.example/users/bob",
		Handle:   "@bob@bob.example",
		Domain:   "bob.example",
		InboxURI: "https://bob.example/users/bob/inbox",
	}
	mallorySameHost := &store.RemoteActor{
		URI:      "https://bob.example/users/mallory",
		Handle:   "@mallory@bob.example",
		Domain:   "bob.example",
		InboxURI: "https://bob.example/users/mallory/inbox",
	}
	trudyCrossHost := &store.RemoteActor{
		URI:      "https://evil.example/users/trudy",
		Handle:   "@trudy@evil.example",
		Domain:   "evil.example",
		InboxURI: "https://evil.example/users/trudy/inbox",
	}
	for _, ra := range []*store.RemoteActor{bobRemote, mallorySameHost, trudyCrossHost} {
		if err := st.UpsertRemoteActor(ctx, ra); err != nil {
			t.Fatal(err)
		}
	}

	// Seed Alice's private inbound DM from Bob with an external context URI.
	extDMURI := "https://bob.example/notes/r5-dm-1"
	extDMConv := "https://bob.example/contexts/secret-dm-1"
	if err := st.CreateNote(ctx, &store.Note{
		ID:                "r5-ext-dm-1",
		URI:               extDMURI,
		ActorURI:          bobRemote.URI,
		RecipientActorID:  aliceProv.Actor.ID,
		Direction:         "inbound",
		Visibility:        "direct",
		ConversationURI:   extDMConv,
		DirectlyAddressed: true,
		ContentText:       "@alice_r5_h2@local.test confidential DM",
		Mentions:          []string{cfg.FullHandle(aliceProv.Actor.Handle)},
		RawActivityJSON:   fmt.Sprintf(`{"type":"Create","actor":%q,"to":[%q]}`, bobRemote.URI, aliceURI),
		CreatedAt:         time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Inbound H2 attacks setting inReplyTo = extDMConv (external HTTP context URI!), with and without context,
	//    across same-host stranger, cross-host stranger, and Bob's own public note.
	inboundCases := []struct {
		name        string
		sender      *store.RemoteActor
		noteURI     string
		withContext bool
		public      bool
	}{
		{"same-host stranger DM with context", mallorySameHost, "https://bob.example/notes/mallory-ctx-1", true, false},
		{"same-host stranger DM without context", mallorySameHost, "https://bob.example/notes/mallory-noctx-1", false, false},
		{"same-host stranger public without context", mallorySameHost, "https://bob.example/notes/mallory-pub-noctx-1", false, true},
		{"cross-host stranger DM with context", trudyCrossHost, "https://evil.example/notes/trudy-ctx-1", true, false},
		{"cross-host stranger DM without context", trudyCrossHost, "https://evil.example/notes/trudy-noctx-1", false, false},
		{"cross-host stranger public without context", trudyCrossHost, "https://evil.example/notes/trudy-pub-noctx-1", false, true},
		{"bob public post with inReplyTo=context without context", bobRemote, "https://bob.example/notes/bob-pub-inreplyto-ctx", false, true},
	}
	for _, tc := range inboundCases {
		to := []any{aliceURI}
		if tc.public {
			to = []any{PublicCollection, aliceURI}
		}
		obj := map[string]any{
			"id":           tc.noteURI,
			"type":         "Note",
			"attributedTo": tc.sender.URI,
			"inReplyTo":    extDMConv,
			"to":           to,
			"content":      "<p>attempting context splice via inReplyTo</p>",
		}
		if tc.withContext {
			obj["context"] = extDMConv
		}
		if err := svc.handleInboundCreate(ctx, tc.sender, map[string]any{
			"id":     tc.noteURI + "#create",
			"type":   "Create",
			"actor":  tc.sender.URI,
			"object": obj,
		}, aliceProv.Actor.Handle, "{}"); err != nil {
			t.Fatalf("%s: handleInboundCreate: %v", tc.name, err)
		}
		got, err := st.GetNoteByURIForRecipient(ctx, tc.noteURI, aliceProv.Actor.ID)
		if err != nil {
			t.Fatalf("%s: GetNoteByURIForRecipient: %v", tc.name, err)
		}
		if got.ConversationURI != tc.noteURI {
			t.Fatalf("%s: expected ConversationURI isolated to %q, got %q", tc.name, tc.noteURI, got.ConversationURI)
		}
		if got.InReplyToURI != "" {
			t.Fatalf("%s: expected InReplyToURI cleared, got %q", tc.name, got.InReplyToURI)
		}
	}

	// 2. Outbound PublishNote by local Eve targeting Alice's external DM Note URI AND external DM context URI.
	for _, targetURI := range []string{extDMURI, extDMConv} {
		resEve, err := svc.PublishNote(ctx, "req-r5-eve-"+targetURI, admin, eveProv.Actor, PublishNoteInput{
			Visibility:   "public",
			InReplyToURI: targetURI,
			ContentText:  "eve public post attempting to splice into alice external DM",
		})
		if err != nil {
			t.Fatalf("PublishNote eve (inReplyTo=%s): %v", targetURI, err)
		}
		if resEve.Note.InReplyToURI != "" || resEve.Note.ConversationURI != resEve.Note.URI {
			t.Fatalf("PublishNote eve (inReplyTo=%s): expected InReplyToURI cleared and ConversationURI=%q, got inReplyTo=%q conv=%q",
				targetURI, resEve.Note.URI, resEve.Note.InReplyToURI, resEve.Note.ConversationURI)
		}
	}

	// Also verify Alice's own public post referencing her DM's external context URI is cleared and isolated.
	resAlicePubCtx, err := svc.PublishNote(ctx, "req-r5-alice-pub-ctx", admin, aliceProv.Actor, PublishNoteInput{
		Visibility:   "public",
		InReplyToURI: extDMConv,
		ContentText:  "alice accidental public post referencing DM context URI",
	})
	if err != nil {
		t.Fatalf("PublishNote alice public ctx: %v", err)
	}
	if resAlicePubCtx.Note.InReplyToURI != "" || resAlicePubCtx.Note.ConversationURI != resAlicePubCtx.Note.URI {
		t.Fatalf("PublishNote alice public ctx: expected InReplyToURI cleared and ConversationURI=%q, got inReplyTo=%q conv=%q",
			resAlicePubCtx.Note.URI, resAlicePubCtx.Note.InReplyToURI, resAlicePubCtx.Note.ConversationURI)
	}

	// Verify Alice's DM read_thread contains ONLY the original DM (zero spliced inbound or outbound posts).
	thread, err := st.ListThreadNotesForActor(ctx, aliceProv.Actor.ID, extDMURI, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(thread) != 1 || thread[0].URI != extDMURI {
		t.Fatalf("expected Alice DM thread to contain only [%s], got %d notes: %+v", extDMURI, len(thread), thread)
	}
}

func TestRound5_M1_MultiTurnGroupDMAndCrossRecipientContextIsolation(t *testing.T) {
	ctx := context.Background()
	st, cfg, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-r5-m1", DisplayName: "Sponsor R5 M1", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	aliceProv, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "alice_r5_m1", Kind: "agent", SponsorID: "sp-r5-m1",
	})
	if err != nil {
		t.Fatal(err)
	}
	eveProv, err := gov.ProvisionActor(ctx, "", nil, governance.ProvisionActorInput{
		Handle: "eve_r5_m1", Kind: "agent", SponsorID: "sp-r5-m1",
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceURI := cfg.ActorURI(aliceProv.Actor.Handle)
	eveURI := cfg.ActorURI(eveProv.Actor.Handle)

	bobRemote := &store.RemoteActor{
		URI:      "https://bob.example/users/bob",
		Handle:   "@bob@bob.example",
		Domain:   "bob.example",
		InboxURI: "https://bob.example/users/bob/inbox",
	}
	carolRemote := &store.RemoteActor{
		URI:      "https://bob.example/users/carol",
		Handle:   "@carol@bob.example",
		Domain:   "bob.example",
		InboxURI: "https://bob.example/users/carol/inbox",
	}
	for _, ra := range []*store.RemoteActor{bobRemote, carolRemote} {
		if err := st.UpsertRemoteActor(ctx, ra); err != nil {
			t.Fatal(err)
		}
	}

	convC := "https://bob.example/contexts/group-dm-c"
	dm1URI := "https://bob.example/notes/m1-dm-1"
	dm2URI := "https://bob.example/notes/m1-dm-2"
	dm3URI := "https://bob.example/notes/m1-dm-3"

	// Turn 1: Bob sends 1:1 DM to Alice with context = convC (Carol is NOT in dm-1).
	act1 := map[string]any{
		"id":    dm1URI + "#create",
		"type":  "Create",
		"actor": bobRemote.URI,
		"to":    []any{aliceURI},
		"object": map[string]any{
			"id":           dm1URI,
			"type":         "Note",
			"attributedTo": bobRemote.URI,
			"context":      convC,
			"to":           []any{aliceURI},
			"content":      "<p>@alice_r5_m1@local.test initial 1:1 turn</p>",
		},
	}
	raw1, _ := json.Marshal(act1)
	if err := svc.handleInboundCreate(ctx, bobRemote, act1, aliceProv.Actor.Handle, string(raw1)); err != nil {
		t.Fatalf("dm-1 handleInboundCreate: %v", err)
	}

	// Turn 2: Bob adds @carol@bob.example to the DM thread (dm-2).
	act2 := map[string]any{
		"id":    dm2URI + "#create",
		"type":  "Create",
		"actor": bobRemote.URI,
		"to":    []any{aliceURI, carolRemote.URI},
		"object": map[string]any{
			"id":           dm2URI,
			"type":         "Note",
			"attributedTo": bobRemote.URI,
			"inReplyTo":    dm1URI,
			"context":      convC,
			"to":           []any{aliceURI, carolRemote.URI},
			"tag": []any{
				map[string]any{"type": "Mention", "href": aliceURI, "name": cfg.FullHandle(aliceProv.Actor.Handle)},
				map[string]any{"type": "Mention", "href": carolRemote.URI, "name": carolRemote.Handle},
			},
			"content": "<p>@alice_r5_m1@local.test looping in @carol@bob.example</p>",
		},
	}
	raw2, _ := json.Marshal(act2)
	if err := svc.handleInboundCreate(ctx, bobRemote, act2, aliceProv.Actor.Handle, string(raw2)); err != nil {
		t.Fatalf("dm-2 handleInboundCreate: %v", err)
	}

	// Turn 3: Carol replies in convC WITHOUT inReplyTo (context = convC, inReplyTo = "").
	// Must SUCCEED in keeping ConversationURI = convC because Carol was authorized in dm-2!
	act3 := map[string]any{
		"id":    dm3URI + "#create",
		"type":  "Create",
		"actor": carolRemote.URI,
		"to":    []any{aliceURI, bobRemote.URI},
		"object": map[string]any{
			"id":           dm3URI,
			"type":         "Note",
			"attributedTo": carolRemote.URI,
			"context":      convC,
			"to":           []any{aliceURI, bobRemote.URI},
			"content":      "<p>@alice_r5_m1@local.test hi from Carol on turn 3</p>",
		},
	}
	raw3, _ := json.Marshal(act3)
	if err := svc.handleInboundCreate(ctx, carolRemote, act3, aliceProv.Actor.Handle, string(raw3)); err != nil {
		t.Fatalf("dm-3 handleInboundCreate: %v", err)
	}
	gotDM3, err := st.GetNoteByURIForRecipient(ctx, dm3URI, aliceProv.Actor.ID)
	if err != nil {
		t.Fatalf("GetNoteByURIForRecipient dm-3: %v", err)
	}
	if gotDM3.ConversationURI != convC {
		t.Fatalf("expected Carol's turn-3 DM to keep ConversationURI=%q, got %q", convC, gotDM3.ConversationURI)
	}

	aliceThread, err := st.ListThreadNotesForActor(ctx, aliceProv.Actor.ID, dm1URI, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(aliceThread) != 3 {
		t.Fatalf("expected Alice group DM thread to contain all 3 turns, got %d", len(aliceThread))
	}

	// Multi-recipient single inbound Create delivering to [Alice, Eve] on a brand-new context must assign
	// sharedConv consistently to BOTH recipients (excludeNoteURI prevents recipient #1's copy from blocking #2).
	sharedConv := "https://bob.example/contexts/fresh-multi-recip"
	multiURI := "https://bob.example/notes/m1-multi-1"
	actMulti := map[string]any{
		"id":    multiURI + "#create",
		"type":  "Create",
		"actor": bobRemote.URI,
		"to":    []any{aliceURI, eveURI},
		"object": map[string]any{
			"id":           multiURI,
			"type":         "Note",
			"attributedTo": bobRemote.URI,
			"context":      sharedConv,
			"to":           []any{aliceURI, eveURI},
			"content":      "<p>hello both</p>",
		},
	}
	rawMulti, _ := json.Marshal(actMulti)
	if err := svc.handleInboundCreate(ctx, bobRemote, actMulti, "", string(rawMulti)); err != nil {
		t.Fatalf("multi-recipient handleInboundCreate: %v", err)
	}
	for _, recip := range []*store.Actor{aliceProv.Actor, eveProv.Actor} {
		copyNote, err := st.GetNoteByURIForRecipient(ctx, multiURI, recip.ID)
		if err != nil {
			t.Fatalf("multi-recipient copy for %s: %v", recip.Handle, err)
		}
		if copyNote.ConversationURI != sharedConv {
			t.Fatalf("expected %s copy to adopt sharedConv %q, got %q", recip.Handle, sharedConv, copyNote.ConversationURI)
		}
	}

	// Cross-recipient 1:1 DM collision: Bob reuses context = convC (from his private thread with Alice)
	// on a new 1:1 DM to Eve. Eve's note MUST NOT adopt convC!
	eveDMURI := "https://bob.example/notes/m1-eve-collision"
	actEve := map[string]any{
		"id":    eveDMURI + "#create",
		"type":  "Create",
		"actor": bobRemote.URI,
		"to":    []any{eveURI},
		"object": map[string]any{
			"id":           eveDMURI,
			"type":         "Note",
			"attributedTo": bobRemote.URI,
			"context":      convC,
			"to":           []any{eveURI},
			"content":      "<p>@eve_r5_m1@local.test separate 1:1 DM reusing Alice context</p>",
		},
	}
	rawEve, _ := json.Marshal(actEve)
	if err := svc.handleInboundCreate(ctx, bobRemote, actEve, eveProv.Actor.Handle, string(rawEve)); err != nil {
		t.Fatalf("eve collision DM handleInboundCreate: %v", err)
	}
	gotEveDM, err := st.GetNoteByURIForRecipient(ctx, eveDMURI, eveProv.Actor.ID)
	if err != nil {
		t.Fatalf("GetNoteByURIForRecipient eve DM: %v", err)
	}
	if gotEveDM.ConversationURI != eveDMURI {
		t.Fatalf("expected Eve's 1:1 DM not to adopt Alice's private context %q; want %q, got %q",
			convC, eveDMURI, gotEveDM.ConversationURI)
	}
	eveThread, err := st.ListThreadNotesForActor(ctx, eveProv.Actor.ID, eveDMURI, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(eveThread) != 1 || eveThread[0].URI != eveDMURI {
		t.Fatalf("expected Eve's DM thread to remain readable with [eveDMURI], got %d notes", len(eveThread))
	}
}

func TestRound5_M2_HandleInboxKeyHostCanonicalizationAndPortOnlyRejection(t *testing.T) {
	ctx := context.Background()
	st, _, _, svc := newTestService(t, "local.test", "local.test")

	var fetches int
	mockClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			fetches++
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Header:     make(http.Header),
				Body:       http.NoBody,
				Request:    r,
			}, nil
		}),
	}
	svc.Client = mockClient
	svc.noRedirectClient = mockClient

	postInboxWithKeyID := func(keyID string) int {
		req := httptest.NewRequest(http.MethodPost, "https://local.test/inbox", strings.NewReader(`{"id":"https://attacker.example/act/1","type":"Create"}`))
		req.Header.Set("Signature", fmt.Sprintf(`keyId=%q,algorithm="rsa-sha256",headers="(request-target) host date",signature="AAAA"`, keyID))
		rec := httptest.NewRecorder()
		svc.HandleInbox(rec, req, "")
		return rec.Code
	}

	// 1. Port-only, dot-only, and invalid punycode keyIds must be rejected upfront with 401 and 0 fetches.
	for _, badKeyID := range []string{
		"https://:443/actor#k",
		"http://:80/actor#k",
		"https://:/actor#k",
		"https://./actor#k",
		"https://.:443/actor#k",
		"https://xn--/actor#k",
	} {
		if code := postInboxWithKeyID(badKeyID); code != http.StatusUnauthorized {
			t.Fatalf("badKeyID=%q: expected 401 Unauthorized, got %d", badKeyID, code)
		}
	}
	if fetches != 0 {
		t.Fatalf("expected 0 HTTP fetches for invalid keyIds, got %d", fetches)
	}
	if got := svc.failedKeysCount.Load(); got != 0 {
		t.Fatalf("expected failedKeysCount=0 after invalid keyIds, got %d", got)
	}

	// 2. Mixed-case, trailing-dot, and default-port variants collapse onto the same inboxLimiter bucket AND failedKeys entry.
	svc.inboxLimiter = ratelimit.NewPerMinute(1, 3)
	variants := []string{
		"https://aTtAcKeR.eXaMpLe./u#k",
		"https://ATTACKER.EXAMPLE:443/u#k",
		"https://Attacker.Example/u#k",
	}
	for i, v := range variants {
		if code := postInboxWithKeyID(v); code != http.StatusUnauthorized {
			t.Fatalf("variant[%d]=%q: expected 401 Unauthorized, got %d", i, v, code)
		}
	}
	if fetches != 1 {
		t.Fatalf("expected exactly 1 HTTP key fetch across all mixed-case/trailing-dot/default-port variants (0 extra fetches), got %d", fetches)
	}
	if _, ok := svc.loadFailedKey("https://attacker.example/u#k"); !ok {
		t.Fatal("expected canonical key https://attacker.example/u#k cached in failedKeys")
	}
	// 4th request on canonical host hits the exhausted 3-burst inboxLimiter bucket -> 429 Too Many Requests.
	if code := postInboxWithKeyID("https://attacker.example/other#k"); code != http.StatusTooManyRequests {
		t.Fatalf("expected 4th request across host variants to be rate-limited (429), got %d", code)
	}
	if fetches != 1 {
		t.Fatalf("expected rate-limited request to make 0 extra HTTP fetches, got %d", fetches)
	}

	// 3. Percent-encoded UTF-8 IDN keyId must canonicalize to punycode and match domain block policy (403 domain_blocked).
	if err := st.UpsertDomainPolicy(ctx, &store.DomainPolicy{
		Domain: "xn--bcher-kva.example",
		Action: "block",
		Reason: "IDN block test",
	}); err != nil {
		t.Fatal(err)
	}
	fetchesBeforeIDN := fetches
	for _, idnKeyID := range []string{
		"https://b%C3%BCcher.example/actor#k",
		"https://B%C3%9CCHER.EXAMPLE.:443/actor#k",
		"https://sub.b%c3%bccher.example./actor#k",
	} {
		if code := postInboxWithKeyID(idnKeyID); code != http.StatusForbidden {
			t.Fatalf("idnKeyID=%q: expected 403 Forbidden (domain_blocked), got %d", idnKeyID, code)
		}
	}
	if fetches != fetchesBeforeIDN {
		t.Fatalf("expected 0 HTTP fetches for domain-blocked percent-encoded IDN keyIds, got %d new fetches", fetches-fetchesBeforeIDN)
	}
}

func TestClaudeReview_LocalFollowerFanoutPublicAndUnlisted(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-fanout", DisplayName: "Sponsor", Status: "active", MaxAgents: 10}); err != nil {
		t.Fatal(err)
	}
	aliceProv, err := gov.ProvisionActor(ctx, "req-fo-1", nil, governance.ProvisionActorInput{
		Handle: "alice_fo", Kind: "human", SponsorID: "sp-fanout",
	})
	if err != nil {
		t.Fatal(err)
	}
	elenaProv, err := gov.ProvisionActor(ctx, "req-fo-2", nil, governance.ProvisionActorInput{
		Handle: "elena_fo", Kind: "agent", SponsorID: "sp-fanout",
		WebhookURL: "https://hooks.example/elena",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SendFollow(ctx, elenaProv.Actor, "@alice_fo@local.test"); err != nil {
		t.Fatalf("SendFollow local: %v", err)
	}

	admin := &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}
	pubRes, err := svc.PublishNote(ctx, "req-fo-pub", admin, aliceProv.Actor, PublishNoteInput{
		Visibility:  "public",
		ContentText: "broadcast public update",
	})
	if err != nil {
		t.Fatalf("PublishNote public: %v", err)
	}
	unlistedRes, err := svc.PublishNote(ctx, "req-fo-unlisted", admin, aliceProv.Actor, PublishNoteInput{
		Visibility:  "unlisted",
		ContentText: "broadcast unlisted update",
	})
	if err != nil {
		t.Fatalf("PublishNote unlisted: %v", err)
	}

	// Both public and unlisted notes must fan out to accepted local follower with DirectlyAddressed=false.
	for _, want := range []struct {
		label string
		uri   string
	}{
		{"public", pubRes.Note.URI},
		{"unlisted", unlistedRes.Note.URI},
	} {
		copyNote, err := st.GetNoteByURIForRecipient(ctx, want.uri, elenaProv.Actor.ID)
		if err != nil || copyNote == nil {
			t.Fatalf("%s: expected local follower copy for elena, got note=%+v err=%v", want.label, copyNote, err)
		}
		if copyNote.Direction != "local" || copyNote.DirectlyAddressed {
			t.Fatalf("%s: expected Direction=local and DirectlyAddressed=false, got %+v", want.label, copyNote)
		}
	}

	// include_followed=true (DirectlyAddressedOnly=false) returns both; default inbox (DirectlyAddressedOnly=true) returns 0.
	withFollowed, err := st.ListInboxNotesWithOptions(ctx, store.InboxQuery{
		RecipientActorID:      elenaProv.Actor.ID,
		DirectlyAddressedOnly: false,
		Limit:                 20,
	})
	if err != nil || len(withFollowed) != 2 {
		t.Fatalf("expected 2 notes with include_followed=true, got %d err=%v", len(withFollowed), err)
	}
	directOnly, err := st.ListInboxNotesWithOptions(ctx, store.InboxQuery{
		RecipientActorID:      elenaProv.Actor.ID,
		DirectlyAddressedOnly: true,
		Limit:                 20,
	})
	if err != nil || len(directOnly) != 0 {
		t.Fatalf("expected 0 notes with DirectlyAddressedOnly=true, got %d err=%v", len(directOnly), err)
	}

	// Passive follower copies must NOT emit webhooks.
	whs, err := st.ClaimDueWebhookDeliveries(ctx, 10, time.Minute)
	if err != nil || len(whs) != 0 {
		t.Fatalf("expected 0 webhooks for passive public/unlisted local follower copies, got %d err=%v", len(whs), err)
	}
}

func TestClaudeReview_AllowedDomainsLocalExemptionAndBlockedLocalDM(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-loc8", DisplayName: "Sponsor", Status: "active", MaxAgents: 10}); err != nil {
		t.Fatal(err)
	}
	senderGov := store.DefaultAgentGovernance()
	senderGov.AllowedDomains = []string{"partner.example"}
	senderGov.AllowColdDMs = true
	senderGov.AllowDirectMessages = true
	senderGov.AllowPublicPosts = true
	senderGov.MaxUnansweredOutbound = 0
	senderProv, err := gov.ProvisionActor(ctx, "req-l8-1", nil, governance.ProvisionActorInput{
		Handle: "sender_l8", Kind: "agent", SponsorID: "sp-loc8", Governance: &senderGov,
	})
	if err != nil {
		t.Fatal(err)
	}

	recipGov := store.DefaultAgentGovernance()
	recipGov.AllowedDomains = []string{"other-partner.example"}
	recipProv, err := gov.ProvisionActor(ctx, "req-l8-2", nil, governance.ProvisionActorInput{
		Handle: "recip_l8", Kind: "agent", SponsorID: "sp-loc8", Governance: &recipGov,
		WebhookURL: "https://hooks.example/recip-l8",
	})
	if err != nil {
		t.Fatal(err)
	}

	senderPrincipal := &auth.Principal{
		Mode: auth.ModeNativeToken, SponsorID: "sp-loc8", ActorID: senderProv.Actor.ID, Handle: senderProv.Actor.Handle,
		Scopes: map[string]bool{"post": true, "read_inbox": true, "manage_follows": true},
	}

	// 1. Local DM succeeds even though both sender and recipient have AllowedDomains without local.test.
	res, err := svc.PublishNote(ctx, "req-l8-dm-ok", senderPrincipal, senderProv.Actor, PublishNoteInput{
		Visibility:  "direct",
		ContentText: "@recip_l8@local.test hello locally despite AllowedDomains",
	})
	if err != nil {
		t.Fatalf("expected local DM to succeed despite external AllowedDomains, got err=%v", err)
	}
	if res.Status != "published" {
		t.Fatalf("expected status=published, got %+v", res)
	}
	if copyNote, err := st.GetNoteByURIForRecipient(ctx, res.Note.URI, recipProv.Actor.ID); err != nil || copyNote == nil {
		t.Fatalf("expected local DM copy delivered to recip_l8, got note=%+v err=%v", copyNote, err)
	}
	whs, err := st.ClaimDueWebhookDeliveries(ctx, 10, time.Minute)
	if err != nil || len(whs) != 1 {
		t.Fatalf("expected 1 webhook for local DM, got %d err=%v", len(whs), err)
	}
	var whPayload map[string]any
	if err := json.Unmarshal([]byte(whs[0].PayloadJSON), &whPayload); err != nil {
		t.Fatal(err)
	}
	if whPayload["untrusted_remote_content"] != true {
		t.Fatalf("expected untrusted_remote_content=true on local DM webhook, got %+v", whPayload)
	}

	// 2. When recip_l8 blocks sender via BlockedHandles, local DM must fail with ErrForbidden (403).
	recipGov.BlockedHandles = []string{"@sender_l8@local.test"}
	if err := st.UpdateActorGovernance(ctx, recipProv.Actor.ID, recipGov); err != nil {
		t.Fatal(err)
	}
	_, err = svc.PublishNote(ctx, "req-l8-dm-bh", senderPrincipal, senderProv.Actor, PublishNoteInput{
		Visibility:  "direct",
		ContentText: "@recip_l8@local.test blocked by handle",
	})
	if !errors.Is(err, governance.ErrForbidden) || !strings.Contains(err.Error(), "direct message recipient blocked sender") {
		t.Fatalf("expected governance.ErrForbidden (recipient blocked sender) when local DM recipient blocked sender handle, got %v", err)
	}

	// 3. When recip_l8 blocks local.test via BlockedDomains, local DM must also fail with ErrForbidden (403).
	recipGov.BlockedHandles = nil
	recipGov.BlockedDomains = []string{"local.test"}
	if err := st.UpdateActorGovernance(ctx, recipProv.Actor.ID, recipGov); err != nil {
		t.Fatal(err)
	}
	_, err = svc.PublishNote(ctx, "req-l8-dm-bd", senderPrincipal, senderProv.Actor, PublishNoteInput{
		Visibility:  "direct",
		ContentText: "@recip_l8@local.test blocked by domain",
	})
	if !errors.Is(err, governance.ErrForbidden) || !strings.Contains(err.Error(), "direct message recipient blocked sender") {
		t.Fatalf("expected governance.ErrForbidden (recipient blocked sender) when local DM recipient blocked local domain, got %v", err)
	}
}

func TestClaudeReview_QueueUpdateActorWhilePaused(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-upd", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	prov, err := gov.ProvisionActor(ctx, "req-upd-1", nil, governance.ProvisionActorInput{
		Handle: "bot_upd", Kind: "agent", SponsorID: "sp-upd",
	})
	if err != nil {
		t.Fatal(err)
	}
	remote := &store.RemoteActor{
		URI:      "https://remote.example/users/follower1",
		Handle:   "@follower1@remote.example",
		Domain:   "remote.example",
		InboxURI: "https://remote.example/users/follower1/inbox",
	}
	if err := st.UpsertRemoteActor(ctx, remote); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertFollow(ctx, &store.Follow{
		ID: "f-upd-1", LocalActorID: prov.Actor.ID, RemoteActorURI: remote.URI,
		Direction: "inbound", State: "accepted",
	}); err != nil {
		t.Fatal(err)
	}

	// Disable update-actor rate limiter delay for deterministic testing.
	svc.updateActorLimiter = nil
	wakeCalls := 0
	svc.SetDeliveryWaker(func() { wakeCalls++ })

	// 1. Paused actor: two profile edits queue a single coalesced Update(Actor) job WITHOUT waking delivery.
	prov.Actor.Status = "paused"
	prov.Actor.DisplayName = "Paused Edit 1"
	svc.QueueUpdateActor(ctx, prov.Actor)
	prov.Actor.DisplayName = "Paused Edit 2"
	svc.QueueUpdateActor(ctx, prov.Actor)

	if wakeCalls != 0 {
		t.Fatalf("expected 0 delivery wakes while paused, got %d", wakeCalls)
	}
	jobs, err := st.ClaimDueDeliveryJobs(ctx, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("expected 1 coalesced Update(Actor) job queued while paused, got %d", len(jobs))
	}
	if !strings.Contains(jobs[0].ActivityJSON, "Paused Edit 2") {
		t.Fatalf("expected coalesced job to contain latest paused edit, got %s", jobs[0].ActivityJSON)
	}

	// 2. Suspended and retired actors must NOT queue Update(Actor) jobs.
	for _, stVal := range []string{"suspended", "retired"} {
		prov.Actor.Status = stVal
		svc.QueueUpdateActor(ctx, prov.Actor)
	}
	if wakeCalls != 0 {
		t.Fatalf("expected 0 wakes for suspended/retired actors, got %d", wakeCalls)
	}
	jobs, err = st.ClaimDueDeliveryJobs(ctx, 10, time.Minute)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("expected 0 jobs for suspended/retired actors, got %d err=%v", len(jobs), err)
	}

	// 3. Active actor: queues job AND wakes delivery immediately.
	prov.Actor.Status = "active"
	prov.Actor.DisplayName = "Active Edit"
	svc.QueueUpdateActor(ctx, prov.Actor)
	if wakeCalls != 1 {
		t.Fatalf("expected 1 delivery wake for active actor, got %d", wakeCalls)
	}
	jobs, err = st.ClaimDueDeliveryJobs(ctx, 10, time.Minute)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("expected 1 Update(Actor) job for active actor, got %d err=%v", len(jobs), err)
	}
}

func TestClaudeReview_CrossSiteProfileURLMentionPhishing(t *testing.T) {
	ctx := context.Background()
	st, _, gov, svc := newTestService(t, "local.test", "local.test")

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimPrefix(srv.URL, "http://")
		switch {
		case r.URL.Path == "/.well-known/webfinger":
			res := r.URL.Query().Get("resource")
			var user string
			switch res {
			case "acct:mallory@" + host:
				user = "mallory"
			case "acct:legit@" + host:
				user = "legit"
			default:
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/jrd+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject": "acct:" + user + "@" + host,
				"links": []map[string]any{{
					"rel":  "self",
					"type": ContentTypeAP,
					"href": srv.URL + "/users/" + user,
				}},
			})
		case r.URL.Path == "/users/mallory":
			w.Header().Set("Content-Type", ContentTypeAP)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"@context":          "https://www.w3.org/ns/activitystreams",
				"id":                srv.URL + "/users/mallory",
				"type":              "Person",
				"preferredUsername": "mallory",
				"url":               "https://bank-login.example/phish",
				"inbox":             srv.URL + "/users/mallory/inbox",
			})
		case r.URL.Path == "/users/legit":
			w.Header().Set("Content-Type", ContentTypeAP)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"@context":          "https://www.w3.org/ns/activitystreams",
				"id":                srv.URL + "/users/legit",
				"type":              "Person",
				"preferredUsername": "legit",
				"url":               srv.URL + "/@legit",
				"inbox":             srv.URL + "/users/legit/inbox",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-phish", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	aliceProv, err := gov.ProvisionActor(ctx, "req-phish-1", nil, governance.ProvisionActorInput{
		Handle: "alice_phish", Kind: "human", SponsorID: "sp-phish",
	})
	if err != nil {
		t.Fatal(err)
	}

	admin := &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}
	res, err := svc.PublishNote(ctx, "req-phish-pub", admin, aliceProv.Actor, PublishNoteInput{
		Visibility:  "public",
		ContentText: "Hi @mallory@" + host + " and @legit@" + host,
	})
	if err != nil {
		t.Fatalf("PublishNote: %v", err)
	}

	if strings.Contains(res.Note.ContentHTML, "bank-login.example") {
		t.Fatalf("expected cross-site phishing ProfileURL to be rejected, got ContentHTML=%q", res.Note.ContentHTML)
	}
	if !strings.Contains(res.Note.ContentHTML, `href="`+srv.URL+`/users/mallory"`) {
		t.Fatalf("expected cross-site ProfileURL to fall back to actor URI, got ContentHTML=%q", res.Note.ContentHTML)
	}
	if !strings.Contains(res.Note.ContentHTML, `href="`+srv.URL+`/@legit"`) {
		t.Fatalf("expected same-host ProfileURL to be preserved, got ContentHTML=%q", res.Note.ContentHTML)
	}
}
