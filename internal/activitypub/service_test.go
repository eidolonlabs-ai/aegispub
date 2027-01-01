package activitypub

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
	"github.com/eidolonlabs-ai/aegispub/internal/webhooks"
)

// C3: a server must not be able to plant another host's actor id (with its own key) in our cache.
func TestFetchRemoteActorRejectsForeignID(t *testing.T) {
	ctx := context.Background()
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
