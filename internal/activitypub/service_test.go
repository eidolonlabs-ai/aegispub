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
		"@samantha@social.eidolonlabs.ai": "https://social.eidolonlabs.ai/users/samantha",
		"@elena@social.eidolonlabs.ai":    "https://social.eidolonlabs.ai/users/elena",
	}

	got := FormatNoteHTML(
		"@samantha@social.eidolonlabs.ai Thanks & hi to @elena@social.eidolonlabs.ai and @unknown@nowhere.test!\nSee https://example.com/@samantha@social.eidolonlabs.ai <ok>",
		hrefs,
	)
	want := `<p><span class="h-card" translate="no"><a href="https://social.eidolonlabs.ai/users/samantha" class="u-url mention">@<span>samantha</span></a></span> Thanks &amp; hi to <span class="h-card" translate="no"><a href="https://social.eidolonlabs.ai/users/elena" class="u-url mention">@<span>elena</span></a></span> and @unknown@nowhere.test!<br/>See https://example.com/@samantha@social.eidolonlabs.ai &lt;ok&gt;</p>`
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
