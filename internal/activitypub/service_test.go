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
