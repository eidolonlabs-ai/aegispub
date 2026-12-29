package activitypub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/webhooks"
)

// C3: a server must not be able to plant another host's actor id (with its own key) in our cache.
func TestFetchRemoteActorRejectsForeignID(t *testing.T) {
	ctx := context.Background()
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "https://mastodon.social/users/victim",
			"type":  "Person",
			"inbox": "https://mastodon.social/users/victim/inbox",
			"publicKey": map[string]any{
				"id":           "https://mastodon.social/users/victim#main-key",
				"owner":        "https://mastodon.social/users/victim",
				"publicKeyPem": "attacker-key",
			},
		})
	}))
	defer evil.Close()

	st, err := store.Open(ctx, ":memory:")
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
	if _, err := st.GetRemoteActorByURI(ctx, "https://mastodon.social/users/victim"); err == nil {
		t.Fatal("foreign actor id was cached")
	}
}
