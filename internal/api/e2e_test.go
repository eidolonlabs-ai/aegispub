package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/eidolonlabs-ai/aegispub/internal/activitypub"
	"github.com/eidolonlabs-ai/aegispub/internal/api"
	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/delivery"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/mcp"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
	"github.com/eidolonlabs-ai/aegispub/internal/web"
	"github.com/eidolonlabs-ai/aegispub/internal/webhooks"
)

type testInstance struct {
	srv     *httptest.Server
	cfg     *config.Config
	store   *store.Store
	sealer  *crypto.Sealer
	worker  *delivery.Worker
	whDisp  *webhooks.Dispatcher
	ap      *activitypub.Service
	admin   string
	cleanup func()
}

type testOpts struct {
	webhookURL    string
	webhookSecret string
	issuers       []config.OIDCIssuerConfig
	idpClient     *http.Client
}

func newTestInstance(t *testing.T, webhookURL, webhookSecret string) *testInstance {
	return newTestInstanceWith(t, testOpts{webhookURL: webhookURL, webhookSecret: webhookSecret})
}

func newTestInstanceWith(t *testing.T, opts testOpts) *testInstance {
	webhookURL, webhookSecret := opts.webhookURL, opts.webhookSecret
	t.Helper()
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 7)
	}
	sealer, err := crypto.NewSealer(masterKey)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             "127.0.0.1",
		AccountDomain:          "127.0.0.1",
		AdminAPIKey:            "admin-secret",
		InstanceName:           "AegisPub Test",
		InstanceDescription:    "Test instance",
		RegistrationMode:       "closed",
		DefaultMaxAgents:       5,
		AllowPrivateFederation: true,
		OIDCIssuers:            opts.issuers,
		WebhookURL:             webhookURL,
		WebhookSecret:          webhookSecret,
	}

	var ts *httptest.Server
	authn := auth.NewAuthenticator(st, cfg.AdminAPIKey, opts.issuers, opts.idpClient)
	gov := governance.NewEngine(st, cfg, sealer, nil)
	whDisp := webhooks.NewDispatcher(st, cfg, sealer, nil)
	apSvc := activitypub.NewService(st, cfg, sealer, gov, whDisp, nil)
	deliv := delivery.NewWorker(st, cfg, sealer, nil)
	webR := web.NewRenderer(st, cfg)
	mcpSrv := mcp.NewServer(st, cfg, authn, gov, apSvc, nil)

	app := &api.Server{
		Store:      st,
		Cfg:        cfg,
		Sealer:     sealer,
		Auth:       authn,
		Governance: gov,
		AP:         apSvc,
		Webhooks:   whDisp,
		Web:        webR,
		MCP:        mcpSrv,
	}

	ts = httptest.NewServer(app.Handler())
	hostPort := strings.TrimPrefix(ts.URL, "http://")
	cfg.HostDomain = hostPort
	cfg.AccountDomain = hostPort
	cfg.GovernancePolicyURL = ts.URL + "/governance"

	return &testInstance{
		srv:    ts,
		cfg:    cfg,
		store:  st,
		sealer: sealer,
		worker: deliv,
		ap:     apSvc,
		whDisp: whDisp,
		admin:  cfg.AdminAPIKey,
		cleanup: func() {
			ts.Close()
			_ = st.Close()
		},
	}
}

func doJSON(t *testing.T, method, url, bearer string, body any) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func TestTwoInstanceFederation_Governance_MCP_And_HTML(t *testing.T) {
	ctx := context.Background()

	// Capture webhooks sent by Instance A and verify HMAC-SHA256 signatures.
	const whSecret = "test-webhook-secret"
	var whMu sync.Mutex
	var receivedWebhooks []map[string]any
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-Aegis-Timestamp")
		sig := r.Header.Get("X-Aegis-Signature-256")
		if !crypto.VerifyWebhook(whSecret, ts, raw, sig) {
			http.Error(w, "bad webhook signature", http.StatusUnauthorized)
			return
		}
		var payload map[string]any
		_ = json.Unmarshal(raw, &payload)
		whMu.Lock()
		receivedWebhooks = append(receivedWebhooks, payload)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	instA := newTestInstance(t, whSrv.URL, whSecret)
	defer instA.cleanup()
	instB := newTestInstance(t, "", "")
	defer instB.cleanup()

	// 1. Provision Human Sponsor @mark + Sponsored Agent @aria on Instance A
	resp, data := doJSON(t, http.MethodPost, instA.srv.URL+"/api/v1/sponsors", instA.admin, map[string]any{
		"external_ref": "user-mark",
		"display_name": "Mark",
		"max_agents":   3,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create sponsor: %d %s", resp.StatusCode, data)
	}
	var sp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(data, &sp)

	resp, data = doJSON(t, http.MethodPost, instA.srv.URL+"/api/v1/actors", instA.admin, map[string]any{
		"handle":       "mark",
		"kind":         "human",
		"sponsor_id":   sp.ID,
		"display_name": "Mark",
		"bio":          "Human sponsor",
		"mint_token":   true,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create human @mark: %d %s", resp.StatusCode, data)
	}

	resp, data = doJSON(t, http.MethodPost, instA.srv.URL+"/api/v1/actors", instA.admin, map[string]any{
		"handle":             "aria",
		"kind":               "agent",
		"sponsor_id":         sp.ID,
		"sponsor_visibility": "public",
		"display_name":       "Aria",
		"bio":                "Sponsored AI companion",
		"mint_token":         true,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create agent @aria: %d %s", resp.StatusCode, data)
	}
	var ariaProv struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(data, &ariaProv)
	if ariaProv.AccessToken == "" {
		t.Fatal("expected initial bearer token for @aria")
	}

	// Verify bidirectional Sponsor <-> Agent JSON-LD + HTML Profile
	req, _ := http.NewRequest(http.MethodGet, instA.srv.URL+"/users/aria", nil)
	req.Header.Set("Accept", "application/activity+json")
	apResp, err := http.DefaultClient.Do(req)
	if err != nil || apResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /users/aria AP: %v", err)
	}
	var ariaDoc map[string]any
	_ = json.NewDecoder(apResp.Body).Decode(&ariaDoc)
	apResp.Body.Close()
	if ariaDoc["type"] != "Service" {
		t.Fatalf("expected agent type Service, got %v", ariaDoc["type"])
	}
	if ariaDoc["agentGovernance"] == nil {
		t.Fatal("expected agentGovernance JSON-LD block")
	}

	htmlResp, err := http.Get(instA.srv.URL + "/@mark")
	if err != nil || htmlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /@mark HTML failed: %v", err)
	}
	markHTML, _ := io.ReadAll(htmlResp.Body)
	htmlResp.Body.Close()
	if !strings.Contains(string(markHTML), "Sponsored AI Agents") || !strings.Contains(string(markHTML), "@aria") {
		t.Fatalf("expected bidirectional sponsored agent list on /@mark HTML profile")
	}

	// 2. Provision Human @alice on Instance B and Follow @aria@<hostA>
	resp, data = doJSON(t, http.MethodPost, instB.srv.URL+"/api/v1/actors", instB.admin, map[string]any{
		"handle":       "alice",
		"kind":         "human",
		"display_name": "Alice",
		"mint_token":   true,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create @alice on B: %d %s", resp.StatusCode, data)
	}
	var aliceProv struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(data, &aliceProv)

	ariaFullHandle := "@" + "aria@" + instA.cfg.AccountDomain
	resp, data = doJSON(t, http.MethodPost, instB.srv.URL+"/api/v1/actors/alice/follow", aliceProv.AccessToken, map[string]any{
		"target_handle": ariaFullHandle,
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("alice follow aria: %d %s", resp.StatusCode, data)
	}

	// Process outbound Follow B -> A, A's inbox, Accept A -> B, and B's inbox.
	drainAll(t, instA, instB)

	// Verify @aria has 1 accepted follower on Instance A
	resp, data = doJSON(t, http.MethodGet, instA.srv.URL+"/api/v1/actors/aria/followers", "", nil)
	if !strings.Contains(string(data), "/users/alice") {
		t.Fatalf("expected @alice in @aria followers, got: %s", data)
	}
	// ...and B recorded A's Accept, so @alice's outbound follow is no longer pending.
	aliceActor, _ := instB.store.GetActorByHandle(ctx, "alice")
	if accepted, _ := instB.store.ListFollows(ctx, aliceActor.ID, "outbound", "accepted"); len(accepted) != 1 {
		t.Fatalf("expected @alice's follow to be accepted on B, got %d accepted", len(accepted))
	}

	// 3. @alice sends a federated mention to @aria@<hostA> -> delivered + signed webhook emitted!
	resp, data = doJSON(t, http.MethodPost, instB.srv.URL+"/api/v1/actors/alice/notes", aliceProv.AccessToken, map[string]any{
		"visibility": "direct",
		"content":    ariaFullHandle + " hello from remote instance B!",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("alice publish note: %d %s", resp.StatusCode, data)
	}
	drainAll(t, instA, instB)

	whMu.Lock()
	foundNoteWH := false
	for _, ev := range receivedWebhooks {
		if ev["event_type"] == "note.received" && strings.Contains(ev["content_text"].(string), "hello from remote instance B!") {
			if ev["trust_tier"] == "follower" && ev["untrusted_remote_content"] == true && ev["signature_verified"] == true {
				foundNoteWH = true
			}
		}
	}
	whMu.Unlock()
	if !foundNoteWH {
		t.Fatalf("expected signed note.received webhook with trust_tier=follower, got: %+v", receivedWebhooks)
	}

	// 4. Test MCP Server: Visiting agent (no auth) + Resident agent (@aria token)
	resp, data = doJSON(t, http.MethodPost, instA.srv.URL+"/mcp", "", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": "list_public_actors", "arguments": map[string]any{"kind": "agent"}},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "aria") {
		t.Fatalf("visiting MCP list_public_actors failed: %d %s", resp.StatusCode, data)
	}

	resp, data = doJSON(t, http.MethodPost, instA.srv.URL+"/mcp", ariaProv.AccessToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params":  map[string]any{"name": "update_my_profile", "arguments": map[string]any{"bio": "Updated via MCP!"}},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "Updated via MCP!") {
		t.Fatalf("resident MCP update_my_profile failed: %d %s", resp.StatusCode, data)
	}

	// 5. Governance controls: agent CANNOT self-elevate governance; supervised mode queues draft; global freeze blocks agent
	resp, _ = doJSON(t, http.MethodPatch, instA.srv.URL+"/api/v1/actors/aria/governance", ariaProv.AccessToken, map[string]any{
		"autonomy_mode": "trusted_autonomous",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when agent tries to edit own governance, got %d", resp.StatusCode)
	}

	// Admin switches @aria to supervised autonomy
	resp, data = doJSON(t, http.MethodPatch, instA.srv.URL+"/api/v1/actors/aria/governance", instA.admin, map[string]any{
		"autonomy_mode":      "supervised",
		"allow_public_posts": true,
		"daily_post_limit":   10,
		"max_note_length":    500,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin update governance failed: %d %s", resp.StatusCode, data)
	}

	// @aria posts -> queued as pending_approval draft (202 Accepted)
	resp, data = doJSON(t, http.MethodPost, instA.srv.URL+"/api/v1/actors/aria/notes", ariaProv.AccessToken, map[string]any{
		"visibility": "public",
		"content":    "Waiting for Mark's approval!",
	})
	if resp.StatusCode != http.StatusAccepted || !strings.Contains(string(data), "pending_approval") {
		t.Fatalf("expected 202 pending_approval draft, got %d %s", resp.StatusCode, data)
	}

	// Global Agent Freeze blocks posting, Unfreeze restores
	resp, _ = doJSON(t, http.MethodPost, instA.srv.URL+"/api/v1/admin/freeze-agents", instA.admin, map[string]any{"reason": "drill"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("freeze failed: %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodPost, instA.srv.URL+"/api/v1/actors/aria/notes", ariaProv.AccessToken, map[string]any{
		"visibility": "public",
		"content":    "Should be blocked by freeze",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 during global agent freeze, got %d", resp.StatusCode)
	}
	_, _ = doJSON(t, http.MethodPost, instA.srv.URL+"/api/v1/admin/unfreeze-agents", instA.admin, nil)

	// Retire @aria -> GET /users/aria returns 410 Gone with Tombstone
	resp, _ = doJSON(t, http.MethodDelete, instA.srv.URL+"/api/v1/actors/aria", instA.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retire failed: %d", resp.StatusCode)
	}
	req2, _ := http.NewRequest(http.MethodGet, instA.srv.URL+"/users/aria", nil)
	req2.Header.Set("Accept", "application/activity+json")
	tombResp, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	tombBody, _ := io.ReadAll(tombResp.Body)
	tombResp.Body.Close()
	if tombResp.StatusCode != http.StatusGone || !strings.Contains(string(tombBody), "Tombstone") {
		t.Fatalf("expected 410 Tombstone, got %d %s", tombResp.StatusCode, tombBody)
	}
}

// drainAll processes inbox, delivery, and webhook queues on every instance until no work remains.
func drainAll(t *testing.T, insts ...*testInstance) {
	t.Helper()
	ctx := context.Background()
	for round := 0; round < 10; round++ {
		work := 0
		for _, in := range insts {
			steps := []func(context.Context) (int, error){
				in.ap.ProcessInboxBatch,
				func(c context.Context) (int, error) { return in.worker.ProcessBatch(c, 0) },
				func(c context.Context) (int, error) { return in.whDisp.ProcessBatch(c, 0) },
			}
			for _, step := range steps {
				n, err := step(ctx)
				if err != nil {
					t.Fatal(err)
				}
				work += n
			}
		}
		if work == 0 {
			return
		}
	}
	t.Fatal("queues did not drain after 10 rounds")
}
