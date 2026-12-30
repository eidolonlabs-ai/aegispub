package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/activitypub"
	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/mcp"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
	"github.com/eidolonlabs-ai/aegispub/internal/webhooks"
)

func TestMCPFollowGovernancePausedFreezeSandboxAndInboxAttachments(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 5)
	}
	sealer, err := crypto.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             "local.test",
		AccountDomain:          "local.test",
		AdminAPIKey:            "admin-key",
		InstanceName:           "MCP Test",
		AllowPrivateFederation: true,
	}
	authn := auth.NewAuthenticator(st, cfg.AdminAPIKey, nil, nil)
	gov := governance.NewEngine(st, cfg, sealer, nil)
	wh := webhooks.NewDispatcher(st, cfg, sealer, nil)
	ap := activitypub.NewService(st, cfg, sealer, gov, wh, nil)
	srv := mcp.NewServer(st, cfg, authn, gov, ap, nil)

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-1", DisplayName: "Mark", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	policy := store.DefaultAgentGovernance()
	policy.AllowedDomains = []string{"allowed.example"}
	res, err := gov.ProvisionActor(ctx, "req-1", &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}, governance.ProvisionActorInput{
		Handle:     "aria",
		Kind:       "agent",
		SponsorID:  "sp-1",
		Governance: &policy,
		MintToken:  true,
	})
	if err != nil {
		t.Fatal(err)
	}

	callMCP := func(token, tool string, args map[string]any) (string, bool) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": tool, "arguments": args},
		})
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200 from MCP JSON-RPC, got %d: %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		txt := ""
		if len(out.Result.Content) > 0 {
			txt = out.Result.Content[0].Text
		}
		return txt, out.Result.IsError
	}

	// 1. Sandbox blocks follow_actor outside allowed.example.
	txt, isErr := callMCP(res.AccessToken, "follow_actor", map[string]any{"target_handle": "@bob@evil.example"})
	if !isErr || !strings.Contains(txt, "target_domain_blocked_or_outside_sandbox") {
		t.Fatalf("expected MCP follow_actor outside sandbox to fail, got isErr=%v txt=%q", isErr, txt)
	}

	// 2. Paused agent cannot call follow_actor or update_my_profile.
	actor, _ := st.GetActorByID(ctx, res.Actor.ID)
	actor.Status = "paused"
	if err := st.UpdateActor(ctx, actor); err != nil {
		t.Fatal(err)
	}
	txt, isErr = callMCP(res.AccessToken, "follow_actor", map[string]any{"target_handle": "@bob@allowed.example"})
	if !isErr || !strings.Contains(txt, "actor_status_paused") {
		t.Fatalf("expected paused agent follow_actor to be denied, got isErr=%v txt=%q", isErr, txt)
	}
	txt, isErr = callMCP(res.AccessToken, "update_my_profile", map[string]any{"bio": "paused edit"})
	if !isErr || !strings.Contains(txt, "paused") {
		t.Fatalf("expected paused agent update_my_profile to be denied, got isErr=%v txt=%q", isErr, txt)
	}

	// 3. read_my_inbox includes image attachments.
	if err := st.CreateNote(ctx, &store.Note{
		ID:               "in-img-1",
		URI:              "https://allowed.example/notes/1",
		ActorURI:         "https://allowed.example/users/bob",
		RecipientActorID: actor.ID,
		Direction:        "inbound",
		Visibility:       "public",
		ContentText:      "photo",
		Attachments: []store.NoteAttachment{{
			URL:       "https://allowed.example/media/1.png",
			MediaType: "image/png",
			AltText:   "sunset",
		}},
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	txt, isErr = callMCP(res.AccessToken, "read_my_inbox", map[string]any{"limit": 5})
	if isErr || !strings.Contains(txt, "https://allowed.example/media/1.png") || !strings.Contains(txt, "sunset") {
		t.Fatalf("expected read_my_inbox to include attachments, got isErr=%v txt=%s", isErr, txt)
	}
}
