package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

func TestAdminQueuesAndActorTokenManagement(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	spID := createSponsor(t, inst, "ops-sponsor")
	_, _ = provision(t, inst, map[string]any{
		"handle": "ops_bot", "kind": "agent", "sponsor_id": spID,
	})
	actor, err := inst.store.GetActorByHandle(ctx, "ops_bot")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Mint, list, and revoke scoped actor tokens.
	resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/ops_bot/tokens", inst.admin, map[string]any{
		"name": "mcp-runtime", "scopes": []string{"post", "read_inbox"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("mint token: %d %s", resp.StatusCode, data)
	}
	var minted struct {
		TokenID     string `json:"token_id"`
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(data, &minted)
	if minted.TokenID == "" || minted.AccessToken == "" {
		t.Fatalf("unexpected mint response: %s", data)
	}

	resp, data = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/ops_bot/tokens", inst.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list tokens: %d %s", resp.StatusCode, data)
	}
	var listOut struct {
		Tokens []store.ActorToken `json:"tokens"`
	}
	_ = json.Unmarshal(data, &listOut)
	if len(listOut.Tokens) != 1 || listOut.Tokens[0].Name != "mcp-runtime" || listOut.Tokens[0].RevokedAt != nil {
		t.Fatalf("unexpected token list: %+v", listOut.Tokens)
	}

	// Revoke token and confirm it can no longer authenticate.
	resp, data = doJSON(t, http.MethodDelete, inst.srv.URL+"/api/v1/actors/ops_bot/tokens/"+minted.TokenID, inst.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke token: %d %s", resp.StatusCode, data)
	}
	resp, _ = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/ops_bot/notes", minted.AccessToken, map[string]any{
		"content": "should fail after revoke", "visibility": "public",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after token revoke, got %d", resp.StatusCode)
	}

	// 2. Seed a dead-lettered delivery job, inspect /api/v1/admin/queues, and retry it.
	if err := inst.store.EnqueueDeliveryJob(ctx, &store.DeliveryJob{
		ID:           "dl-job-1",
		LocalActorID: actor.ID,
		TargetInbox:  "https://remote.example/inbox",
		ActivityID:   "https://local/act/1",
		ActivityJSON: `{"type":"Create"}`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := inst.store.FailDeliveryJob(ctx, "dl-job-1", 8, time.Now().UTC(), "dead_letter", "remote 500"); err != nil {
		t.Fatal(err)
	}

	resp, data = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/admin/queues", inst.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin queues: %d %s", resp.StatusCode, data)
	}
	var qOut store.QueueSummary
	_ = json.Unmarshal(data, &qOut)
	if qOut.Delivery.DeadLetter != 1 || len(qOut.DeadLetters) != 1 || qOut.DeadLetters[0].ID != "dl-job-1" {
		t.Fatalf("unexpected queue summary: %+v", qOut)
	}

	resp, data = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/admin/queues/delivery/dl-job-1/retry", inst.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retry dead letter: %d %s", resp.StatusCode, data)
	}
	resp, data = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/admin/queues", inst.admin, nil)
	_ = json.Unmarshal(data, &qOut)
	if qOut.Delivery.DeadLetter != 0 || qOut.Delivery.Pending != 1 {
		t.Fatalf("expected dead_letter=0 pending=1 after retry, got %+v", qOut.Delivery)
	}

	// 4. Outbound following list API returns enriched remote handle/display_name.
	if err := inst.store.UpsertRemoteActor(ctx, &store.RemoteActor{
		URI:         "https://remote.example/users/alice",
		Handle:      "alice@remote.example",
		DisplayName: "Alice Remote",
		InboxURI:    "https://remote.example/users/alice/inbox",
		FetchedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := inst.store.UpsertFollow(ctx, &store.Follow{
		ID:             "fl-out-1",
		LocalActorID:   actor.ID,
		RemoteActorURI: "https://remote.example/users/alice",
		Direction:      "outbound",
		State:          "accepted",
	}); err != nil {
		t.Fatal(err)
	}
	resp, data = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/ops_bot/following", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list following: %d %s", resp.StatusCode, data)
	}
	var flOut struct {
		Following []store.Follow `json:"following"`
	}
	_ = json.Unmarshal(data, &flOut)
	if len(flOut.Following) != 1 || flOut.Following[0].RemoteHandle != "alice@remote.example" || flOut.Following[0].RemoteDisplayName != "Alice Remote" {
		t.Fatalf("unexpected following response: %+v", flOut.Following)
	}
}
