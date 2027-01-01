package api_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

func TestReplyToInboundDMFromNonFollowerAllowed(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()
	ctx := context.Background()

	spID := createSponsor(t, inst, "sp-dm")
	provision(t, inst, map[string]any{
		"handle": "helper_bot", "kind": "agent", "sponsor_id": spID,
		"display_name": "Helper", "mint_token": true,
		"governance": map[string]any{"autonomy_mode": "bounded_autonomous", "allow_direct_messages": true, "hourly_dm_limit": 10, "daily_post_limit": 10},
	})
	actor, err := inst.store.GetActorByHandle(ctx, "helper_bot")
	if err != nil {
		t.Fatalf("get actor: %v", err)
	}

	// Cold DM to a stranger (no prior inbound, no follow) must be denied.
	resp, body := doJSON(t, "POST", inst.srv.URL+"/api/v1/actors/helper_bot/notes", inst.admin, map[string]any{
		"content":    "@stranger@remote.example hi there",
		"visibility": "direct",
		"mentions":   []string{"@stranger@remote.example"},
	})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "cold_dm_to_stranger") {
		t.Fatalf("expected cold_dm_to_stranger 403, got %d %s", resp.StatusCode, string(body))
	}

	// Record an inbound DM from that non-follower stranger (along with the cached remote actor
	// that real inbound federation persists during signature verification).
	if err := inst.store.UpsertRemoteActor(ctx, &store.RemoteActor{
		URI:         "https://remote.example/users/stranger",
		Handle:      "@stranger@remote.example",
		Domain:      "remote.example",
		DisplayName: "Stranger",
		InboxURI:    "https://remote.example/users/stranger/inbox",
	}); err != nil {
		t.Fatalf("seed remote actor: %v", err)
	}
	inboundURI := "https://remote.example/users/stranger/statuses/99"
	if err := inst.store.CreateNote(ctx, &store.Note{
		ID:                "in-99",
		URI:               inboundURI,
		ActorURI:          "https://remote.example/users/stranger",
		RecipientActorID:  actor.ID,
		Direction:         "inbound",
		Visibility:        "direct",
		DirectlyAddressed: true,
		ContentText:       "@helper_bot hello!",
		CreatedAt:         time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed inbound note: %v", err)
	}

	// Replying to that inbound DM (in_reply_to = inboundURI) must be ALLOWED even though they don't follow.
	resp, body = doJSON(t, "POST", inst.srv.URL+"/api/v1/actors/helper_bot/notes", inst.admin, map[string]any{
		"content":     "@stranger@remote.example thanks for reaching out!",
		"visibility":  "direct",
		"in_reply_to": inboundURI,
		"mentions":    []string{"@stranger@remote.example"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected reply to inbound DM to succeed (201), got %d %s", resp.StatusCode, string(body))
	}

	// Regression: an agent must NOT be able to piggyback an unrelated stranger onto an inbound reply.
	resp, body = doJSON(t, "POST", inst.srv.URL+"/api/v1/actors/helper_bot/notes", inst.admin, map[string]any{
		"content":     "@stranger@remote.example @bystander@other.example hi!",
		"visibility":  "direct",
		"in_reply_to": inboundURI,
		"mentions":    []string{"@stranger@remote.example", "@bystander@other.example"},
	})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "cold_dm_to_stranger") {
		t.Fatalf("expected piggybacked cold DM to bystander to fail (403 cold_dm_to_stranger), got %d %s", resp.StatusCode, string(body))
	}
}

func TestAdminDomainPoliciesAndBlockedActorsCRUD(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	// Domain policy: upsert -> list -> delete
	resp, body := doJSON(t, "POST", inst.srv.URL+"/api/v1/admin/domains", inst.admin, map[string]any{
		"domain": "spam.example", "action": "block", "reason": "botnet",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upsert domain: %d %s", resp.StatusCode, string(body))
	}
	resp, body = doJSON(t, "GET", inst.srv.URL+"/api/v1/admin/domains", inst.admin, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "spam.example") {
		t.Fatalf("list domains: %d %s", resp.StatusCode, string(body))
	}
	resp, body = doJSON(t, "DELETE", inst.srv.URL+"/api/v1/admin/domains/spam.example", inst.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete domain: %d %s", resp.StatusCode, string(body))
	}

	// Invalid domain policy action rejected with 400
	resp, body = doJSON(t, "POST", inst.srv.URL+"/api/v1/admin/domains", inst.admin, map[string]any{
		"domain": "bad.example", "action": "nuke",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid domain action, got %d %s", resp.StatusCode, string(body))
	}

	// Blocked remote actor: upsert -> IsRemoteActorBlocked (with and without leading @) -> list -> delete
	resp, body = doJSON(t, "POST", inst.srv.URL+"/api/v1/admin/blocked-actors", inst.admin, map[string]any{
		"actor_uri": "",
		"handle":    "@troll@remote.example",
		"reason":    "mention spam",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upsert blocked actor: %d %s", resp.StatusCode, string(body))
	}
	for _, h := range []string{"@troll@remote.example", "troll@remote.example", "@TROLL@Remote.Example"} {
		blocked, err := inst.store.IsRemoteActorBlocked(context.Background(), "https://remote.example/ap/users/999", h)
		if err != nil || !blocked {
			t.Fatalf("expected handle %q to match blocklist, got blocked=%v err=%v", h, blocked, err)
		}
	}
	resp, body = doJSON(t, "GET", inst.srv.URL+"/api/v1/admin/blocked-actors", inst.admin, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "troll@remote.example") {
		t.Fatalf("list blocked actors: %d %s", resp.StatusCode, string(body))
	}
	resp, body = doJSON(t, "DELETE", inst.srv.URL+"/api/v1/admin/blocked-actors?actor_uri="+url.QueryEscape("@troll@remote.example"), inst.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete blocked actor: %d %s", resp.StatusCode, string(body))
	}
}

func TestReportFormRateLimit(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	spID := createSponsor(t, inst, "sp-rl")
	provision(t, inst, map[string]any{
		"handle": "rl_bot", "kind": "agent", "sponsor_id": spID, "display_name": "RL Bot",
	})

	for i := 1; i <= 6; i++ {
		form := url.Values{"reason": {"test report"}}
		resp, err := http.PostForm(inst.srv.URL+"/report/rl_bot", form)
		if err != nil {
			t.Fatalf("post report #%d: %v", i, err)
		}
		resp.Body.Close()
		if i <= 5 && resp.StatusCode != http.StatusOK {
			t.Fatalf("report #%d: expected 200, got %d", i, resp.StatusCode)
		}
		if i == 6 && resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("report #6: expected 429 rate limit, got %d", resp.StatusCode)
		}
	}
}
