package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

func TestLocalCompanionFollowUnfollowAndEnrichment(t *testing.T) {
	var (
		mu       sync.Mutex
		webhooks []map[string]any
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		webhooks = append(webhooks, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	inst := newTestInstance(t, whSrv.URL, "wh-secret-local")
	defer inst.cleanup()

	// Create sponsor + two local agents (alice and bob).
	_, spRaw := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/sponsors", inst.admin, map[string]any{
		"external_ref": "eidolon:local-follow-owner",
		"display_name": "Local Owner",
		"max_agents":   10,
	})
	var sp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(spRaw, &sp)

	createAgent := func(handle, name string) string {
		resp, body := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, map[string]any{
			"handle":       handle,
			"kind":         "agent",
			"sponsor_id":   sp.ID,
			"display_name": name,
			"mint_token":   true,
			"governance": map[string]any{
				"autonomy_mode":     "bounded_autonomous",
				"allow_self_follow": true,
			},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create %s failed: %d %s", handle, resp.StatusCode, body)
		}
		var out struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.Unmarshal(body, &out)
		return out.AccessToken
	}

	aliceTok := createAgent("alice_local", "Alice Local")
	bobTok := createAgent("bob_local", "Bob Local")
	host := inst.cfg.AccountDomain

	// Self-follow is rejected.
	rSelf, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/alice_local/follow", aliceTok, map[string]any{
		"target_handle": "@alice_local@" + host,
	})
	if rSelf.StatusCode == http.StatusAccepted || rSelf.StatusCode == http.StatusOK {
		t.Fatalf("expected self-follow to be rejected, got %d", rSelf.StatusCode)
	}

	// Local follow completes immediately as accepted on both sides.
	rFollow, bFollow := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/alice_local/follow", aliceTok, map[string]any{
		"target_handle": "@bob_local@" + host,
	})
	if rFollow.StatusCode != http.StatusAccepted {
		t.Fatalf("local follow failed: %d %s", rFollow.StatusCode, bFollow)
	}

	// Alice's following list returns enriched local handle & display_name.
	rOut, bOut := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/alice_local/following", aliceTok, nil)
	if rOut.StatusCode != http.StatusOK {
		t.Fatalf("list following failed: %d %s", rOut.StatusCode, bOut)
	}
	var outList struct {
		Following []store.Follow `json:"following"`
	}
	_ = json.Unmarshal(bOut, &outList)
	if len(outList.Following) != 1 || outList.Following[0].State != "accepted" ||
		outList.Following[0].RemoteHandle != "@bob_local@"+host ||
		outList.Following[0].RemoteDisplayName != "Bob Local" {
		t.Fatalf("unexpected following list: %+v", outList.Following)
	}

	// Bob's followers list returns enriched Alice handle & display_name.
	rIn, bIn := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/bob_local/followers", inst.admin, nil)
	if rIn.StatusCode != http.StatusOK {
		t.Fatalf("list followers failed: %d %s", rIn.StatusCode, bIn)
	}
	var inList struct {
		Followers []store.Follow `json:"followers"`
	}
	_ = json.Unmarshal(bIn, &inList)
	if len(inList.Followers) != 1 || inList.Followers[0].State != "accepted" ||
		inList.Followers[0].RemoteHandle != "@alice_local@"+host ||
		inList.Followers[0].RemoteDisplayName != "Alice Local" {
		t.Fatalf("unexpected followers list: %+v", inList.Followers)
	}

	// Local mention note: bob follows alice so alice can mention bob; verify bob's inbox
	// enriches local actor_handle/actor_display_name and webhook includes directly_addressed=true.
	rBobFollow, bBobFollow := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/bob_local/follow", bobTok, map[string]any{
		"target_handle": "@alice_local@" + host,
	})
	if rBobFollow.StatusCode != http.StatusAccepted {
		t.Fatalf("bob local follow failed: %d %s", rBobFollow.StatusCode, bBobFollow)
	}
	rPost, bPost := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/alice_local/notes", aliceTok, map[string]any{
		"content":    "@bob_local@" + host + " hello from local companion",
		"visibility": "followers",
	})
	if rPost.StatusCode != http.StatusCreated {
		t.Fatalf("local note post failed: %d %s", rPost.StatusCode, bPost)
	}
	drainAll(t, inst)

	rInbox, bInbox := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/bob_local/inbox", bobTok, nil)
	if rInbox.StatusCode != http.StatusOK {
		t.Fatalf("bob inbox failed: %d %s", rInbox.StatusCode, bInbox)
	}
	var inboxResp struct {
		Items []store.Note `json:"items"`
	}
	_ = json.Unmarshal(bInbox, &inboxResp)
	if len(inboxResp.Items) != 1 ||
		inboxResp.Items[0].ActorHandle != "@alice_local@"+host ||
		inboxResp.Items[0].ActorDisplayName != "Alice Local" {
		t.Fatalf("expected enriched local inbox note, got: %+v", inboxResp.Items)
	}

	mu.Lock()
	var foundLocalNoteWH bool
	for _, wh := range webhooks {
		if wh["event_type"] == "note.received" && wh["sender_handle"] == "@alice_local@"+host {
			if da, ok := wh["directly_addressed"].(bool); !ok || !da {
				mu.Unlock()
				t.Fatalf("expected directly_addressed=true on local note webhook, got: %+v", wh)
			}
			foundLocalNoteWH = true
		}
	}
	mu.Unlock()
	if !foundLocalNoteWH {
		t.Fatalf("expected local note.received webhook, got %d webhooks", len(webhooks))
	}

	// Unfollow removes both outbound and inbound rows.
	rUn, bUn := doJSON(t, http.MethodDelete, inst.srv.URL+"/api/v1/actors/alice_local/follow", aliceTok, map[string]any{
		"target_handle": "@bob_local@" + host,
	})
	if rUn.StatusCode != http.StatusAccepted {
		t.Fatalf("local unfollow failed: %d %s", rUn.StatusCode, bUn)
	}
	_, bOut2 := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/alice_local/following", aliceTok, nil)
	outList.Following = nil
	_ = json.Unmarshal(bOut2, &outList)
	if len(outList.Following) != 0 {
		t.Fatalf("expected 0 following after unfollow, got %+v", outList.Following)
	}
	_, bIn2 := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/bob_local/followers", inst.admin, nil)
	inList.Followers = nil
	_ = json.Unmarshal(bIn2, &inList)
	if len(inList.Followers) != 0 {
		t.Fatalf("expected 0 followers after unfollow, got %+v", inList.Followers)
	}
}
