package api_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/activitypub"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

// TestBlocker1_SlowAndConcurrentProfileEditsCannotUndoPause verifies that neither a slow held-open
// profile PATCH nor concurrent profile edits can revert an actor's paused status back to active.
func TestBlocker1_SlowAndConcurrentProfileEditsCannotUndoPause(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	spID := createSponsor(t, inst, "pause-race-sponsor")
	agentTok, _ := provision(t, inst, map[string]any{
		"handle":     "race_bot",
		"kind":       "agent",
		"sponsor_id": spID,
		"mint_token": true,
	})

	// 1. Deliberate slow-body case: agent starts PATCH /api/v1/actors/me, pauses mid-body, then finishes.
	pr, pw := io.Pipe()
	patchDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPatch, inst.srv.URL+"/api/v1/actors/me", pr)
		req.Header.Set("Authorization", "Bearer "+agentTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			patchDone <- 0
			return
		}
		resp.Body.Close()
		patchDone <- resp.StatusCode
	}()

	// Write the opening bytes so the handler resolves the active actor and blocks reading r.Body.
	_, _ = pw.Write([]byte(`{"bio":`))
	time.Sleep(40 * time.Millisecond)

	// Admin pauses the agent while the PATCH request is in flight.
	pResp, pData := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/race_bot/pause", inst.admin, nil)
	if pResp.StatusCode != http.StatusOK {
		t.Fatalf("pause failed: %d %s", pResp.StatusCode, pData)
	}

	// Agent finishes sending its PATCH body.
	_, _ = pw.Write([]byte(`"sneaky unpause attempt"}`))
	_ = pw.Close()
	patchStatus := <-patchDone
	if patchStatus != http.StatusForbidden {
		t.Fatalf("expected in-flight self-edit after pause to return 403, got %d", patchStatus)
	}

	actor, err := inst.store.GetActorByHandle(ctx, "race_bot")
	if err != nil {
		t.Fatal(err)
	}
	if actor.Status != "paused" {
		t.Fatalf("agent undid its own pause! status=%q", actor.Status)
	}

	// Posting while paused must be denied.
	postResp, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", agentTok, map[string]any{
		"content": "still paused?", "visibility": "public",
	})
	if postResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 posting after pause, got %d", postResp.StatusCode)
	}

	// 2. Concurrent profile PATCH + pause storm: 30 rounds, pause must NEVER be lost.
	for round := 0; round < 30; round++ {
		rResp, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/race_bot/resume", inst.admin, nil)
		if rResp.StatusCode != http.StatusOK {
			t.Fatalf("resume round %d failed: %d", round, rResp.StatusCode)
		}
		var wg sync.WaitGroup
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				_, _ = doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/actors/me", agentTok, map[string]any{
					"bio": fmt.Sprintf("concurrent edit %d-%d", round, idx),
				})
			}(w)
		}
		pResp, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/race_bot/pause", inst.admin, nil)
		if pResp.StatusCode != http.StatusOK {
			t.Fatalf("pause round %d failed: %d", round, pResp.StatusCode)
		}
		wg.Wait()

		a, err := inst.store.GetActorByHandle(ctx, "race_bot")
		if err != nil {
			t.Fatal(err)
		}
		if a.Status != "paused" {
			t.Fatalf("round %d lost pause under concurrent profile edits: status=%s", round, a.Status)
		}
	}
}

// TestBlocker2_FreezeCheckedAndQueuedPostsBlockedWhileRetirementTombstonesDeliver verifies:
// 1)Queued posts are stopped when an agent is paused or globally frozen,
// 2)Delete(Actor) tombstones STILL deliver when an actor is retired,
// 3)Freeze/Unfreeze return 500 if the database write fails.
func TestBlocker2_FreezeCheckedAndQueuedPostsBlockedWhileRetirementTombstonesDeliver(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	var receivedTypes sync.Map
	var receivedCount atomic.Int32
	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var act map[string]any
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &act)
		if typ, _ := act["type"].(string); typ != "" {
			receivedTypes.Store(typ, true)
		}
		receivedCount.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer remoteSrv.Close()

	remoteHost := strings.TrimPrefix(remoteSrv.URL, "http://")
	if err := inst.store.UpsertRemoteActor(ctx, &store.RemoteActor{
		URI:         remoteSrv.URL + "/users/bob",
		Handle:      "@bob@" + remoteHost,
		Domain:      remoteHost,
		DisplayName: "Bob",
		InboxURI:    remoteSrv.URL + "/users/bob/inbox",
		FetchedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	spID := createSponsor(t, inst, "freeze-sponsor")
	agentTok, _ := provision(t, inst, map[string]any{
		"handle":     "freeze_bot",
		"kind":       "agent",
		"sponsor_id": spID,
		"mint_token": true,
	})
	actor, err := inst.store.GetActorByHandle(ctx, "freeze_bot")
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.store.UpsertFollow(ctx, &store.Follow{
		ID:             "fl-freeze-1",
		LocalActorID:   actor.ID,
		RemoteActorURI: remoteSrv.URL + "/users/bob",
		Direction:      "inbound",
		State:          "accepted",
	}); err != nil {
		t.Fatal(err)
	}

	// Queue an outbound post, then immediately trigger global freeze BEFORE the worker drains.
	pResp, pData := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", agentTok, map[string]any{
		"content": "queued right before freeze", "visibility": "public",
	})
	if pResp.StatusCode != http.StatusCreated {
		t.Fatalf("publish before freeze: %d %s", pResp.StatusCode, pData)
	}

	fResp, fData := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/admin/freeze-agents", inst.admin, map[string]any{
		"reason": "incident drill",
	})
	if fResp.StatusCode != http.StatusOK {
		t.Fatalf("freeze failed: %d %s", fResp.StatusCode, fData)
	}

	if _, err := inst.worker.ProcessBatch(ctx, 20); err != nil {
		t.Fatal(err)
	}
	if got := receivedCount.Load(); got != 0 {
		t.Fatalf("queued post was delivered despite global agent freeze! count=%d", got)
	}

	// Unfreeze, queue another post, then PAUSE the individual agent before worker drains.
	uResp, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/admin/unfreeze-agents", inst.admin, nil)
	if uResp.StatusCode != http.StatusOK {
		t.Fatalf("unfreeze failed: %d", uResp.StatusCode)
	}
	pResp, _ = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", agentTok, map[string]any{
		"content": "queued right before pause", "visibility": "public",
	})
	if pResp.StatusCode != http.StatusCreated {
		t.Fatalf("publish before pause: %d", pResp.StatusCode)
	}
	pauseResp, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/freeze_bot/pause", inst.admin, nil)
	if pauseResp.StatusCode != http.StatusOK {
		t.Fatalf("pause failed: %d", pauseResp.StatusCode)
	}
	if _, err := inst.worker.ProcessBatch(ctx, 20); err != nil {
		t.Fatal(err)
	}
	if got := receivedCount.Load(); got != 0 {
		t.Fatalf("queued post was delivered despite agent pause! count=%d", got)
	}

	// Retire the actor: Delete(Actor) tombstone MUST still deliver even though status is "retired".
	delResp, delData := doJSON(t, http.MethodDelete, inst.srv.URL+"/api/v1/actors/freeze_bot", inst.admin, nil)
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("retire failed: %d %s", delResp.StatusCode, delData)
	}
	if _, err := inst.worker.ProcessBatch(ctx, 20); err != nil {
		t.Fatal(err)
	}
	if _, ok := receivedTypes.Load("Delete"); !ok {
		t.Fatalf("expected Delete(Actor) tombstone to be delivered for retired actor")
	}

	// Close the DB store and verify freeze/unfreeze return 500 instead of a false 200 OK.
	_ = inst.store.Close()
	errFreezeResp, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/admin/freeze-agents", inst.admin, map[string]any{"reason": "db down"})
	if errFreezeResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 when freeze DB write fails, got %d", errFreezeResp.StatusCode)
	}
	errUnfreezeResp, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/admin/unfreeze-agents", inst.admin, nil)
	if errUnfreezeResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 when unfreeze DB write fails, got %d", errUnfreezeResp.StatusCode)
	}
}

// TestBlocker3_FollowersOnlyRulesAndEidolonPublicPostCeiling verifies:
// 1) Disabling public posts & DMs blocks followers-only posts too,
// 2) Explicit allow_followers_posts=true permits followers-only posts to followers while blocking cold mentions to non-followers,
// 3) AEGIS_AGENT_ALLOW_PUBLIC_POSTS=false (Cfg.DisallowAgentPublicPosts=true) enforces Eidolon's no-public-agent-posts ceiling across provisioning, governance updates, and publishing.
func TestBlocker3_FollowersOnlyRulesAndEidolonPublicPostCeiling(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	var strangerDeliveries atomic.Int32
	var followerDeliveries atomic.Int32
	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/stranger/inbox":
			strangerDeliveries.Add(1)
		case "/users/fan/inbox":
			followerDeliveries.Add(1)
		case "/.well-known/webfinger":
			res := r.URL.Query().Get("resource")
			user := "stranger"
			if strings.Contains(res, "fan@") {
				user = "fan"
			}
			w.Header().Set("Content-Type", "application/jrd+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject": res,
				"links": []map[string]any{{
					"rel":  "self",
					"type": "application/activity+json",
					"href": "http://" + r.Host + "/users/" + user,
				}},
			})
			return
		case "/users/stranger", "/users/fan":
			user := strings.TrimPrefix(r.URL.Path, "/users/")
			w.Header().Set("Content-Type", "application/activity+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"@context":          "https://www.w3.org/ns/activitystreams",
				"id":                "http://" + r.Host + "/users/" + user,
				"type":              "Person",
				"preferredUsername": user,
				"inbox":             "http://" + r.Host + "/users/" + user + "/inbox",
			})
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer remoteSrv.Close()
	remoteHost := strings.TrimPrefix(remoteSrv.URL, "http://")

	spID := createSponsor(t, inst, "eidolon-sponsor")

	// 1. Agent with allow_public_posts=false AND allow_direct_messages=false MUST be denied for followers-only posts.
	silentTok, _ := provision(t, inst, map[string]any{
		"handle":     "silent_bot",
		"kind":       "agent",
		"sponsor_id": spID,
		"mint_token": true,
		"governance": map[string]any{
			"allow_public_posts":    false,
			"allow_direct_messages": false,
		},
	})
	resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", silentTok, map[string]any{
		"content":    "Hello @stranger@" + remoteHost,
		"visibility": "followers",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected followers-only post to be denied when public posts disabled, got %d %s", resp.StatusCode, data)
	}

	// 2. Enable Eidolon instance-wide ceiling: Cfg.DisallowAgentPublicPosts = true.
	inst.cfg.DisallowAgentPublicPosts = true

	// Provisioning a new agent under Eidolon mode defaults allow_public_posts to false.
	eidolonTok, _ := provision(t, inst, map[string]any{
		"handle":     "eidolon_bot",
		"kind":       "agent",
		"sponsor_id": spID,
		"mint_token": true,
	})
	eidolonActor, err := inst.store.GetActorByHandle(ctx, "eidolon_bot")
	if err != nil {
		t.Fatal(err)
	}
	if eidolonActor.Governance.AllowPublicPosts {
		t.Fatalf("expected new agent AllowPublicPosts=false when DisallowAgentPublicPosts=true")
	}

	// Sponsor/admin attempting to enable allow_public_posts via PATCH /governance MUST be rejected.
	gResp, gData := doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/actors/eidolon_bot/governance", inst.admin, map[string]any{
		"allow_public_posts": true,
	})
	if gResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected governance PATCH enabling public posts to fail with 403, got %d %s", gResp.StatusCode, gData)
	}

	// Even if a pre-existing DB row had allow_public_posts=true, public & unlisted posts are hard-blocked at publish time.
	legacyGov := eidolonActor.Governance
	legacyGov.AllowPublicPosts = true
	allowFollowers := true
	legacyGov.AllowFollowersPosts = &allowFollowers
	if err := inst.store.UpdateActorGovernance(ctx, eidolonActor.ID, legacyGov); err != nil {
		t.Fatal(err)
	}
	for _, blockedVis := range []string{"public", "unlisted"} {
		vResp, vData := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", eidolonTok, map[string]any{
			"content":    "Trying " + blockedVis,
			"visibility": blockedVis,
		})
		if vResp.StatusCode != http.StatusForbidden || !strings.Contains(string(vData), "instance_agent_public_posts_disabled") {
			t.Fatalf("expected %s post blocked by instance ceiling, got %d %s", blockedVis, vResp.StatusCode, vData)
		}
	}

	// With allow_followers_posts=true, mentioning a non-follower stranger in a followers-only post is STILL denied!
	coldResp, coldData := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", eidolonTok, map[string]any{
		"content":    "Cold followers mention @stranger@" + remoteHost,
		"visibility": "followers",
	})
	if coldResp.StatusCode != http.StatusForbidden || !strings.Contains(string(coldData), "cold_mention_to_non_follower") {
		t.Fatalf("expected cold mention in followers post to be denied, got %d %s", coldResp.StatusCode, coldData)
	}
	if strangerDeliveries.Load() != 0 {
		t.Fatalf("stranger received followers-only post!")
	}

	// Register @fan as an accepted follower; followers-only post mentioning @fan (with trailing full stop!) succeeds and delivers!
	if err := inst.store.UpsertRemoteActor(ctx, &store.RemoteActor{
		URI:         remoteSrv.URL + "/users/fan",
		Handle:      "@fan@" + remoteHost,
		Domain:      remoteHost,
		DisplayName: "Fan",
		InboxURI:    remoteSrv.URL + "/users/fan/inbox",
		FetchedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := inst.store.UpsertFollow(ctx, &store.Follow{
		ID:             "fl-fan-1",
		LocalActorID:   eidolonActor.ID,
		RemoteActorURI: remoteSrv.URL + "/users/fan",
		Direction:      "inbound",
		State:          "accepted",
	}); err != nil {
		t.Fatal(err)
	}

	okResp, okData := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", eidolonTok, map[string]any{
		"content":    "Thanks @fan@" + remoteHost + ".",
		"visibility": "followers",
	})
	if okResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected followers post to accepted follower (with trailing dot) to succeed, got %d %s", okResp.StatusCode, okData)
	}
	if _, err := inst.worker.ProcessBatch(ctx, 20); err != nil {
		t.Fatal(err)
	}
	if followerDeliveries.Load() != 1 {
		t.Fatalf("expected follower mention with trailing period to deliver once, got %d", followerDeliveries.Load())
	}
}

// TestBlocker4_DomainSandboxCannotBeBypassed reproduces all handle-smuggling, port, trailing-dot,
// subdomain, and URL-mention vectors from Blocker 4.
func TestBlocker4_DomainSandboxCannotBeBypassed(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	var evilHits atomic.Int32
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()
	evilHost := strings.TrimPrefix(evilSrv.URL, "http://")

	spID := createSponsor(t, inst, "sandbox-sponsor")

	// 1. Allowlist bypass attempts (@a@evil/x?@allowed.example and raw https:// URL mentions).
	allowTok, _ := provision(t, inst, map[string]any{
		"handle":     "allowlist_bot",
		"kind":       "agent",
		"sponsor_id": spID,
		"mint_token": true,
		"governance": map[string]any{
			"allow_cold_dms":  true,
			"allowed_domains": []string{"allowed.example"},
		},
	})
	smuggled := []string{
		"@a@" + evilHost + "/x?@allowed.example",
		"a@" + evilHost + "#@allowed.example",
		"https://user@" + evilHost + "/users/a",
		"@a@evil.example@allowed.example",
	}
	for _, bad := range smuggled {
		resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", allowTok, map[string]any{
			"content":    "hello",
			"visibility": "public",
			"mentions":   []string{bad},
		})
		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("smuggled handle %q was accepted! status=%d body=%s", bad, resp.StatusCode, data)
		}
	}
	if evilHits.Load() != 0 {
		t.Fatalf("evil host received %d requests during allowlist smuggling test", evilHits.Load())
	}

	// 2. Blocklist bypass attempts: trailing dot, explicit port, and subdomains.
	blockTok, _ := provision(t, inst, map[string]any{
		"handle":     "blocklist_bot",
		"kind":       "agent",
		"sponsor_id": spID,
		"mint_token": true,
		"governance": map[string]any{
			"allow_cold_dms":  true,
			"blocked_domains": []string{"evil.example"},
		},
	})
	for _, blockedMention := range []string{
		"@bob@evil.example",
		"@bob@evil.example.",
		"@bob@evil.example:443",
		"@bob@sub.evil.example",
		"@bob@deep.sub.evil.example:8443",
	} {
		resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", blockTok, map[string]any{
			"content":    "ping",
			"visibility": "public",
			"mentions":   []string{blockedMention},
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected %q to be blocked by blocked_domains=['evil.example'], got %d %s", blockedMention, resp.StatusCode, data)
		}
	}
}

// TestConcurrentLimits_ManualFollowerApproval_UpdateActor_And_XFFRateLimit verifies the high-impact
// secondary fixes: serialized max_agents & daily_post_limit, manual follower approve/reject,
// outbound Update(Actor) on profile edits, and spoof-resistant X-Forwarded-For rate limiting.
func TestConcurrentLimits_ManualFollowerApproval_UpdateActor_And_XFFRateLimit(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()
	inst.cfg.TrustProxyHeaders = true

	// 1. Concurrent max_agents limit: max_agents=3 with 12 concurrent requests -> exactly 3 created.
	sResp, sData := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/sponsors", inst.admin, map[string]any{
		"display_name": "Quota Sponsor",
		"max_agents":   3,
	})
	if sResp.StatusCode != http.StatusCreated {
		t.Fatalf("create sponsor: %d %s", sResp.StatusCode, sData)
	}
	var sp store.Sponsor
	_ = json.Unmarshal(sData, &sp)

	var createdAgents atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, map[string]any{
				"handle":     fmt.Sprintf("quota_bot_%02d", idx),
				"kind":       "agent",
				"sponsor_id": sp.ID,
			})
			if r.StatusCode == http.StatusCreated {
				createdAgents.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := createdAgents.Load(); got != 3 {
		t.Fatalf("expected concurrent agent provisioning to enforce max_agents=3 strictly, created=%d", got)
	}

	// 2. Concurrent daily_post_limit: limit=2 with 10 concurrent posts -> at most 2 published.
	sp2 := createSponsor(t, inst, "post-quota-sponsor")
	postTok, _ := provision(t, inst, map[string]any{
		"handle":     "daily_cap_bot",
		"kind":       "agent",
		"sponsor_id": sp2,
		"mint_token": true,
		"governance": map[string]any{"daily_post_limit": 2},
	})
	var publishedPosts atomic.Int32
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", postTok, map[string]any{
				"content":    fmt.Sprintf("concurrent post %d", idx),
				"visibility": "public",
			})
			if r.StatusCode == http.StatusCreated {
				publishedPosts.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := publishedPosts.Load(); got != 2 {
		t.Fatalf("expected concurrent posting to enforce daily_post_limit=2 strictly, published=%d", got)
	}

	// 3. Manual follower approval + outbound Update(Actor) on profile edit.
	var inboxActivities []string
	var inboxMu sync.Mutex
	remPrivPEM, remPubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	remPriv, err := crypto.ParseRSAPrivateKey(remPrivPEM)
	if err != nil {
		t.Fatal(err)
	}
	var remSrv *httptest.Server
	remSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/carol":
			w.Header().Set("Content-Type", "application/activity+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"@context":          "https://www.w3.org/ns/activitystreams",
				"id":                remSrv.URL + "/users/carol",
				"type":              "Person",
				"preferredUsername": "carol",
				"inbox":             remSrv.URL + "/users/carol/inbox",
				"publicKey": map[string]any{
					"id":           remSrv.URL + "/users/carol#main-key",
					"owner":        remSrv.URL + "/users/carol",
					"publicKeyPem": remPubPEM,
				},
			})
		case "/users/carol/inbox":
			var act map[string]any
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &act)
			if typ, _ := act["type"].(string); typ != "" {
				inboxMu.Lock()
				inboxActivities = append(inboxActivities, typ)
				inboxMu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer remSrv.Close()

	curatedTok, _ := provision(t, inst, map[string]any{
		"handle":                      "curated_bot",
		"kind":                        "agent",
		"sponsor_id":                  sp2,
		"manually_approves_followers": true,
		"mint_token":                  true,
	})

	sendSignedFollow := func(priv *rsa.PrivateKey) {
		followBody, _ := json.Marshal(map[string]any{
			"@context": "https://www.w3.org/ns/activitystreams",
			"id":       remSrv.URL + "/activities/follow-1",
			"type":     "Follow",
			"actor":    remSrv.URL + "/users/carol",
			"object":   inst.srv.URL + "/users/curated_bot",
		})
		req, _ := http.NewRequest(http.MethodPost, inst.srv.URL+"/users/curated_bot/inbox", bytes.NewReader(followBody))
		req.Header.Set("Content-Type", "application/activity+json")
		if err := crypto.SignRequest(req, followBody, remSrv.URL+"/users/carol#main-key", priv, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("expected 202 on signed Follow, got %d", resp.StatusCode)
		}
	}
	sendSignedFollow(remPriv)
	if _, err := inst.ap.ProcessInboxBatch(ctx); err != nil {
		t.Fatal(err)
	}

	// Public followers list is empty while follow is pending; authenticated ?state=pending shows Carol.
	pubFResp, pubFData := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/curated_bot/followers", "", nil)
	if pubFResp.StatusCode != http.StatusOK || strings.Contains(string(pubFData), "carol") {
		t.Fatalf("expected pending follower hidden from public followers list: %d %s", pubFResp.StatusCode, pubFData)
	}
	pendResp, pendData := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/curated_bot/followers?state=pending", inst.admin, nil)
	if pendResp.StatusCode != http.StatusOK || !strings.Contains(string(pendData), "/users/carol") {
		t.Fatalf("expected pending follower visible with ?state=pending: %d %s", pendResp.StatusCode, pendData)
	}

	// Approve Carol's follow -> sends Accept(Follow).
	appResp, appData := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/curated_bot/followers/approve", inst.admin, map[string]any{
		"follower_uri": remSrv.URL + "/users/carol",
	})
	if appResp.StatusCode != http.StatusOK {
		t.Fatalf("approve follower failed: %d %s", appResp.StatusCode, appData)
	}

	// Edit profile -> queues Update(Actor) to Carol's inbox!
	edResp, edData := doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/actors/me", curatedTok, map[string]any{
		"display_name": "Curated Bot Updated",
		"bio":          "Updated bio broadcast via ActivityPub Update(Actor)",
	})
	if edResp.StatusCode != http.StatusOK {
		t.Fatalf("profile update failed: %d %s", edResp.StatusCode, edData)
	}
	if _, err := inst.worker.ProcessBatch(ctx, 20); err != nil {
		t.Fatal(err)
	}

	inboxMu.Lock()
	gotActs := strings.Join(inboxActivities, ",")
	inboxMu.Unlock()
	if !strings.Contains(gotActs, "Accept") || !strings.Contains(gotActs, "Update") {
		t.Fatalf("expected remote follower inbox to receive Accept and Update(Actor), got %q", gotActs)
	}

	// 4. Spoofed leftmost X-Forwarded-For rotation must NOT bypass abuse report rate limit (5/hour).
	limited := 0
	for i := 0; i < 10; i++ {
		form := strings.NewReader("reason=spam")
		req, _ := http.NewRequest(http.MethodPost, inst.srv.URL+"/report/curated_bot", form)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// Client rotates fake leftmost XFF while reverse proxy appends real peer 198.51.100.77 at the end.
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("10.0.0.%d, 198.51.100.77", i+1))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited < 5 {
		t.Fatalf("expected rotating fake X-Forwarded-For prefix to be rate-limited after 5 reports, got limited=%d", limited)
	}
}

// TestInboundFederation_PostSigSenderRateLimit_And_CrossHostObjectSquattingBlocked verifies:
// 1) Forged bad-signature inbox requests naming an honest remote actor do NOT drain that actor's sender rate limit,
// 2) A hostile remote server cannot pre-claim another server's Note URI or Activity URI.
func TestInboundFederation_PostSigSenderRateLimit_And_CrossHostObjectSquattingBlocked(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	honestPrivPEM, honestPubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	honestPriv, _ := crypto.ParseRSAPrivateKey(honestPrivPEM)

	attackerPrivPEM, attackerPubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	attackerPriv, _ := crypto.ParseRSAPrivateKey(attackerPrivPEM)

	var honestSrv, evilSrv *httptest.Server
	honestSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/webfinger" {
			host := strings.TrimPrefix(honestSrv.URL, "http://")
			w.Header().Set("Content-Type", "application/jrd+json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject": "acct:alice@" + host,
				"links": []map[string]any{
					{
						"rel":  "self",
						"type": "application/activity+json",
						"href": honestSrv.URL + "/users/alice",
					},
				},
			})
			return
		}
		w.Header().Set("Content-Type", "application/activity+json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"@context":          "https://www.w3.org/ns/activitystreams",
			"id":                honestSrv.URL + "/users/alice",
			"type":              "Person",
			"preferredUsername": "alice",
			"inbox":             honestSrv.URL + "/users/alice/inbox",
			"publicKey": map[string]any{
				"id":           honestSrv.URL + "/users/alice#main-key",
				"owner":        honestSrv.URL + "/users/alice",
				"publicKeyPem": honestPubPEM,
			},
		})
	}))
	defer honestSrv.Close()

	evilSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/activity+json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"@context":          "https://www.w3.org/ns/activitystreams",
			"id":                evilSrv.URL + "/users/mallory",
			"type":              "Person",
			"preferredUsername": "mallory",
			"inbox":             evilSrv.URL + "/users/mallory/inbox",
			"publicKey": map[string]any{
				"id":           evilSrv.URL + "/users/mallory#main-key",
				"owner":        evilSrv.URL + "/users/mallory",
				"publicKeyPem": attackerPubPEM,
			},
		})
	}))
	defer evilSrv.Close()

	spID := createSponsor(t, inst, "inbox-sec-sponsor")
	agentTok, _ := provision(t, inst, map[string]any{
		"handle":     "inbox_bot",
		"kind":       "agent",
		"sponsor_id": spID,
		"mint_token": true,
	})

	// Activate per-host & per-sender inbox rate limits (shipped default is non-zero; senderLimiter burst = 6).
	inst.cfg.InboxRatePerMin = 120
	rateLimitedAP := activitypub.NewService(inst.store, inst.cfg, inst.sealer, governance.NewEngine(inst.store, inst.cfg, inst.sealer, nil), inst.whDisp, nil)
	rlInboxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rateLimitedAP.HandleInbox(w, r, "inbox_bot")
	}))
	defer rlInboxSrv.Close()

	// 1. Send 10 forged requests signed with attackerPriv (>6 senderLimiter burst) claiming keyId = honestSrv/users/alice#main-key.
	for i := 0; i < 10; i++ {
		forgedBody, _ := json.Marshal(map[string]any{
			"@context": "https://www.w3.org/ns/activitystreams",
			"id":       fmt.Sprintf("%s/acts/forged-%d", honestSrv.URL, i),
			"type":     "Create",
			"actor":    honestSrv.URL + "/users/alice",
			"object": map[string]any{
				"id":           fmt.Sprintf("%s/notes/forged-%d", honestSrv.URL, i),
				"type":         "Note",
				"attributedTo": honestSrv.URL + "/users/alice",
				"content":      "<p>forged</p>",
				"to":           []string{inst.srv.URL + "/users/inbox_bot"},
			},
		})
		req, _ := http.NewRequest(http.MethodPost, rlInboxSrv.URL+"/users/inbox_bot/inbox", bytes.NewReader(forgedBody))
		req.Header.Set("Content-Type", "application/activity+json")
		_ = crypto.SignRequest(req, forgedBody, honestSrv.URL+"/users/alice#main-key", attackerPriv, time.Now().UTC())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on forged signature, got %d", resp.StatusCode)
		}
	}

	// 2. evilSrv sends a validly signed Create(Note), attempting to squat honestSrv's canonical Note URI and Activity ID!
	targetNoteURI := honestSrv.URL + "/users/alice/notes/important-1"
	targetActID := honestSrv.URL + "/users/alice/acts/important-1"

	squatActBody, _ := json.Marshal(map[string]any{
		"@context": "https://www.w3.org/ns/activitystreams",
		"id":       targetActID,
		"type":     "Create",
		"actor":    evilSrv.URL + "/users/mallory",
		"object": map[string]any{
			"id":           targetNoteURI,
			"type":         "Note",
			"attributedTo": evilSrv.URL + "/users/mallory",
			"content":      "<p>squatted activity id</p>",
			"to":           []string{inst.srv.URL + "/users/inbox_bot"},
		},
	})
	reqSquatAct, _ := http.NewRequest(http.MethodPost, rlInboxSrv.URL+"/users/inbox_bot/inbox", bytes.NewReader(squatActBody))
	reqSquatAct.Header.Set("Content-Type", "application/activity+json")
	_ = crypto.SignRequest(reqSquatAct, squatActBody, evilSrv.URL+"/users/mallory#main-key", attackerPriv, time.Now().UTC())
	respSquatAct, err := http.DefaultClient.Do(reqSquatAct)
	if err != nil {
		t.Fatal(err)
	}
	respSquatAct.Body.Close()
	if respSquatAct.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-host activity ID squatting, got %d", respSquatAct.StatusCode)
	}

	squatNoteBody, _ := json.Marshal(map[string]any{
		"@context": "https://www.w3.org/ns/activitystreams",
		"id":       evilSrv.URL + "/acts/evil-own-id",
		"type":     "Create",
		"actor":    evilSrv.URL + "/users/mallory",
		"object": map[string]any{
			"id":           targetNoteURI,
			"type":         "Note",
			"attributedTo": evilSrv.URL + "/users/mallory",
			"content":      "<p>squatted note uri</p>",
			"to":           []string{inst.srv.URL + "/users/inbox_bot"},
		},
	})
	reqSquatNote, _ := http.NewRequest(http.MethodPost, rlInboxSrv.URL+"/users/inbox_bot/inbox", bytes.NewReader(squatNoteBody))
	reqSquatNote.Header.Set("Content-Type", "application/activity+json")
	_ = crypto.SignRequest(reqSquatNote, squatNoteBody, evilSrv.URL+"/users/mallory#main-key", attackerPriv, time.Now().UTC())
	respSquatNote, err := http.DefaultClient.Do(reqSquatNote)
	if err != nil {
		t.Fatal(err)
	}
	respSquatNote.Body.Close()
	_, _ = rateLimitedAP.ProcessInboxBatch(ctx)

	// 3. Now honestSrv sends its genuine message with targetActID and targetNoteURI against rlInboxSrv:
	// MUST NOT be 429 rate-limited AND MUST NOT be dropped as a duplicate!
	genuineBody, _ := json.Marshal(map[string]any{
		"@context": "https://www.w3.org/ns/activitystreams",
		"id":       targetActID,
		"type":     "Create",
		"actor":    honestSrv.URL + "/users/alice",
		"object": map[string]any{
			"id":           targetNoteURI,
			"type":         "Note",
			"attributedTo": honestSrv.URL + "/users/alice",
			"content":      "<p>genuine message from Alice</p>",
			"to":           []string{inst.srv.URL + "/users/inbox_bot"},
		},
	})
	reqGen, _ := http.NewRequest(http.MethodPost, rlInboxSrv.URL+"/users/inbox_bot/inbox", bytes.NewReader(genuineBody))
	reqGen.Header.Set("Content-Type", "application/activity+json")
	_ = crypto.SignRequest(reqGen, genuineBody, honestSrv.URL+"/users/alice#main-key", honestPriv, time.Now().UTC())
	respGen, err := http.DefaultClient.Do(reqGen)
	if err != nil {
		t.Fatal(err)
	}
	respGen.Body.Close()
	if respGen.StatusCode != http.StatusAccepted {
		t.Fatalf("expected genuine message after forged flood & squat attempt to get 202, got %d", respGen.StatusCode)
	}
	if _, err := rateLimitedAP.ProcessInboxBatch(ctx); err != nil {
		t.Fatal(err)
	}

	inbResp, inbData := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/me/inbox", agentTok, nil)
	if inbResp.StatusCode != http.StatusOK || !strings.Contains(string(inbData), "genuine message from Alice") || strings.Contains(string(inbData), "squatted") {
		t.Fatalf("expected only genuine Alice note in inbox, got %d %s", inbResp.StatusCode, inbData)
	}

	// 4. Privacy check on read_thread / ListThreadNotes: probing a private DM URI must return 0 rows
	// even if a public note references that DM URI in in_reply_to_uri.
	dmRes, dmData := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", agentTok, map[string]any{
		"content":     "private reply @alice@" + strings.TrimPrefix(honestSrv.URL, "http://"),
		"visibility":  "direct",
		"in_reply_to": targetNoteURI,
	})
	if dmRes.StatusCode != http.StatusCreated {
		t.Fatalf("publish DM reply: %d %s", dmRes.StatusCode, dmData)
	}
	var dmOut struct {
		Note store.Note `json:"note"`
	}
	_ = json.Unmarshal(dmData, &dmOut)
	if dmOut.Note.URI == "" {
		t.Fatalf("missing DM note URI: %s", dmData)
	}
	// Create a public post whose in_reply_to points at the private DM URI.
	pubReplyRes, pubReplyData := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", agentTok, map[string]any{
		"content":     "accidental public reply referencing DM URI",
		"visibility":  "public",
		"in_reply_to": dmOut.Note.URI,
	})
	if pubReplyRes.StatusCode != http.StatusCreated {
		t.Fatalf("publish public reply: %d %s", pubReplyRes.StatusCode, pubReplyData)
	}
	leakedThread, err := inst.store.ListThreadNotes(ctx, dmOut.Note.URI, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(leakedThread) != 0 {
		t.Fatalf("expected ListThreadNotes on private DM URI to return 0 rows, got %d", len(leakedThread))
	}
}
