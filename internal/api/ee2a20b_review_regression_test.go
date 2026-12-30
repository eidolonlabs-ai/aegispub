package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

// TestPauseAndFreezeHoldQueuedDeliveriesUntilResumed verifies Issue #1:
// queued posts are deferred (not dead-lettered) while an agent is paused or globally frozen,
// and deliver cleanly once resumed/unfrozen.
func TestPauseAndFreezeHoldQueuedDeliveriesUntilResumed(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"pause", "freeze"} {
		t.Run(mode, func(t *testing.T) {
			a := newTestInstance(t, "", "")
			defer a.cleanup()
			b := newTestInstance(t, "", "")
			defer b.cleanup()

			sp := createSponsor(t, a, "sp-"+mode)
			tok, _ := provision(t, a, map[string]any{
				"handle":     "writer",
				"kind":       "agent",
				"sponsor_id": sp,
				"mint_token": true,
				"governance": map[string]any{
					"autonomy_mode":      "bounded_autonomous",
					"allow_public_posts": true,
					"daily_post_limit":   10,
				},
			})
			provision(t, b, map[string]any{"handle": "reader", "kind": "human"})

			rPost, bPost := doJSON(t, http.MethodPost, a.srv.URL+"/api/v1/actors/writer/notes", tok, map[string]any{
				"content":    "hello " + b.cfg.FullHandle("reader"),
				"visibility": "public",
			})
			if rPost.StatusCode != http.StatusCreated {
				t.Fatalf("publish failed: %d %s", rPost.StatusCode, bPost)
			}

			onPath, offPath := "/api/v1/actors/writer/pause", "/api/v1/actors/writer/resume"
			if mode == "freeze" {
				onPath, offPath = "/api/v1/admin/freeze-agents", "/api/v1/admin/unfreeze-agents"
			}
			if r, body := doJSON(t, http.MethodPost, a.srv.URL+onPath, a.admin, nil); r.StatusCode != http.StatusOK {
				t.Fatalf("%s failed: %d %s", onPath, r.StatusCode, body)
			}

			// Worker pass while paused/frozen must NOT deliver and must NOT dead-letter.
			if _, err := a.worker.ProcessBatch(ctx, 20); err != nil {
				t.Fatal(err)
			}
			reader, err := b.store.GetActorByHandle(ctx, "reader")
			if err != nil {
				t.Fatal(err)
			}
			if notes, _ := b.store.ListInboxNotes(ctx, reader.ID, time.Time{}, 10); len(notes) != 0 {
				t.Fatalf("expected 0 notes delivered while %s active, got %d", mode, len(notes))
			}

			// Resume/unfreeze must release the deferred job so drainAll delivers it.
			if r, body := doJSON(t, http.MethodPost, a.srv.URL+offPath, a.admin, nil); r.StatusCode != http.StatusOK {
				t.Fatalf("%s failed: %d %s", offPath, r.StatusCode, body)
			}
			drainAll(t, a, b)

			notes, err := b.store.ListInboxNotes(ctx, reader.ID, time.Time{}, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(notes) != 1 {
				t.Fatalf("expected 1 note delivered after %s lifted, got %d", mode, len(notes))
			}
		})
	}
}

// TestFlyClientIPSpoofBlockedUnlessTrustFlyClientIPEnabled verifies Issue #2:
// rotating Fly-Client-IP cannot bypass per-IP rate limits unless AEGIS_TRUST_FLY_CLIENT_IP=true.
func TestFlyClientIPSpoofBlockedUnlessTrustFlyClientIPEnabled(t *testing.T) {
	runCase := func(t *testing.T, trustFly bool, n int) (okCount, limitedCount int) {
		t.Helper()
		in := newTestInstance(t, "", "")
		defer in.cleanup()
		in.cfg.TrustProxyHeaders = true
		in.cfg.TrustFlyClientIP = trustFly
		sp := createSponsor(t, in, "sp-fly")
		provision(t, in, map[string]any{"handle": "target", "kind": "agent", "sponsor_id": sp})
		for i := 0; i < n; i++ {
			req, _ := http.NewRequest(http.MethodPost, in.srv.URL+"/report/target", strings.NewReader(url.Values{"reason": {"spam"}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Fly-Client-IP", fmt.Sprintf("198.51.100.%d", i))
			req.Header.Set("X-Forwarded-For", "192.0.2.50")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusTooManyRequests {
				limitedCount++
			} else {
				okCount++
			}
		}
		return okCount, limitedCount
	}

	okCount, limitedCount := runCase(t, false, 15)
	if okCount != 5 || limitedCount != 10 {
		t.Fatalf("expected 5 allowed and 10 rate-limited when TrustFlyClientIP=false, got ok=%d limited=%d", okCount, limitedCount)
	}

	// Enabling TrustFlyClientIP explicitly honors Fly-Client-IP on Fly.io deployments.
	okFly, limFly := runCase(t, true, 5)
	if okFly != 5 || limFly != 0 {
		t.Fatalf("expected 5 allowed with distinct Fly-Client-IP when TrustFlyClientIP=true, got ok=%d limited=%d", okFly, limFly)
	}
}

// TestCrossDomainWebFingerHandlePoisoningBlocked verifies Issue #3:
// an unrelated domain's WebFinger pointing at another server's actor cannot overwrite
// the cached RemoteActor handle or bypass handle-based instance blocks.
func TestCrossDomainWebFingerHandlePoisoningBlocked(t *testing.T) {
	ctx := context.Background()
	a := newTestInstance(t, "", "")
	defer a.cleanup()
	b := newTestInstance(t, "", "")
	defer b.cleanup()

	provision(t, a, map[string]any{"handle": "ann", "kind": "human"})
	provision(t, b, map[string]any{"handle": "bob", "kind": "human"})

	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jrd+json")
		fmt.Fprintf(w, `{"subject":%q,"links":[{"rel":"self","type":"application/activity+json","href":%q}]}`,
			r.URL.Query().Get("resource"), b.cfg.ActorURI("bob"))
	}))
	defer evil.Close()
	evilHost := strings.TrimPrefix(evil.URL, "http://")

	bob, err := b.store.GetActorByHandle(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := b.sealer.Open(bob.RSAPrivateKeyEnc, bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	privKey, err := crypto.ParseRSAPrivateKey(string(pemBytes))
	if err != nil {
		t.Fatal(err)
	}
	bobURI := b.cfg.ActorURI("bob")
	postFromBob := func(seq int) int {
		return signedPost(t, a.srv.URL+"/inbox", bob.PublicKeyURI, privKey, map[string]any{
			"id":    fmt.Sprintf("%s/act/%d", bobURI, seq),
			"type":  "Create",
			"actor": bobURI,
			"object": map[string]any{
				"id":           fmt.Sprintf("%s/note/%d", bobURI, seq),
				"type":         "Note",
				"attributedTo": bobURI,
				"content":      "hello",
				"to":           []string{a.cfg.ActorURI("ann")},
			},
		})
	}

	if code := postFromBob(1); code != http.StatusAccepted {
		t.Fatalf("expected initial signed inbox post 202, got %d", code)
	}
	drainAll(t, a, b)

	// Block bob by genuine handle (without URI).
	if err := a.store.UpsertBlockedActor(ctx, &store.BlockedActor{
		Handle: strings.TrimPrefix(b.cfg.FullHandle("bob"), "@"),
		Reason: "spam",
	}); err != nil {
		t.Fatal(err)
	}
	if code := postFromBob(2); code != http.StatusForbidden {
		t.Fatalf("expected blocked bob to get 403, got %d", code)
	}

	// Attempt to poison bob's cached handle via evil WebFinger mention.
	if _, err := a.ap.ResolveRemoteHandle(ctx, "bob", evilHost); err == nil {
		t.Fatalf("expected unconfirmed cross-domain WebFinger %s -> %s to be rejected", evilHost, bobURI)
	}
	ra, err := a.store.GetRemoteActorByURI(ctx, bobURI)
	if err != nil {
		t.Fatal(err)
	}
	if ra.Handle != b.cfg.FullHandle("bob") {
		t.Fatalf("bob handle was poisoned! want %q, got %q", b.cfg.FullHandle("bob"), ra.Handle)
	}
	if code := postFromBob(3); code != http.StatusForbidden {
		t.Fatalf("expected bob to remain blocked (403) after poisoning attempt, got %d", code)
	}
}

// TestLocalFollowManualApprovalAndRejection verifies Issue #4:
// pending local follow requests on manually_approves_followers accounts can be approved and rejected
// by either URI or @handle without returning 404.
func TestLocalFollowManualApprovalAndRejection(t *testing.T) {
	ctx := context.Background()
	in := newTestInstance(t, "", "")
	defer in.cleanup()

	sp := createSponsor(t, in, "sp-locked")
	fan1Tok, _ := provision(t, in, map[string]any{
		"handle": "fan1", "kind": "agent", "sponsor_id": sp, "mint_token": true,
		"governance": map[string]any{"autonomy_mode": "bounded_autonomous", "allow_self_follow": true},
	})
	fan2Tok, _ := provision(t, in, map[string]any{
		"handle": "fan2", "kind": "agent", "sponsor_id": sp, "mint_token": true,
		"governance": map[string]any{"autonomy_mode": "bounded_autonomous", "allow_self_follow": true},
	})
	provision(t, in, map[string]any{"handle": "lockedstar", "kind": "human"})
	if r, body := doJSON(t, http.MethodPatch, in.srv.URL+"/api/v1/actors/lockedstar", in.admin, map[string]any{
		"manually_approves_followers": true,
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("enable manual approval failed: %d %s", r.StatusCode, body)
	}

	target := in.cfg.FullHandle("lockedstar")
	for _, tc := range []struct{ handle, tok string }{{"fan1", fan1Tok}, {"fan2", fan2Tok}} {
		if r, body := doJSON(t, http.MethodPost, in.srv.URL+"/api/v1/actors/"+tc.handle+"/follow", tc.tok, map[string]any{
			"target_handle": target,
		}); r.StatusCode != http.StatusAccepted {
			t.Fatalf("follow %s failed: %d %s", tc.handle, r.StatusCode, body)
		}
	}

	// Approve fan1 by handle.
	if r, body := doJSON(t, http.MethodPost, in.srv.URL+"/api/v1/actors/lockedstar/followers/approve", in.admin, map[string]any{
		"follower": in.cfg.FullHandle("fan1"),
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("approve local follower by handle failed: %d %s", r.StatusCode, body)
	}
	fan1Actor, _ := in.store.GetActorByHandle(ctx, "fan1")
	outF, err := in.store.GetFollow(ctx, fan1Actor.ID, in.cfg.ActorURI("lockedstar"), "outbound")
	if err != nil || outF.State != "accepted" {
		t.Fatalf("expected fan1 outbound follow accepted, got %+v err=%v", outF, err)
	}

	// Reject fan2 by URI.
	if r, body := doJSON(t, http.MethodPost, in.srv.URL+"/api/v1/actors/lockedstar/followers/reject", in.admin, map[string]any{
		"follower": in.cfg.ActorURI("fan2"),
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("reject local follower by URI failed: %d %s", r.StatusCode, body)
	}
	fan2Actor, _ := in.store.GetActorByHandle(ctx, "fan2")
	if _, err := in.store.GetFollow(ctx, fan2Actor.ID, in.cfg.ActorURI("lockedstar"), "outbound"); err == nil {
		t.Fatal("expected fan2 outbound follow to be deleted on reject")
	}
}

// TestProfileEditFloodRateLimitedAndCoalesced verifies Smaller #1:
// rapid agent self-profile edits are rate-limited (429) and pending Update(Actor) deliveries coalesce.
func TestProfileEditFloodRateLimitedAndCoalesced(t *testing.T) {
	a := newTestInstance(t, "", "")
	defer a.cleanup()
	b := newTestInstance(t, "", "")
	defer b.cleanup()

	sp := createSponsor(t, a, "sp-chatty")
	tok, _ := provision(t, a, map[string]any{
		"handle": "chatty", "kind": "agent", "sponsor_id": sp, "mint_token": true,
		"governance": map[string]any{"autonomy_mode": "bounded_autonomous", "allow_self_profile_edit": true, "daily_post_limit": 1},
	})
	provision(t, b, map[string]any{"handle": "fan", "kind": "human"})
	doJSON(t, http.MethodPost, b.srv.URL+"/api/v1/actors/fan/follow", b.admin, map[string]any{"target_handle": a.cfg.FullHandle("chatty")})
	drainAll(t, a, b)

	// No-op edit should queue 0 deliveries.
	rNoop, _ := doJSON(t, http.MethodPatch, a.srv.URL+"/api/v1/actors/chatty", a.admin, map[string]any{"bio": ""})
	if rNoop.StatusCode != http.StatusOK {
		t.Fatalf("noop patch failed: %d", rNoop.StatusCode)
	}
	_, qNoopRaw := doJSON(t, http.MethodGet, a.srv.URL+"/api/v1/admin/queues", a.admin, nil)
	var qNoop struct {
		DeliveryJobs []store.DeliveryJob `json:"delivery_jobs"`
	}
	_ = json.Unmarshal(qNoopRaw, &qNoop)
	for _, j := range qNoop.DeliveryJobs {
		if j.Status == "pending" {
			t.Fatalf("expected 0 pending deliveries after no-op PATCH, found %+v", j)
		}
	}

	okCount, limCount := 0, 0
	for i := 0; i < 30; i++ {
		r, _ := doJSON(t, http.MethodPatch, a.srv.URL+"/api/v1/actors/chatty", tok, map[string]any{"bio": fmt.Sprint("buy ", i)})
		if r.StatusCode == http.StatusOK {
			okCount++
		} else if r.StatusCode == http.StatusTooManyRequests {
			limCount++
		}
	}
	if okCount > 5 || limCount < 25 {
		t.Fatalf("expected agent self-profile edits rate-limited to <=5, got ok=%d limited=%d", okCount, limCount)
	}

	_, qRaw := doJSON(t, http.MethodGet, a.srv.URL+"/api/v1/admin/queues", a.admin, nil)
	var q struct {
		DeliveryJobs []store.DeliveryJob `json:"delivery_jobs"`
	}
	_ = json.Unmarshal(qRaw, &q)
	pendingUpdates := 0
	for _, j := range q.DeliveryJobs {
		if j.Status == "pending" && strings.Contains(j.ActivityID, "#update-") {
			pendingUpdates++
		}
	}
	if pendingUpdates > 1 {
		t.Fatalf("expected pending Update(Actor) deliveries to coalesce to <=1 per inbox, got %d", pendingUpdates)
	}
}

// TestMultiIssuerLegacySponsorAndActorBindViaAdminPATCH verifies Smaller #2:
// pre-0.2.0 sponsors with empty oidc_issuer can be bound via PATCH /api/v1/sponsors/{id}
// when migrating to a multi-issuer OIDC deployment.
func TestMultiIssuerLegacySponsorAndActorBindViaAdminPATCH(t *testing.T) {
	ctx := context.Background()
	i1, i2 := newMockIdP(t), newMockIdP(t)
	issuers := []config.OIDCIssuerConfig{
		{Name: "humans", IssuerURL: i1.srv.URL, Audience: "aegispub"},
		{Name: "agents", IssuerURL: i2.srv.URL, Audience: "aegispub"},
	}
	in := newTestInstanceWith(t, testOpts{issuers: issuers, idpClient: i1.srv.Client()})
	defer in.cleanup()

	// Seed a legacy pre-0.2.0 sponsor with empty oidc_issuer directly via store.CreateSponsor.
	legacySp := &store.Sponsor{
		ID:          "sp-legacy-1",
		ExternalRef: "user-legacy-1",
		OIDCIssuer:  "",
		DisplayName: "Legacy Sponsor",
		Status:      "active",
		MaxAgents:   5,
	}
	if err := in.store.CreateSponsor(ctx, legacySp); err != nil {
		t.Fatal(err)
	}
	provision(t, in, map[string]any{"handle": "legacybot", "kind": "agent", "sponsor_id": legacySp.ID})

	// Under two issuers, the unbound legacy row is not matched by either issuer.
	if r, _ := doJSON(t, http.MethodPost, in.srv.URL+"/api/v1/actors/legacybot/pause", i1.token(t, jwt.MapClaims{"sub": "user-legacy-1"}), nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 before binding legacy sponsor issuer, got %d", r.StatusCode)
	}

	// Admin binds oidc_issuer via PATCH /api/v1/sponsors/{id}.
	if r, body := doJSON(t, http.MethodPatch, in.srv.URL+"/api/v1/sponsors/"+legacySp.ID, in.admin, map[string]any{
		"oidc_issuer": i1.srv.URL,
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("admin bind sponsor oidc_issuer failed: %d %s", r.StatusCode, body)
	}

	// Now issuer 1 authenticates and pauses legacybot, while issuer 2 remains 403.
	if r, body := doJSON(t, http.MethodPost, in.srv.URL+"/api/v1/actors/legacybot/pause", i1.token(t, jwt.MapClaims{"sub": "user-legacy-1"}), nil); r.StatusCode != http.StatusOK {
		t.Fatalf("expected issuer 1 to pause after binding, got %d %s", r.StatusCode, body)
	}
	if r, _ := doJSON(t, http.MethodPost, in.srv.URL+"/api/v1/actors/legacybot/resume", i2.token(t, jwt.MapClaims{"sub": "user-legacy-1"}), nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected issuer 2 to stay 403, got %d", r.StatusCode)
	}
}

// TestURLWithEmbeddedHandleNotExtractedAsMention verifies Smaller #3:
// URLs like https://social.example/@bob@agents.example/1 do not trigger mentions,
// while prose mentions with markdown or possessives still do.
func TestURLWithEmbeddedHandleNotExtractedAsMention(t *testing.T) {
	ctx := context.Background()
	in := newTestInstance(t, "", "")
	defer in.cleanup()
	in.cfg.AccountDomain = "agents.example"

	provision(t, in, map[string]any{"handle": "alice", "kind": "human"})
	provision(t, in, map[string]any{"handle": "bob", "kind": "human"})
	bob, err := in.store.GetActorByHandle(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}

	for _, noMention := range []string{
		"see https://social.example/@bob@agents.example/1",
		"mail foo@bar and not a mention",
	} {
		r, body := doJSON(t, http.MethodPost, in.srv.URL+"/api/v1/actors/alice/notes", in.admin, map[string]any{
			"content":    noMention,
			"visibility": "public",
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("post %q failed: %d %s", noMention, r.StatusCode, body)
		}
	}
	if notes, _ := in.store.ListInboxNotes(ctx, bob.ID, time.Time{}, 10); len(notes) != 0 {
		t.Fatalf("expected 0 mentions from URL/email text, got %d", len(notes))
	}

	for _, realMention := range []string{
		"**@bob@agents.example** check this",
		"@bob@agents.example's post is great",
	} {
		r, body := doJSON(t, http.MethodPost, in.srv.URL+"/api/v1/actors/alice/notes", in.admin, map[string]any{
			"content":    realMention,
			"visibility": "public",
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("post %q failed: %d %s", realMention, r.StatusCode, body)
		}
	}
	if notes, _ := in.store.ListInboxNotes(ctx, bob.ID, time.Time{}, 10); len(notes) != 2 {
		t.Fatalf("expected 2 mentions from prose mentions, got %d", len(notes))
	}
}

// TestTrailingProfileEditsDelayedAndDelivered verifies that profile edits exceeding the
// 5/min Update(Actor) broadcast burst are coalesced into a single delayed delivery rather
// than dropped, so remote followers always converge on the latest profile.
func TestTrailingProfileEditsDelayedAndDelivered(t *testing.T) {
	ctx := context.Background()
	for _, who := range []string{"sponsor/admin", "agent via MCP"} {
		t.Run(who, func(t *testing.T) {
			a := newTestInstance(t, "", "")
			defer a.cleanup()
			b := newTestInstance(t, "", "")
			defer b.cleanup()

			sp := createSponsor(t, a, "sp-burst")
			tok, _ := provision(t, a, map[string]any{
				"handle": "chatty", "kind": "agent", "sponsor_id": sp, "mint_token": true,
				"governance": map[string]any{"autonomy_mode": "bounded_autonomous", "allow_self_profile_edit": true},
			})
			provision(t, b, map[string]any{"handle": "fan", "kind": "human"})
			doJSON(t, http.MethodPost, b.srv.URL+"/api/v1/actors/fan/follow", b.admin, map[string]any{
				"target_handle": a.cfg.FullHandle("chatty"),
			})
			drainAll(t, a, b)

			for i := 1; i <= 8; i++ {
				var r *http.Response
				var body []byte
				if who == "agent via MCP" {
					r, body = doJSON(t, http.MethodPost, a.srv.URL+"/mcp", tok, map[string]any{
						"jsonrpc": "2.0",
						"id":      i,
						"method":  "tools/call",
						"params": map[string]any{
							"name":      "update_my_profile",
							"arguments": map[string]any{"display_name": fmt.Sprintf("name-%d", i)},
						},
					})
				} else {
					r, body = doJSON(t, http.MethodPatch, a.srv.URL+"/api/v1/actors/chatty", a.admin, map[string]any{
						"display_name": fmt.Sprintf("name-%d", i),
					})
				}
				if r.StatusCode != http.StatusOK {
					t.Fatalf("%s edit %d failed: %d %s", who, i, r.StatusCode, body)
				}
				drainAll(t, a, b)
			}

			localChatty, err := a.store.GetActorByHandle(ctx, "chatty")
			if err != nil {
				t.Fatal(err)
			}
			if localChatty.DisplayName != "name-8" {
				t.Fatalf("expected local display_name name-8, got %q", localChatty.DisplayName)
			}

			_, qRaw := doJSON(t, http.MethodGet, a.srv.URL+"/api/v1/admin/queues", a.admin, nil)
			var q struct {
				Delivery struct {
					Pending   int `json:"pending"`
					Completed int `json:"completed"`
				} `json:"delivery"`
			}
			if err := json.Unmarshal(qRaw, &q); err != nil {
				t.Fatal(err)
			}
			if q.Delivery.Pending != 1 {
				t.Fatalf("expected 1 coalesced delayed Update(Actor) job pending, got %d (queues=%s)", q.Delivery.Pending, qRaw)
			}

			// Simulate the ~12s delay elapsing and verify remote follower converges to name-8.
			if err := a.store.ReleaseDeferredDeliveries(ctx, localChatty.ID); err != nil {
				t.Fatal(err)
			}
			drainAll(t, a, b)

			ra, err := b.store.GetRemoteActorByURI(ctx, a.cfg.ActorURI("chatty"))
			if err != nil {
				t.Fatal(err)
			}
			if ra.DisplayName != "name-8" {
				t.Fatalf("expected remote follower to receive trailing display_name name-8, got %q", ra.DisplayName)
			}
		})
	}
}
