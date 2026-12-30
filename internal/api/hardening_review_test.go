package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/activitypub"
	"github.com/eidolonlabs-ai/aegispub/internal/api"
	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/mcp"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
	"github.com/eidolonlabs-ai/aegispub/internal/web"
	"github.com/eidolonlabs-ai/aegispub/internal/webhooks"
)

func TestConsolePartialGovernancePreservesDefaults(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	spID := createSponsor(t, inst, "console-sponsor")
	// Simulate exact Sponsor Console payload: governance only specifies autonomy_mode.
	tok, actorMap := provision(t, inst, map[string]any{
		"handle":             "console_bot",
		"kind":               "agent",
		"sponsor_id":         spID,
		"sponsor_visibility": "private",
		"display_name":       "Console Bot",
		"governance":         map[string]any{"autonomy_mode": "bounded_autonomous"},
		"mint_token":         true,
	})

	gov, _ := actorMap["governance"].(map[string]any)
	if gov["allow_public_posts"] != true || gov["allow_direct_messages"] != true ||
		gov["daily_post_limit"] != float64(30) || gov["max_bot_hops"] != float64(2) || gov["max_unanswered_outbound"] != float64(1) {
		t.Fatalf("partial governance wiped safety defaults: %+v", gov)
	}

	// Newly provisioned Console agent must be able to publish a public post immediately.
	resp, body := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/console_bot/notes", tok, map[string]any{
		"content":    "Hello Fediverse from Console Bot!",
		"visibility": "public",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected Console-provisioned agent to publish public post (201), got %d %s", resp.StatusCode, body)
	}
}

func TestPublicRateLimitNotBypassedByForgedAuthHeader(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key := make([]byte, 32)
	sealer, _ := crypto.NewSealer(key)
	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             "127.0.0.1",
		AccountDomain:          "127.0.0.1",
		AdminAPIKey:            "real-admin-key",
		InstanceName:           "Rate Test",
		RegistrationMode:       "closed",
		PublicRatePerMin:       3, // burst = max(3/3, 1) = 1
		AllowPrivateFederation: true,
	}
	authn := auth.NewAuthenticator(st, cfg.AdminAPIKey, nil, nil)
	gov := governance.NewEngine(st, cfg, sealer, nil)
	wh := webhooks.NewDispatcher(st, cfg, sealer, nil)
	ap := activitypub.NewService(st, cfg, sealer, gov, wh, nil)
	webR := web.NewRenderer(st, cfg)
	mcpSrv := mcp.NewServer(st, cfg, authn, gov, ap, nil)
	srv := httptest.NewServer((&api.Server{
		Store: st, Cfg: cfg, Sealer: sealer, Auth: authn, Governance: gov, AP: ap, Webhooks: wh, Web: webR, MCP: mcpSrv,
	}).Handler())
	defer srv.Close()

	// Forged Authorization headers must STILL hit the per-IP public rate limit (429).
	got429 := false
	for i := 0; i < 6; i++ {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/llms.txt", nil)
		req.Header.Set("Authorization", "Bearer forged-garbage-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("forged Authorization header bypassed public IP rate limiter")
	}

	// Genuine authenticated requests remain exempt from the unauthenticated IP rate limiter.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/admin/domains", nil)
	req.Header.Set("Authorization", "Bearer real-admin-key")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected valid admin token to bypass public rate limit (200), got %d", resp.StatusCode)
	}
}

func TestRESTScopeAndGovernanceParity(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	spID := createSponsor(t, inst, "scope-sponsor")
	_, _ = provision(t, inst, map[string]any{
		"handle":     "scoped_bot",
		"kind":       "agent",
		"sponsor_id": spID,
		"governance": map[string]any{"allow_self_follow": false},
	})

	// Mint a post-only token (lacks read_inbox, update_profile, manage_follows).
	resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/scoped_bot/tokens", inst.admin, map[string]any{
		"name":   "post-only",
		"scopes": []string{"post"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("mint post-only token: %d %s", resp.StatusCode, data)
	}
	var postOnly struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(data, &postOnly)

	// 1. post-only token denied on GET /inbox (missing read_inbox), PATCH profile (missing update_profile), POST /follow (missing manage_follows).
	if r, _ := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/scoped_bot/inbox", postOnly.AccessToken, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /inbox without read_inbox scope, got %d", r.StatusCode)
	}
	if r, _ := doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/actors/scoped_bot/governance", postOnly.AccessToken, map[string]any{}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on governance self-edit, got %d", r.StatusCode)
	}
	if r, _ := doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/actors/scoped_bot", postOnly.AccessToken, map[string]any{"bio": "nope"}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on PATCH actor without update_profile scope, got %d", r.StatusCode)
	}
	if r, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/scoped_bot/follow", postOnly.AccessToken, map[string]any{"target_handle": "@a@b.example"}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on POST /follow without manage_follows scope, got %d", r.StatusCode)
	}

	// 2. Even with manage_follows scope, AllowSelfFollow=false blocks self-follow via REST.
	resp, data = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/scoped_bot/tokens", inst.admin, map[string]any{
		"name":   "follow-tok",
		"scopes": []string{"manage_follows", "post"},
	})
	var followTok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(data, &followTok)
	if r, b := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/scoped_bot/follow", followTok.AccessToken, map[string]any{"target_handle": "@a@b.example"}); r.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "self_follow_disabled") {
		t.Fatalf("expected 403 self_follow_disabled on REST follow, got %d %s", r.StatusCode, b)
	}

	// 3. Pausing actor blocks media uploads.
	_, _ = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/scoped_bot/pause", inst.admin, nil)
	pngBytes, _ := base64.StdEncoding.DecodeString(testTinyPNG)
	upReq, _ := http.NewRequest(http.MethodPost, inst.srv.URL+"/api/v1/actors/scoped_bot/media", bytes.NewReader(pngBytes))
	upReq.Header.Set("Authorization", "Bearer "+followTok.AccessToken)
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 uploading media for paused agent, got %d", upResp.StatusCode)
	}
}

func TestSupervisedDraftConcurrentApproveAndMediaPreservation(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	spID := createSponsor(t, inst, "draft-sponsor")
	tok, _ := provision(t, inst, map[string]any{
		"handle":     "sup_bot",
		"kind":       "agent",
		"sponsor_id": spID,
		"governance": map[string]any{"autonomy_mode": "supervised"},
		"mint_token": true,
	})

	// Upload an image attachment first.
	pngBytes, _ := base64.StdEncoding.DecodeString(testTinyPNG)
	upReq, _ := http.NewRequest(http.MethodPost, inst.srv.URL+"/api/v1/actors/sup_bot/media?alt=chart", bytes.NewReader(pngBytes))
	upReq.Header.Set("Authorization", "Bearer "+tok)
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	upData, _ := io.ReadAll(upResp.Body)
	upResp.Body.Close()
	var media struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(upData, &media)
	if media.ID == "" {
		t.Fatalf("upload media failed: %s", upData)
	}

	// Submit supervised note with media_ids -> 202 pending_approval.
	resp, body := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/sup_bot/notes", tok, map[string]any{
		"content":    "Supervised post with chart",
		"visibility": "public",
		"media_ids":  []string{media.ID},
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for supervised draft, got %d %s", resp.StatusCode, body)
	}
	var draftResp struct {
		Draft struct {
			ID string `json:"id"`
		} `json:"draft"`
	}
	_ = json.Unmarshal(body, &draftResp)

	// Race 8 concurrent approval requests: exactly 1 must win (200) and 7 must get 409 Conflict.
	var okCount, conflictCount atomic.Int32
	var wg sync.WaitGroup
	var approvedNoteURI atomic.Value
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, b := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/drafts/"+draftResp.Draft.ID+"/decide", inst.admin, map[string]any{
				"decision": "approve",
			})
			switch r.StatusCode {
			case http.StatusOK:
				okCount.Add(1)
				var res struct {
					Note struct {
						URI string `json:"uri"`
					} `json:"note"`
				}
				_ = json.Unmarshal(b, &res)
				approvedNoteURI.Store(res.Note.URI)
			case http.StatusConflict:
				conflictCount.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", r.StatusCode, b)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 1 || conflictCount.Load() != 7 {
		t.Fatalf("expected 1 approval and 7 conflicts, got ok=%d conflict=%d", okCount.Load(), conflictCount.Load())
	}

	// Confirm the published note exists once and retained its image attachment!
	uri, _ := approvedNoteURI.Load().(string)
	note, err := inst.store.GetNoteByURI(context.Background(), uri)
	if err != nil || len(note.Attachments) != 1 || note.Attachments[0].ID != media.ID {
		t.Fatalf("expected published draft note to retain attachment %s, got note=%+v err=%v", media.ID, note, err)
	}

	// Crashed approval claim recovery: a draft stuck with an expired 'claiming:*' token (>2m old)
	// must be reclaimable and approvable rather than stuck forever on 409 Conflict.
	resp2, body2 := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/sup_bot/notes", tok, map[string]any{
		"content":    "Draft after simulated crash",
		"visibility": "public",
	})
	if resp2.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for second supervised draft, got %d %s", resp2.StatusCode, body2)
	}
	var draftResp2 struct {
		Draft store.DraftNote `json:"draft"`
	}
	_ = json.Unmarshal(body2, &draftResp2)
	staleTime := time.Now().UTC().Add(-5 * time.Minute)
	draftResp2.Draft.DecidedBy = "claiming:dead-worker-uuid"
	draftResp2.Draft.DecidedAt = &staleTime
	if err := inst.store.UpdateDraftNote(context.Background(), &draftResp2.Draft); err != nil {
		t.Fatal(err)
	}
	recovResp, recovBody := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/drafts/"+draftResp2.Draft.ID+"/decide", inst.admin, map[string]any{
		"decision": "approve",
	})
	if recovResp.StatusCode != http.StatusOK {
		t.Fatalf("expected stale crashed draft claim to self-heal and approve (200), got %d %s", recovResp.StatusCode, recovBody)
	}
}

func TestInviteCodeNotBurnedOnFailedRegistrationAndThemeReset(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()
	inst.cfg.RegistrationMode = "invite"

	// Provision existing handle @taken so registration collides.
	_, _ = provision(t, inst, map[string]any{"handle": "taken", "kind": "human"})

	// Create a single-use invite code.
	resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/admin/invites", inst.admin, map[string]any{"max_uses": 1})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create invite: %d %s", resp.StatusCode, data)
	}
	var inv struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(data, &inv)

	// 1. Malformed handle and duplicate handle must NOT burn the single-use invite code.
	if r, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/register", "", map[string]any{"handle": "BAD!", "invite_code": inv.Code}); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid handle, got %d", r.StatusCode)
	}
	if r, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/register", "", map[string]any{"handle": "taken", "invite_code": inv.Code}); r.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on taken handle, got %d", r.StatusCode)
	}

	// 2. Retry with the SAME single-use invite code and a free handle -> succeeds!
	if r, b := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/register", "", map[string]any{"handle": "fresh_user", "invite_code": inv.Code}); r.StatusCode != http.StatusCreated {
		t.Fatalf("expected invite code to still be valid after rolled-back conflict, got %d %s", r.StatusCode, b)
	}
	// 3. Now exhausted -> 403.
	if r, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/register", "", map[string]any{"handle": "second_user", "invite_code": inv.Code}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected exhausted invite code to return 403, got %d", r.StatusCode)
	}

	// 4. Theme accent set & reset via empty string, plus HTML security headers check.
	if r, _ := doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/admin/theme", inst.admin, map[string]any{"accent": "#123456"}); r.StatusCode != http.StatusOK {
		t.Fatalf("set accent failed: %d", r.StatusCode)
	}
	if r, _ := doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/admin/theme", inst.admin, map[string]any{"accent": ""}); r.StatusCode != http.StatusOK {
		t.Fatalf("clear accent failed: %d", r.StatusCode)
	}
	if val, _ := inst.store.GetInstanceState(context.Background(), "theme_accent"); val != "" {
		t.Fatalf("expected theme_accent to be cleared, got %q", val)
	}

	homeResp, err := http.Get(inst.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	homeResp.Body.Close()
	if homeResp.Header.Get("X-Frame-Options") != "DENY" || homeResp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("expected X-Frame-Options=DENY and CSP headers on HTML page, got %+v", homeResp.Header)
	}
}

func TestInboundFollowersVisibilityImageOnlyNoteAndOrphanPrune(t *testing.T) {
	ctx := context.Background()
	instA := newTestInstance(t, "", "")
	defer instA.cleanup()
	instB := newTestInstance(t, "", "")
	defer instB.cleanup()

	spA := createSponsor(t, instA, "sp-a")
	_, _ = provision(t, instA, map[string]any{"handle": "aria", "kind": "agent", "sponsor_id": spA})
	_, _ = provision(t, instB, map[string]any{"handle": "bob", "kind": "human"})

	ariaActor, _ := instA.store.GetActorByHandle(ctx, "aria")
	bobActor, _ := instB.store.GetActorByHandle(ctx, "bob")
	bobPEM, _ := instB.sealer.Open(bobActor.RSAPrivateKeyEnc, bobActor.ID)
	bobPriv, _ := crypto.ParseRSAPrivateKey(string(bobPEM))
	bobURI := instB.cfg.ActorURI("bob")
	ariaURI := instA.cfg.ActorURI("aria")

	// 1. Followers-only post with empty text and an image attachment!
	noteURI := bobURI + "/notes/followers-photo-1"
	code := signedPost(t, ariaURI+"/inbox", bobActor.PublicKeyURI, bobPriv, map[string]any{
		"id":    bobURI + "/act/photo-1",
		"type":  "Create",
		"actor": bobURI,
		"object": map[string]any{
			"id":           noteURI,
			"type":         "Note",
			"attributedTo": bobURI,
			"content":      "",
			"to":           []string{bobURI + "/followers"},
			"cc":           []string{ariaURI},
			"attachment": []map[string]any{{
				"type":      "Document",
				"mediaType": "image/webp",
				"url":       "https://cdn.example/photo.webp",
				"name":      "Mountain view",
			}},
		},
	})
	if code != http.StatusAccepted {
		t.Fatalf("expected 202 on followers-only image note, got %d", code)
	}
	drainAll(t, instA)

	stored, err := instA.store.GetNoteByURI(ctx, noteURI)
	if err != nil {
		t.Fatalf("expected image-only inbound note to be stored, got err=%v", err)
	}
	if stored.Visibility != "followers" {
		t.Fatalf("expected followers-only note visibility='followers', got %q", stored.Visibility)
	}
	if len(stored.Attachments) != 1 || stored.Attachments[0].AltText != "Mountain view" {
		t.Fatalf("expected inbound attachment preserved, got %+v", stored.Attachments)
	}

	// Verify GetQueueSummary counts inbox_queue 'delivered' items in Completed.
	qSum, err := instA.store.GetQueueSummary(ctx)
	if err != nil || qSum.Inbox.Completed < 1 {
		t.Fatalf("expected Inbox.Completed >= 1 in queue summary, got %+v err=%v", qSum, err)
	}

	// 2. Orphan media attachment older than 24h is pruned while bound media is retained.
	if err := instA.store.CreateMediaAttachment(ctx, &store.MediaAttachment{
		ID:          "orphan-old",
		ActorID:     ariaActor.ID,
		NoteID:      "",
		ContentType: "image/png",
		ETag:        `"1"`,
		Data:        []byte{1, 2, 3},
		CreatedAt:   time.Now().UTC().Add(-25 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := instA.store.CreateMediaAttachment(ctx, &store.MediaAttachment{
		ID:          "bound-old",
		ActorID:     ariaActor.ID,
		NoteID:      "note-123",
		ContentType: "image/png",
		ETag:        `"2"`,
		Data:        []byte{4, 5, 6},
		CreatedAt:   time.Now().UTC().Add(-48 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := instA.store.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := instA.store.GetMediaAttachmentMeta(ctx, "orphan-old"); err == nil {
		t.Fatal("expected old unattached orphan media to be pruned")
	}
	if _, err := instA.store.GetMediaAttachmentMeta(ctx, "bound-old"); err != nil {
		t.Fatalf("expected note-bound media to survive prune, got %v", err)
	}
}
