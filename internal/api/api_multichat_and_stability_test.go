package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

func TestAPI_PullInboxValidationCursorIncludeFollowedAndConversations(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")

	if err := inst.store.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sp-api-mc",
		DisplayName: "Sponsor API MC",
		Status:      "active",
		MaxAgents:   5,
	}); err != nil {
		t.Fatal(err)
	}
	provision := func(handle, displayName string, govPol any) (*store.Actor, string) {
		t.Helper()
		payload := map[string]any{
			"handle":       handle,
			"kind":         "agent",
			"display_name": displayName,
			"sponsor_id":   "sp-api-mc",
			"mint_token":   true,
		}
		if govPol != nil {
			payload["governance"] = govPol
		}
		r, b := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, payload)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("provision %s failed: %d %s", handle, r.StatusCode, b)
		}
		var out struct {
			Actor       store.Actor `json:"actor"`
			AccessToken string      `json:"access_token"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		return &out.Actor, out.AccessToken
	}
	ariaActor, ariaTok := provision("aria", "Aria", nil)
	_, otherTok := provision("other", "Other", nil)
	postOnlyTok, postOnlyHash, err := crypto.GenerateBearerToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.store.CreateActorToken(ctx, &store.ActorToken{
		ID:        "tok-api-post-only",
		ActorID:   ariaActor.ID,
		Name:      "post-only",
		TokenHash: postOnlyHash,
		Scopes:    []string{"post"},
	}); err != nil {
		t.Fatal(err)
	}

	baseTime := time.Date(2026, 7, 1, 10, 0, 0, 654321000, time.UTC)
	convA := "https://remote.example/notes/conv-a"
	convB := "https://remote.example/notes/conv-b"

	mustNote := func(n *store.Note) {
		t.Helper()
		if err := inst.store.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	mustNote(&store.Note{
		ID: "n-1", URI: convA, ActorURI: "https://remote.example/users/alice",
		RecipientActorID: ariaActor.ID, Direction: "inbound", Visibility: "direct",
		ConversationURI: convA, DirectlyAddressed: true,
		ContentText: "@aria hello 1", Mentions: []string{inst.cfg.FullHandle("aria")},
		CreatedAt: baseTime,
	})
	// Same timestamp as n-1 with lexicographically greater ID ("n-2" > "n-1") to verify since_id tie-breaker.
	mustNote(&store.Note{
		ID: "n-2", URI: convB, ActorURI: "https://remote.example/users/bob",
		RecipientActorID: ariaActor.ID, Direction: "inbound", Visibility: "public",
		ConversationURI: convB, DirectlyAddressed: true,
		ContentText: "@aria hello 2", Mentions: []string{inst.cfg.FullHandle("aria")},
		CreatedAt: baseTime,
	})
	mustNote(&store.Note{
		ID: "n-3", URI: "https://remote.example/notes/passive", ActorURI: "https://remote.example/users/carol",
		RecipientActorID: ariaActor.ID, Direction: "inbound", Visibility: "public",
		ConversationURI: "https://remote.example/notes/passive", DirectlyAddressed: false,
		ContentText: "passive followed post",
		CreatedAt:   baseTime.Add(5 * time.Second),
	})

	// 1. Invalid since returns 400 Bad Request (never silently ignored).
	if r, body := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/aria/inbox?since=not-a-timestamp", ariaTok, nil); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid since, got %d: %s", r.StatusCode, body)
	}

	// 2. Default inbox excludes passive followed note (DirectlyAddressedOnly=true).
	r, body := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/aria/inbox", ariaTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET inbox failed: %d %s", r.StatusCode, body)
	}
	var inboxResp struct {
		Items []store.Note `json:"items"`
	}
	if err := json.Unmarshal(body, &inboxResp); err != nil {
		t.Fatal(err)
	}
	if len(inboxResp.Items) != 2 {
		t.Fatalf("expected 2 directly-addressed inbox notes, got %d: %s", len(inboxResp.Items), body)
	}
	if !strings.Contains(string(body), ".654321Z") {
		t.Fatalf("expected RFC3339Nano created_at in inbox response, got %s", body)
	}

	// 3. include_followed=true returns all 3 notes.
	r, body = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/aria/inbox?include_followed=true", ariaTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET inbox?include_followed=true failed: %d %s", r.StatusCode, body)
	}
	if err := json.Unmarshal(body, &inboxResp); err != nil {
		t.Fatal(err)
	}
	if len(inboxResp.Items) != 3 {
		t.Fatalf("expected 3 inbox notes with include_followed=true, got %d: %s", len(inboxResp.Items), body)
	}

	// 4. since + since_id tie-breaker returns only n-2.
	q := url.Values{}
	q.Set("since", baseTime.Format(time.RFC3339Nano))
	q.Set("since_id", "n-1")
	r, body = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/aria/inbox?"+q.Encode(), ariaTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET inbox with since+since_id failed: %d %s", r.StatusCode, body)
	}
	if err := json.Unmarshal(body, &inboxResp); err != nil {
		t.Fatal(err)
	}
	if len(inboxResp.Items) != 1 || inboxResp.Items[0].ID != "n-2" {
		t.Fatalf("expected only [n-2] after (since, since_id=n-1), got %+v", inboxResp.Items)
	}

	// 5. GET /api/v1/actors/{handle}/conversations auth, scope, validation, and pagination.
	if r, _ := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/aria/conversations", "", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth on conversations, got %d", r.StatusCode)
	}
	if r, _ := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/aria/conversations", otherTok, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for other actor on conversations, got %d", r.StatusCode)
	}
	if r, _ := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/aria/conversations", postOnlyTok, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without read_inbox scope on conversations, got %d", r.StatusCode)
	}
	if r, _ := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/aria/conversations?before=bad", ariaTok, nil); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid before timestamp, got %d", r.StatusCode)
	}

	r, body = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/aria/conversations", ariaTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET conversations failed: %d %s", r.StatusCode, body)
	}
	var convResp struct {
		Conversations []store.ConversationSummary `json:"conversations"`
	}
	if err := json.Unmarshal(body, &convResp); err != nil {
		t.Fatal(err)
	}
	if len(convResp.Conversations) != 2 {
		t.Fatalf("expected 2 conversations, got %d: %s", len(convResp.Conversations), body)
	}
}

func TestAPI_RetireActorTombstoneIncludesPublicKeyAndRevokesTokens(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")

	if err := inst.store.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sp-ret",
		DisplayName: "Sponsor Ret",
		Status:      "active",
		MaxAgents:   5,
	}); err != nil {
		t.Fatal(err)
	}
	pr, pb := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, map[string]any{
		"handle":       "retiring_bot",
		"kind":         "agent",
		"display_name": "Retiring Bot",
		"sponsor_id":   "sp-ret",
		"mint_token":   true,
	})
	if pr.StatusCode != http.StatusCreated {
		t.Fatalf("provision retiring_bot failed: %d %s", pr.StatusCode, pb)
	}
	var aria struct {
		Actor       store.Actor `json:"actor"`
		AccessToken string      `json:"access_token"`
	}
	if err := json.Unmarshal(pb, &aria); err != nil {
		t.Fatal(err)
	}

	// Retire actor via API.
	r, body := doJSON(t, http.MethodDelete, inst.srv.URL+"/api/v1/actors/retiring_bot", inst.admin, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("DELETE actor failed: %d %s", r.StatusCode, body)
	}

	// Actor token must be revoked.
	if r, _ := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/retiring_bot/inbox", aria.AccessToken, nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked token after retirement, got %d", r.StatusCode)
	}

	// GET /users/retiring_bot, /users/retiring_bot/main-key, and /@retiring_bot (AP Accept)
	// must all return 410 Gone with a Tombstone containing publicKey for Delete(Actor) signature verification.
	for _, path := range []string{"/users/retiring_bot", "/users/retiring_bot/main-key", "/@retiring_bot"} {
		req, _ := http.NewRequest(http.MethodGet, inst.srv.URL+path, nil)
		req.Header.Set("Accept", "application/activity+json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusGone {
			t.Fatalf("GET %s: expected 410 Gone, got %d: %s", path, resp.StatusCode, raw)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("GET %s: invalid JSON: %v", path, err)
		}
		if doc["type"] != "Tombstone" {
			t.Fatalf("GET %s: expected type=Tombstone, got %+v", path, doc["type"])
		}
		pk, ok := doc["publicKey"].(map[string]any)
		if !ok {
			t.Fatalf("GET %s: expected publicKey on Tombstone, got %s", path, raw)
		}
		if pk["id"] != aria.Actor.PublicKeyURI || pk["owner"] != inst.cfg.ActorURI("retiring_bot") || pk["publicKeyPem"] != aria.Actor.RSAPublicKeyPEM {
			t.Fatalf("GET %s: unexpected publicKey: %+v", path, pk)
		}
	}
}

func TestAPI_DecideDraftApprovedNoDoublePublishAndMultipartUploadCleanup(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")

	if err := inst.store.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sp-dm",
		DisplayName: "Sponsor DM",
		Status:      "active",
		MaxAgents:   5,
	}); err != nil {
		t.Fatal(err)
	}
	pol := store.DefaultAgentGovernance()
	pol.AutonomyMode = "supervised"
	pr, pb := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, map[string]any{
		"handle":       "sup_bot",
		"kind":         "agent",
		"display_name": "Supervised Bot",
		"sponsor_id":   "sp-dm",
		"governance":   pol,
		"mint_token":   true,
	})
	if pr.StatusCode != http.StatusCreated {
		t.Fatalf("provision sup_bot failed: %d %s", pr.StatusCode, pb)
	}
	var aria struct {
		Actor       store.Actor `json:"actor"`
		AccessToken string      `json:"access_token"`
	}
	if err := json.Unmarshal(pb, &aria); err != nil {
		t.Fatal(err)
	}

	// 1. Submit a supervised draft, approve it, and verify a second approval returns 409 Conflict.
	r, body := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/sup_bot/notes", aria.AccessToken, map[string]any{
		"content":    "Needs approval",
		"visibility": "public",
	})
	if r.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 draft queued, got %d: %s", r.StatusCode, body)
	}
	var pubResp struct {
		Draft struct {
			ID string `json:"id"`
		} `json:"draft"`
	}
	if err := json.Unmarshal(body, &pubResp); err != nil || pubResp.Draft.ID == "" {
		t.Fatalf("expected draft ID in response, got %s", body)
	}

	r, body = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/drafts/"+pubResp.Draft.ID+"/decide", inst.admin, map[string]any{
		"decision": "approve",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving draft, got %d: %s", r.StatusCode, body)
	}
	if r2, body2 := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/drafts/"+pubResp.Draft.ID+"/decide", inst.admin, map[string]any{
		"decision": "approve",
	}); r2.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate draft approve, got %d: %s", r2.StatusCode, body2)
	}

	// 2. Multipart media upload succeeds cleanly with temp file cleanup defer.
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		t.Fatal(err)
	}
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("alt_text", "tiny red pixel")
	fw, err := mw.CreateFormFile("file", "dot.png")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(pngBuf.Bytes())
	_ = mw.Close()

	req, _ := http.NewRequest(http.MethodPost, inst.srv.URL+"/api/v1/actors/sup_bot/media", &mpBuf)
	req.Header.Set("Authorization", "Bearer "+aria.AccessToken)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for multipart upload, got %d: %s", resp.StatusCode, respBody)
	}
}

func TestAPI_CursorValidationDraftEditMentionsAndErrorMapping(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")

	if err := inst.store.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sp-m7-m9",
		DisplayName: "Sponsor M7 M9",
		Status:      "active",
		MaxAgents:   5,
	}); err != nil {
		t.Fatal(err)
	}
	provisionActor := func(handle string, pol *store.GovernancePolicy) (*store.Actor, string) {
		t.Helper()
		payload := map[string]any{
			"handle":       handle,
			"kind":         "agent",
			"display_name": handle,
			"sponsor_id":   "sp-m7-m9",
			"mint_token":   true,
		}
		if pol != nil {
			payload["governance"] = pol
		}
		r, b := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, payload)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("provision %s failed: %d %s", handle, r.StatusCode, b)
		}
		var out struct {
			Actor       store.Actor `json:"actor"`
			AccessToken string      `json:"access_token"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		return &out.Actor, out.AccessToken
	}

	supPol := store.DefaultAgentGovernance()
	supPol.AutonomyMode = "supervised"
	supPol.AllowColdDMs = true
	supActor, supTok := provisionActor("sup_edit", &supPol)
	aliceActor, _ := provisionActor("alice_recv", nil)
	bobActor, _ := provisionActor("bob_removed", nil)

	// --- 1. Query param validation & before_uri cursor pagination (M9, L3) ---
	baseTime := time.Date(2026, 8, 2, 10, 0, 0, 123456000, time.UTC)
	convA := "https://remote.example/notes/tie-a"
	convB := "https://remote.example/notes/tie-b"
	for _, n := range []*store.Note{
		{
			ID: "tie-1", URI: convA, ActorURI: "https://remote.example/users/x",
			RecipientActorID: supActor.ID, Direction: "inbound", Visibility: "direct",
			ConversationURI: convA, DirectlyAddressed: true,
			ContentText: "@sup_edit hello A", Mentions: []string{inst.cfg.FullHandle("sup_edit")},
			CreatedAt: baseTime,
		},
		{
			ID: "tie-2", URI: convB, ActorURI: "https://remote.example/users/y",
			RecipientActorID: supActor.ID, Direction: "inbound", Visibility: "direct",
			ConversationURI: convB, DirectlyAddressed: true,
			ContentText: "@sup_edit hello B", Mentions: []string{inst.cfg.FullHandle("sup_edit")},
			CreatedAt: baseTime,
		},
	} {
		if err := inst.store.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	// since_id without since -> 400
	if r, b := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/sup_edit/inbox?since_id=tie-1", supTok, nil); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for since_id without since, got %d: %s", r.StatusCode, b)
	}
	// before_uri without before -> 400
	if r, b := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/sup_edit/conversations?before_uri="+url.QueryEscape(convB), supTok, nil); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for before_uri without before, got %d: %s", r.StatusCode, b)
	}
	// Invalid/out-of-range limit on inbox & conversations -> 400
	for _, badLim := range []string{"abc", "0", "-5", "101"} {
		if r, b := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/sup_edit/inbox?limit="+badLim, supTok, nil); r.StatusCode != http.StatusBadRequest {
			t.Fatalf("inbox?limit=%s: expected 400, got %d: %s", badLim, r.StatusCode, b)
		}
		if r, b := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/sup_edit/conversations?limit="+badLim, supTok, nil); r.StatusCode != http.StatusBadRequest {
			t.Fatalf("conversations?limit=%s: expected 400, got %d: %s", badLim, r.StatusCode, b)
		}
	}
	// before + before_uri cursor tie-breaking on conversations
	r, b := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/sup_edit/conversations?limit=1", supTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("conversations page 1 failed: %d %s", r.StatusCode, b)
	}
	var cPage1 struct {
		Conversations []store.ConversationSummary `json:"conversations"`
	}
	if err := json.Unmarshal(b, &cPage1); err != nil {
		t.Fatal(err)
	}
	if len(cPage1.Conversations) != 1 || cPage1.Conversations[0].ConversationURI != convB {
		t.Fatalf("expected conversations page 1 = [convB], got %+v", cPage1.Conversations)
	}
	q := url.Values{}
	q.Set("limit", "1")
	q.Set("before", cPage1.Conversations[0].LastCreatedAt.UTC().Format(time.RFC3339Nano))
	q.Set("before_uri", cPage1.Conversations[0].ConversationURI)
	r, b = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/sup_edit/conversations?"+q.Encode(), supTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("conversations page 2 failed: %d %s", r.StatusCode, b)
	}
	var cPage2 struct {
		Conversations []store.ConversationSummary `json:"conversations"`
	}
	if err := json.Unmarshal(b, &cPage2); err != nil {
		t.Fatal(err)
	}
	if len(cPage2.Conversations) != 1 || cPage2.Conversations[0].ConversationURI != convA {
		t.Fatalf("expected conversations page 2 = [convA], got %+v", cPage2.Conversations)
	}

	// --- 2. handleDecideDraft edited_content does not resurrect removed @mentions (M7) ---
	aliceHandle := inst.cfg.FullHandle(aliceActor.Handle)
	bobHandle := inst.cfg.FullHandle(bobActor.Handle)
	r, b = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/sup_edit/notes", supTok, map[string]any{
		"content":    "Hello " + aliceHandle + " and " + bobHandle,
		"visibility": "public",
	})
	if r.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 draft queued, got %d: %s", r.StatusCode, b)
	}
	var d1 struct {
		Draft store.DraftNote `json:"draft"`
	}
	if err := json.Unmarshal(b, &d1); err != nil {
		t.Fatal(err)
	}
	r, b = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/drafts/"+d1.Draft.ID+"/decide", inst.admin, map[string]any{
		"decision":       "approve",
		"edited_content": "Hello " + aliceHandle + " only",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving edited draft, got %d: %s", r.StatusCode, b)
	}
	var dec1 struct {
		Note store.Note `json:"note"`
	}
	if err := json.Unmarshal(b, &dec1); err != nil {
		t.Fatal(err)
	}
	if len(dec1.Note.Mentions) != 1 || dec1.Note.Mentions[0] != aliceHandle {
		t.Fatalf("expected mentions to contain only %s (not removed %s), got %+v", aliceHandle, bobHandle, dec1.Note.Mentions)
	}

	// --- 3. handleDecideDraft error mapping (400 validation, 403 governance) + claim release (M7) ---
	r, b = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/sup_edit/notes", supTok, map[string]any{
		"content":    "Secret DM to " + aliceHandle,
		"visibility": "direct",
	})
	if r.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for direct draft, got %d: %s", r.StatusCode, b)
	}
	var d2 struct {
		Draft store.DraftNote `json:"draft"`
	}
	if err := json.Unmarshal(b, &d2); err != nil {
		t.Fatal(err)
	}
	// Editing away the only recipient on a direct draft must return 400 Bad Request (not 403) and release the claim.
	r, b = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/drafts/"+d2.Draft.ID+"/decide", inst.admin, map[string]any{
		"decision":       "approve",
		"edited_content": "No mentions left here",
	})
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for validation error on edited direct draft, got %d: %s", r.StatusCode, b)
	}
	// Pause actor so governance denies publishing -> must return 403 Forbidden and release the claim.
	if pr, pb := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/sup_edit/pause", inst.admin, nil); pr.StatusCode != http.StatusOK {
		t.Fatalf("pause failed: %d %s", pr.StatusCode, pb)
	}
	r, b = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/drafts/"+d2.Draft.ID+"/decide", inst.admin, map[string]any{
		"decision": "approve",
	})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for governance denial on paused actor draft, got %d: %s", r.StatusCode, b)
	}
	// Resume actor and approve -> must succeed with 200 OK (proving claim was released on both prior failures).
	if rr, rb := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/sup_edit/resume", inst.admin, nil); rr.StatusCode != http.StatusOK {
		t.Fatalf("resume failed: %d %s", rr.StatusCode, rb)
	}
	r, b = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/drafts/"+d2.Draft.ID+"/decide", inst.admin, map[string]any{
		"decision": "approve",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving draft after claim release + resume, got %d: %s", r.StatusCode, b)
	}

	// --- 4. Suspend sponsor succeeds cleanly (exercising InvalidateSigningKeyCache path) ---
	if sr, sb := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/sponsors/sp-m7-m9/suspend", inst.admin, map[string]any{"reason": "audit"}); sr.StatusCode != http.StatusOK {
		t.Fatalf("suspend sponsor failed: %d %s", sr.StatusCode, sb)
	}
}

func TestAPI_FollowErrorMappingForbiddenOnBlockedOrSandboxedTarget(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")

	if err := inst.store.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sp-follow-l1",
		DisplayName: "Sponsor Follow L1",
		Status:      "active",
		MaxAgents:   5,
	}); err != nil {
		t.Fatal(err)
	}

	// Second remote server whose resolved actor is blocked by the agent's governance policy.
	var sandboxedSrv *httptest.Server
	sandboxedSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/webfinger":
			w.Header().Set("Content-Type", "application/jrd+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject": r.URL.Query().Get("resource"),
				"links": []map[string]any{{
					"rel":  "self",
					"type": "application/activity+json",
					"href": sandboxedSrv.URL + "/users/carol",
				}},
			})
		case "/users/carol":
			w.Header().Set("Content-Type", "application/activity+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"@context":          "https://www.w3.org/ns/activitystreams",
				"id":                sandboxedSrv.URL + "/users/carol",
				"type":              "Person",
				"preferredUsername": "carol",
				"name":              "Carol",
				"inbox":             sandboxedSrv.URL + "/users/carol/inbox",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer sandboxedSrv.Close()

	// Primary remote server whose host IS allowed by the agent's sandbox.
	var remoteSrv *httptest.Server
	remoteSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/webfinger":
			res := r.URL.Query().Get("resource")
			w.Header().Set("Content-Type", "application/jrd+json")
			switch {
			case strings.Contains(res, "bob@"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"subject": res,
					"links": []map[string]any{{
						"rel":  "self",
						"type": "application/activity+json",
						"href": remoteSrv.URL + "/users/bob",
					}},
				})
			case strings.Contains(res, "alias@"):
				// Cross-domain WebFinger resolution to sandboxedSrv (outside sandbox).
				_ = json.NewEncoder(w).Encode(map[string]any{
					"subject": res,
					"links": []map[string]any{{
						"rel":  "self",
						"type": "application/activity+json",
						"href": sandboxedSrv.URL + "/users/carol",
					}},
				})
			default:
				http.NotFound(w, r)
			}
		case "/users/bob":
			w.Header().Set("Content-Type", "application/activity+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"@context":          "https://www.w3.org/ns/activitystreams",
				"id":                remoteSrv.URL + "/users/bob",
				"type":              "Person",
				"preferredUsername": "bob",
				"name":              "Bob",
				"inbox":             remoteSrv.URL + "/users/bob/inbox",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer remoteSrv.Close()

	remoteURL, err := url.Parse(remoteSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	// Access remoteSrv via "localhost:<port>" (allowed by sandbox), while sandboxedSrv uses "127.0.0.1:<port>" (outside sandbox).
	allowedHostPort := "localhost:" + remoteURL.Port()

	// Provision an agent with AllowSelfFollow=true and AllowedDomains limited to "localhost".
	pol := store.DefaultAgentGovernance()
	pol.AllowSelfFollow = true
	pol.AllowedDomains = []string{"localhost"}

	pr, pb := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, map[string]any{
		"handle":       "follow_bot",
		"kind":         "agent",
		"display_name": "Follow Bot",
		"sponsor_id":   "sp-follow-l1",
		"governance":   pol,
		"mint_token":   true,
	})
	if pr.StatusCode != http.StatusCreated {
		t.Fatalf("provision follow_bot failed: %d %s", pr.StatusCode, pb)
	}
	var prov struct {
		Actor       store.Actor `json:"actor"`
		AccessToken string      `json:"access_token"`
	}
	if err := json.Unmarshal(pb, &prov); err != nil {
		t.Fatal(err)
	}

	// Case 1: Remote actor URI is blocked in blocked_actors; EvaluateFollow passes, SendFollow returns ErrForbidden -> 403.
	if err := inst.store.UpsertBlockedActor(ctx, &store.BlockedActor{
		ActorURI: remoteSrv.URL + "/users/bob",
		Handle:   "bob@" + allowedHostPort,
		Reason:   "spam",
	}); err != nil {
		t.Fatal(err)
	}
	r, body := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/follow_bot/follow", prov.AccessToken, map[string]any{
		"target_handle": "@bob@" + allowedHostPort,
	})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for blocked remote actor in SendFollow, got %d: %s", r.StatusCode, body)
	}
	if !strings.Contains(string(body), "remote_actor_blocked") {
		t.Fatalf("expected remote_actor_blocked error body, got %s", body)
	}

	// Case 2: WebFinger alias on allowed host resolves to sandboxedSrv (127.0.0.1, outside AllowedDomains=["localhost"]) -> 403.
	r, body = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/follow_bot/follow", prov.AccessToken, map[string]any{
		"target_handle": "@alias@" + allowedHostPort,
	})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for post-resolution blocked/sandboxed target in SendFollow, got %d: %s", r.StatusCode, body)
	}
	if !strings.Contains(string(body), "handle_blocked_or_sandboxed") {
		t.Fatalf("expected handle_blocked_or_sandboxed error body, got %s", body)
	}
}

func TestAPI_Round3_L1_FollowMissingLocal404AndSelfFollow400(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")

	if err := inst.store.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sp-r3-l1",
		DisplayName: "Sponsor R3 L1",
		Status:      "active",
		MaxAgents:   5,
	}); err != nil {
		t.Fatal(err)
	}

	pol := store.DefaultAgentGovernance()
	pol.AllowSelfFollow = true

	provision := func(handle string) string {
		t.Helper()
		pr, pb := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, map[string]any{
			"handle":       handle,
			"kind":         "agent",
			"display_name": handle,
			"sponsor_id":   "sp-r3-l1",
			"governance":   pol,
			"mint_token":   true,
		})
		if pr.StatusCode != http.StatusCreated {
			t.Fatalf("provision %s failed: %d %s", handle, pr.StatusCode, pb)
		}
		var out struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.Unmarshal(pb, &out); err != nil {
			t.Fatal(err)
		}
		return out.AccessToken
	}

	aliceTok := provision("alice_r3_l1")
	_ = provision("paused_r3_l1")
	if pr, pb := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/paused_r3_l1/pause", inst.admin, nil); pr.StatusCode != http.StatusOK {
		t.Fatalf("pause failed: %d %s", pr.StatusCode, pb)
	}

	// 1. Follow missing local actor -> 404 Not Found (not 502 Bad Gateway).
	r, body := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/alice_r3_l1/follow", aliceTok, map[string]any{
		"target_handle": inst.cfg.FullHandle("missing_ghost"),
	})
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found following missing local actor, got %d: %s", r.StatusCode, body)
	}

	// 2. Follow inactive/paused local actor -> 404 Not Found.
	r, body = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/alice_r3_l1/follow", aliceTok, map[string]any{
		"target_handle": inst.cfg.FullHandle("paused_r3_l1"),
	})
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found following paused local actor, got %d: %s", r.StatusCode, body)
	}

	// 3. Unfollow missing local actor -> 404 Not Found.
	r, body = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/alice_r3_l1/unfollow", aliceTok, map[string]any{
		"target_handle": inst.cfg.FullHandle("missing_ghost"),
	})
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found unfollowing missing local actor, got %d: %s", r.StatusCode, body)
	}

	// 4. Self-follow -> 400 Bad Request (not 502 Bad Gateway).
	r, body = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/alice_r3_l1/follow", aliceTok, map[string]any{
		"target_handle": inst.cfg.FullHandle("alice_r3_l1"),
	})
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on self-follow, got %d: %s", r.StatusCode, body)
	}
}

func TestAPI_DraftEditPreservesExplicitOnlyDMMentionsAndDropsRemovedBodyMentions(t *testing.T) {
	ctx := context.Background()
	inst := newTestInstance(t, "", "")

	if err := inst.store.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sp-draft-dm-edit",
		DisplayName: "Sponsor Draft DM Edit",
		Status:      "active",
		MaxAgents:   5,
	}); err != nil {
		t.Fatal(err)
	}

	provision := func(handle string, pol *store.GovernancePolicy) (*store.Actor, string) {
		t.Helper()
		payload := map[string]any{
			"handle":       handle,
			"kind":         "agent",
			"display_name": handle,
			"sponsor_id":   "sp-draft-dm-edit",
			"mint_token":   true,
		}
		if pol != nil {
			payload["governance"] = pol
		}
		r, b := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, payload)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("provision %s failed: %d %s", handle, r.StatusCode, b)
		}
		var out struct {
			Actor       store.Actor `json:"actor"`
			AccessToken string      `json:"access_token"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		return &out.Actor, out.AccessToken
	}

	supPol := store.DefaultAgentGovernance()
	supPol.AutonomyMode = "supervised"
	supPol.AllowColdDMs = true
	_, supTok := provision("sup_dm_sender", &supPol)
	bobActor, bobTok := provision("bob_dm_target", nil)
	victimActor, victimTok := provision("victim_removed", nil)

	bobHandle := inst.cfg.FullHandle(bobActor.Handle)
	victimHandle := inst.cfg.FullHandle(victimActor.Handle)

	// Case 1: DM draft with explicit-only mention (NOT in content) -> sponsor edits content ->
	// explicit-only mention is preserved, approval succeeds (200), and bob receives the DM.
	r, b := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/sup_dm_sender/notes", supTok, map[string]any{
		"content":    "secret plan",
		"visibility": "direct",
		"mentions":   []string{bobHandle},
	})
	if r.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for supervised DM draft, got %d: %s", r.StatusCode, b)
	}
	var dmDraft struct {
		Draft store.DraftNote `json:"draft"`
	}
	if err := json.Unmarshal(b, &dmDraft); err != nil {
		t.Fatal(err)
	}

	r, b = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/drafts/"+dmDraft.Draft.ID+"/decide", inst.admin, map[string]any{
		"decision":       "approve",
		"edited_content": "secret plan, typo fixed",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving edited explicit-mention DM draft, got %d: %s", r.StatusCode, b)
	}
	var dmDec struct {
		Note store.Note `json:"note"`
	}
	if err := json.Unmarshal(b, &dmDec); err != nil {
		t.Fatal(err)
	}
	if dmDec.Note.ContentText != "secret plan, typo fixed" {
		t.Fatalf("expected edited content, got %q", dmDec.Note.ContentText)
	}
	if len(dmDec.Note.Mentions) != 1 || dmDec.Note.Mentions[0] != bobHandle {
		t.Fatalf("expected preserved explicit DM mention [%s], got %v", bobHandle, dmDec.Note.Mentions)
	}
	// Verify bob actually received the DM in his inbox.
	r, b = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/bob_dm_target/inbox", bobTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("bob inbox failed: %d %s", r.StatusCode, b)
	}
	if !strings.Contains(string(b), "secret plan, typo fixed") {
		t.Fatalf("expected bob's inbox to contain edited DM, got %s", b)
	}

	// Case 2: Draft with body mention (also duplicated in mentions) -> sponsor removes it in edited_content ->
	// body mention is dropped and NOT resurrected; victim does not receive it.
	r, b = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/sup_dm_sender/notes", supTok, map[string]any{
		"content":    "hi " + victimHandle,
		"visibility": "public",
		"mentions":   []string{victimHandle},
	})
	if r.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for public draft, got %d: %s", r.StatusCode, b)
	}
	var pubDraft struct {
		Draft store.DraftNote `json:"draft"`
	}
	if err := json.Unmarshal(b, &pubDraft); err != nil {
		t.Fatal(err)
	}

	r, b = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/drafts/"+pubDraft.Draft.ID+"/decide", inst.admin, map[string]any{
		"decision":       "approve",
		"edited_content": "hi everyone",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving edited public draft, got %d: %s", r.StatusCode, b)
	}
	var pubDec struct {
		Note store.Note `json:"note"`
	}
	if err := json.Unmarshal(b, &pubDec); err != nil {
		t.Fatal(err)
	}
	if len(pubDec.Note.Mentions) != 0 {
		t.Fatalf("expected removed body mention to be dropped, got %v", pubDec.Note.Mentions)
	}
	r, b = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/victim_removed/inbox", victimTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("victim inbox failed: %d %s", r.StatusCode, b)
	}
	if strings.Contains(string(b), "hi everyone") {
		t.Fatalf("removed mention victim should not have received edited note, got %s", b)
	}
}

func TestAPI_MCPAnonymousBatchRateLimitAccounting(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key := make([]byte, 32)
	sealer, err := crypto.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             "127.0.0.1",
		AccountDomain:          "127.0.0.1",
		AdminAPIKey:            "mcp-batch-admin-key",
		InstanceName:           "MCP Batch Rate Test",
		RegistrationMode:       "closed",
		PublicRatePerMin:       60, // burst = max(60/3, 1) = 20 tokens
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

	buildBatch := func(n int) []byte {
		items := make([]map[string]any, n)
		for i := range items {
			items[i] = map[string]any{"jsonrpc": "2.0", "id": i + 1, "method": "ping"}
		}
		b, _ := json.Marshal(items)
		return b
	}

	// 1. Anonymous 32-item batch exceeds burst=20 -> 429 Too Many Requests with Retry-After: 60 and JSON-RPC -32029.
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", bytes.NewReader(buildBatch(32)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for 32-item anonymous MCP batch with burst=20, got %d: %s", resp.StatusCode, body)
	}
	if ra := resp.Header.Get("Retry-After"); ra != "60" {
		t.Fatalf("expected Retry-After: 60, got %q", ra)
	}
	var rpcErr struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &rpcErr); err != nil {
		t.Fatalf("expected JSON-RPC error body, got %s: %v", body, err)
	}
	if rpcErr.Error == nil || rpcErr.Error.Code != -32029 || rpcErr.Error.Message != "rate limit exceeded" {
		t.Fatalf("unexpected JSON-RPC error: %s", body)
	}

	// 2. Authenticated 32-item batch is NOT subject to public rate limit -> 200 OK with 32 responses.
	authReq, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", bytes.NewReader(buildBatch(32)))
	if err != nil {
		t.Fatal(err)
	}
	authReq.Header.Set("Content-Type", "application/json")
	authReq.Header.Set("Authorization", "Bearer "+cfg.AdminAPIKey)
	authResp, err := http.DefaultClient.Do(authReq)
	if err != nil {
		t.Fatal(err)
	}
	authBody, _ := io.ReadAll(authResp.Body)
	authResp.Body.Close()

	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for authenticated 32-item MCP batch, got %d: %s", authResp.StatusCode, authBody)
	}
	var resps []map[string]any
	if err := json.Unmarshal(authBody, &resps); err != nil {
		t.Fatalf("invalid authenticated batch response: %v", err)
	}
	if len(resps) != 32 {
		t.Fatalf("expected 32 responses for authenticated batch, got %d", len(resps))
	}
}
