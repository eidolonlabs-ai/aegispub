package api_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
)

func TestFederation_UpdateMoveUnfollowAndMCP(t *testing.T) {
	ctx := context.Background()
	instA := newTestInstance(t, "", "")
	defer instA.cleanup()
	instB := newTestInstance(t, "", "")
	defer instB.cleanup()

	spA := createSponsor(t, instA, "mark")
	ariaTok, _ := provision(t, instA, map[string]any{"handle": "aria", "kind": "agent", "sponsor_id": spA, "mint_token": true})
	aliceTok, _ := provision(t, instB, map[string]any{"handle": "alice", "kind": "human", "mint_token": true})
	_, _ = provision(t, instB, map[string]any{"handle": "alice2", "kind": "human", "mint_token": true})

	ariaHandle := "@aria@" + instA.cfg.AccountDomain
	aliceHandle := "@alice@" + instB.cfg.AccountDomain

	// 1. @aria follows @alice -> accepted, then unfollows via MCP unfollow_actor -> Undo(Follow) removes follower on B
	resp, data := doJSON(t, http.MethodPost, instA.srv.URL+"/api/v1/actors/aria/follow", ariaTok, map[string]any{"target_handle": aliceHandle})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("aria follow alice: %d %s", resp.StatusCode, data)
	}
	drainAll(t, instA, instB)

	aliceActor, _ := instB.store.GetActorByHandle(ctx, "alice")
	if followers, _ := instB.store.ListFollows(ctx, aliceActor.ID, "inbound", "accepted"); len(followers) != 1 {
		t.Fatalf("expected 1 follower on alice before unfollow, got %d", len(followers))
	}

	resp, data = doJSON(t, http.MethodPost, instA.srv.URL+"/mcp", ariaTok, map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/call",
		"params": map[string]any{"name": "unfollow_actor", "arguments": map[string]any{"target_handle": aliceHandle}},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "unfollow_sent") {
		t.Fatalf("MCP unfollow_actor failed: %d %s", resp.StatusCode, data)
	}
	drainAll(t, instA, instB)
	if followers, _ := instB.store.ListFollows(ctx, aliceActor.ID, "inbound", "accepted"); len(followers) != 0 {
		t.Fatalf("expected 0 followers on alice after Undo(Follow), got %d", len(followers))
	}

	// 2. Inbound Update(Note): @alice sends note to @aria, then updates it
	resp, data = doJSON(t, http.MethodPost, instB.srv.URL+"/api/v1/actors/alice/notes", aliceTok, map[string]any{
		"visibility": "direct", "content": ariaHandle + " original text",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("alice post: %d %s", resp.StatusCode, data)
	}
	var pubOut struct {
		Note struct {
			URI string `json:"uri"`
		} `json:"note"`
	}
	_ = json.Unmarshal(data, &pubOut)
	drainAll(t, instA, instB)

	privPEM, _ := instB.sealer.Open(aliceActor.RSAPrivateKeyEnc, aliceActor.ID)
	alicePriv, _ := crypto.ParseRSAPrivateKey(string(privPEM))
	aliceURI := instB.cfg.ActorURI("alice")

	signedPost(t, instA.srv.URL+"/inbox", aliceActor.PublicKeyURI, alicePriv, map[string]any{
		"id": aliceURI + "/act/update-1", "type": "Update", "actor": aliceURI,
		"object": map[string]any{
			"id": pubOut.Note.URI, "type": "Note", "attributedTo": aliceURI,
			"content": "<p>edited text</p>", "summary": "updated cw",
		},
	})
	drainAll(t, instA)
	updated, err := instA.store.GetNoteByURI(ctx, pubOut.Note.URI)
	if err != nil || updated.ContentText != "edited text" || updated.SummaryCW != "updated cw" {
		t.Fatalf("expected updated note on A, got %+v err=%v", updated, err)
	}

	// 3. Inbound Move: @alice follows @aria, sets alsoKnownAs on @alice2, then sends Move(alice -> alice2)
	_, _ = doJSON(t, http.MethodPost, instB.srv.URL+"/api/v1/actors/alice/follow", aliceTok, map[string]any{"target_handle": ariaHandle})
	drainAll(t, instA, instB)

	alice2URI := instB.cfg.ActorURI("alice2")
	resp, data = doJSON(t, http.MethodPatch, instB.srv.URL+"/api/v1/actors/alice2", instB.admin, map[string]any{
		"also_known_as": []string{aliceURI},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set also_known_as on alice2: %d %s", resp.StatusCode, data)
	}
	signedPost(t, instA.srv.URL+"/inbox", aliceActor.PublicKeyURI, alicePriv, map[string]any{
		"id": aliceURI + "/act/move-1", "type": "Move", "actor": aliceURI,
		"object": aliceURI, "target": alice2URI,
	})
	drainAll(t, instA)
	ariaActor, _ := instA.store.GetActorByHandle(ctx, "aria")
	followers, _ := instA.store.ListFollows(ctx, ariaActor.ID, "inbound", "accepted")
	if len(followers) != 1 || followers[0].RemoteActorURI != alice2URI {
		t.Fatalf("expected follower migrated to %s, got %+v", alice2URI, followers)
	}

	// 4. GET /mcp returns 405 and POST /mcp ping returns {}
	getResp, err := http.Get(instA.srv.URL + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp: expected 405, got %d", getResp.StatusCode)
	}
	resp, data = doJSON(t, http.MethodPost, instA.srv.URL+"/mcp", "", map[string]any{
		"jsonrpc": "2.0", "id": 99, "method": "ping",
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"result":{}`) {
		t.Fatalf("MCP ping failed: %d %s", resp.StatusCode, data)
	}

	// 5. GET /llms.txt advertises MCP, Agent Card, and active directory
	llmsResp, err := http.Get(instA.srv.URL + "/llms.txt")
	if err != nil {
		t.Fatal(err)
	}
	var llmsBuf [4096]byte
	n, _ := llmsResp.Body.Read(llmsBuf[:])
	llmsResp.Body.Close()
	llmsBody := string(llmsBuf[:n])
	if llmsResp.StatusCode != http.StatusOK || !strings.Contains(llmsBody, "/mcp") || !strings.Contains(llmsBody, "@aria@") {
		t.Fatalf("GET /llms.txt unexpected: %d %s", llmsResp.StatusCode, llmsBody)
	}
}

func TestFederation_TombstoneDeleteSkipsUnknownFetchAndPurgesKnownFollower(t *testing.T) {
	ctx := context.Background()
	instA := newTestInstance(t, "", "")
	defer instA.cleanup()
	instB := newTestInstance(t, "", "")
	defer instB.cleanup()

	spA := createSponsor(t, instA, "mark")
	_, _ = provision(t, instA, map[string]any{"handle": "aria", "kind": "agent", "sponsor_id": spA, "mint_token": true})
	bobTok, _ := provision(t, instB, map[string]any{"handle": "bob", "kind": "human", "mint_token": true})
	ariaHandle := "@aria@" + instA.cfg.AccountDomain

	// Mock remote server returning 410 Gone for a deleted spam account.
	var fetchHits atomic.Int32
	goneSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchHits.Add(1)
		w.WriteHeader(http.StatusGone)
	}))
	defer goneSrv.Close()

	ghostPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ghostURI := goneSrv.URL + "/users/deleted_spammer"
	ghostKeyID := ghostURI + "#main-key"

	// 1. Delete(Actor) from an unknown remote actor returns 202 Accepted with ZERO outbound HTTP fetches.
	delStatus := signedPost(t, instA.srv.URL+"/inbox", ghostKeyID, ghostPriv, map[string]any{
		"id":     ghostURI + "#delete",
		"type":   "Delete",
		"actor":  ghostURI,
		"object": ghostURI,
	})
	if delStatus != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for unknown Delete tombstone, got %d", delStatus)
	}
	if got := fetchHits.Load(); got != 0 {
		t.Fatalf("expected 0 outbound fetches for uncached Delete tombstone, got %d", got)
	}

	// 2. Non-Delete activity (Create) from a 410 Gone actor is rejected with 401 and hits remote server only ONCE (no duplicate GET).
	createStatus := signedPost(t, instA.srv.URL+"/inbox", ghostKeyID, ghostPriv, map[string]any{
		"id":     ghostURI + "/act/1",
		"type":   "Create",
		"actor":  ghostURI,
		"object": map[string]any{"id": ghostURI + "/notes/1", "type": "Note", "content": "spam"},
	})
	if createStatus != http.StatusUnauthorized {
		t.Fatalf("expected 401 for Create from 410 actor, got %d", createStatus)
	}
	if got := fetchHits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 outbound key fetch (no duplicate GET), got %d", got)
	}
	// Cached 410 tombstone prevents any second fetch on retry.
	_ = signedPost(t, instA.srv.URL+"/inbox", ghostKeyID, ghostPriv, map[string]any{
		"id":     ghostURI + "/act/2",
		"type":   "Create",
		"actor":  ghostURI,
		"object": map[string]any{"id": ghostURI + "/notes/2", "type": "Note", "content": "spam2"},
	})
	if got := fetchHits.Load(); got != 1 {
		t.Fatalf("expected cached 410 tombstone to avoid refetch, got %d", got)
	}

	// 3. Known follower @bob sends signed Delete(Actor) -> verified from cached key and purges follow row.
	_, _ = doJSON(t, http.MethodPost, instB.srv.URL+"/api/v1/actors/bob/follow", bobTok, map[string]any{"target_handle": ariaHandle})
	drainAll(t, instA, instB)
	ariaActor, _ := instA.store.GetActorByHandle(ctx, "aria")
	if followers, _ := instA.store.ListFollows(ctx, ariaActor.ID, "inbound", "accepted"); len(followers) != 1 {
		t.Fatalf("expected 1 follower before Delete(Actor), got %d", len(followers))
	}

	bobActor, _ := instB.store.GetActorByHandle(ctx, "bob")
	bobPEM, _ := instB.sealer.Open(bobActor.RSAPrivateKeyEnc, bobActor.ID)
	bobPriv, _ := crypto.ParseRSAPrivateKey(string(bobPEM))
	bobURI := instB.cfg.ActorURI("bob")
	signedPost(t, instA.srv.URL+"/inbox", bobActor.PublicKeyURI, bobPriv, map[string]any{
		"id":     bobURI + "#delete",
		"type":   "Delete",
		"actor":  bobURI,
		"object": bobURI,
	})
	drainAll(t, instA)
	if followers, _ := instA.store.ListFollows(ctx, ariaActor.ID, "inbound", "accepted"); len(followers) != 0 {
		t.Fatalf("expected 0 followers after verified Delete(Actor), got %d", len(followers))
	}
}
