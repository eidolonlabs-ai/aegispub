package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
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
