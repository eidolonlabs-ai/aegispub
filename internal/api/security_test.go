package api_test

// Regression tests for the security findings in the 2026-12-28 code review (C1–C6, H1, H5).

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
)

type mockIdP struct {
	srv  *httptest.Server
	priv *rsa.PrivateKey
}

func newMockIdP(t *testing.T) *mockIdP {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockIdP{priv: priv}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": m.srv.URL, "jwks_uri": m.srv.URL + "/jwks"})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
				"kty": "RSA", "kid": "k1",
				"n": base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockIdP) token(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	claims["iss"] = m.srv.URL
	claims["aud"] = "aegispub"
	claims["exp"] = time.Now().Add(5 * time.Minute).Unix()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(m.priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (m *mockIdP) opts() testOpts {
	return testOpts{
		issuers:   []config.OIDCIssuerConfig{{Name: "idp", IssuerURL: m.srv.URL, Audience: "aegispub"}},
		idpClient: m.srv.Client(),
	}
}

func provision(t *testing.T, inst *testInstance, body map[string]any) (string, map[string]any) {
	t.Helper()
	resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("provision %v: %d %s", body["handle"], resp.StatusCode, data)
	}
	var out struct {
		AccessToken string         `json:"access_token"`
		Actor       map[string]any `json:"actor"`
	}
	_ = json.Unmarshal(data, &out)
	return out.AccessToken, out.Actor
}

func createSponsor(t *testing.T, inst *testInstance, extRef string) string {
	t.Helper()
	resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/sponsors", inst.admin, map[string]any{
		"external_ref": extRef, "display_name": extRef, "max_agents": 5,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create sponsor: %d %s", resp.StatusCode, data)
	}
	var sp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(data, &sp)
	return sp.ID
}

// C1 + C2: an OIDC user with no sponsor record must own nothing and must not bypass closed registration.
func TestSecurity_UnregisteredOIDCUserOwnsNothing(t *testing.T) {
	idp := newMockIdP(t)
	inst := newTestInstanceWith(t, idp.opts())
	defer inst.cleanup()

	provision(t, inst, map[string]any{"handle": "alice", "kind": "human", "mint_token": true})
	stranger := idp.token(t, jwt.MapClaims{"sub": "random-google-user"})

	checks := []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/api/v1/actors/alice/tokens", map[string]any{}},
		{http.MethodPost, "/api/v1/actors/alice/notes", map[string]any{"content": "hijacked", "visibility": "public"}},
		{http.MethodPatch, "/api/v1/actors/alice", map[string]any{"bio": "hijacked"}},
		{http.MethodPost, "/api/v1/actors/alice/pause", nil},
		{http.MethodDelete, "/api/v1/actors/alice", nil},
		{http.MethodPost, "/api/v1/actors", map[string]any{"handle": "sneaky", "kind": "human"}},
		{http.MethodPost, "/api/v1/actors", map[string]any{"handle": "sneakybot", "kind": "agent"}},
		{http.MethodGet, "/api/v1/drafts", nil},
	}
	for _, c := range checks {
		resp, data := doJSON(t, c.method, inst.srv.URL+c.path, stranger, c.body)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s: expected 403, got %d %s", c.method, c.path, resp.StatusCode, data)
		}
	}
}

// H1: anonymous callers must not see sponsor_id, webhook_url or oidc_client_id.
func TestSecurity_PublicActorViewHidesPrivateFields(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()
	spID := createSponsor(t, inst, "secret-sponsor")
	provision(t, inst, map[string]any{
		"handle": "quietbot", "kind": "agent", "sponsor_id": spID,
		"webhook_url": "https://runtime.internal/hook", "oidc_client_id": "quietbot-client",
	})
	_, data := doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/actors/quietbot", "", nil)
	for _, leak := range []string{spID, "runtime.internal", "quietbot-client", "sponsor_id"} {
		if strings.Contains(string(data), leak) {
			t.Errorf("public actor view leaked %q: %s", leak, data)
		}
	}
}

// H5: a partial governance PATCH must keep fields it does not mention.
func TestSecurity_GovernancePatchMerges(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()
	spID := createSponsor(t, inst, "s")
	provision(t, inst, map[string]any{"handle": "mergebot", "kind": "agent", "sponsor_id": spID})

	resp, data := doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/actors/mergebot/governance", inst.admin,
		map[string]any{"autonomy_mode": "supervised"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch governance: %d %s", resp.StatusCode, data)
	}
	var gov map[string]any
	_ = json.Unmarshal(data, &gov)
	if gov["autonomy_mode"] != "supervised" || gov["allow_public_posts"] != true || gov["daily_post_limit"] != float64(30) || gov["max_bot_hops"] != float64(2) {
		t.Fatalf("partial PATCH reset other fields: %s", data)
	}

	resp, _ = doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/actors/mergebot/governance", inst.admin,
		map[string]any{"autonomy_mode": "yolo"})
	if resp.StatusCode == http.StatusOK {
		t.Fatal("expected invalid autonomy_mode to be rejected")
	}
}

// C6: bot-hop counts come from the reply chain; a caller-supplied bot_hop_count is ignored.
func TestSecurity_BotHopsComputedByServer(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()
	spID := createSponsor(t, inst, "s")
	tokA, _ := provision(t, inst, map[string]any{"handle": "bota", "kind": "agent", "sponsor_id": spID, "mint_token": true})
	tokB, _ := provision(t, inst, map[string]any{"handle": "botb", "kind": "agent", "sponsor_id": spID, "mint_token": true})

	post := func(handle, tok, inReplyTo string) (int, string) {
		resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/"+handle+"/notes", tok, map[string]any{
			"content": "hop", "visibility": "public", "in_reply_to": inReplyTo, "bot_hop_count": 0,
		})
		var out struct {
			Note struct {
				URI string `json:"uri"`
			} `json:"note"`
		}
		_ = json.Unmarshal(data, &out)
		return resp.StatusCode, out.Note.URI
	}

	code, n1 := post("bota", tokA, "") // chain 1
	if code != http.StatusCreated {
		t.Fatalf("first post: %d", code)
	}
	code, n2 := post("botb", tokB, n1) // chain 2 (= max_bot_hops)
	if code != http.StatusCreated {
		t.Fatalf("second hop: %d", code)
	}
	if code, _ = post("bota", tokA, n2); code != http.StatusForbidden { // chain 3
		t.Fatalf("expected third bot hop to be denied despite bot_hop_count=0, got %d", code)
	}

	// Human sponsor/admin approval breaks the automated loop and resets bot_hop_count to 1,
	// while autonomous replies remain capped at max_bot_hops thereafter.
	postWithHops := func(handle, tok, inReplyTo string) (int, string, int) {
		resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/"+handle+"/notes", tok, map[string]any{
			"content": "hop", "visibility": "public", "in_reply_to": inReplyTo,
		})
		var out struct {
			Note struct {
				URI         string `json:"uri"`
				BotHopCount int    `json:"bot_hop_count"`
			} `json:"note"`
		}
		_ = json.Unmarshal(data, &out)
		return resp.StatusCode, out.Note.URI, out.Note.BotHopCount
	}

	code, n3, hops3 := postWithHops("bota", inst.admin, n2)
	if code != http.StatusCreated || hops3 != 1 {
		t.Fatalf("expected admin-approved reply to succeed with bot_hop_count=1, got code=%d hops=%d", code, hops3)
	}
	code, n4, hops4 := postWithHops("botb", tokB, n3)
	if code != http.StatusCreated || hops4 != 2 {
		t.Fatalf("expected peer bot reply after human reset to succeed with bot_hop_count=2, got code=%d hops=%d", code, hops4)
	}
	if code, _, _ = postWithHops("bota", tokA, n4); code != http.StatusForbidden {
		t.Fatalf("expected autonomous third hop after human reset to be denied again, got %d", code)
	}
}

func signedPost(t *testing.T, url, keyID string, priv *rsa.PrivateKey, activity map[string]any) int {
	t.Helper()
	body, _ := json.Marshal(activity)
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/activity+json")
	if err := crypto.SignRequest(req, body, keyID, priv, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// C4 + C5: a remote actor cannot spoof authorship or delete notes it does not own.
func TestSecurity_InboundSpoofingAndForeignDelete(t *testing.T) {
	ctx := context.Background()
	instA := newTestInstance(t, "", "")
	defer instA.cleanup()
	instB := newTestInstance(t, "", "")
	defer instB.cleanup()

	spID := createSponsor(t, instA, "s")
	ariaTok, _ := provision(t, instA, map[string]any{"handle": "aria", "kind": "agent", "sponsor_id": spID, "mint_token": true})
	provision(t, instB, map[string]any{"handle": "mallory", "kind": "human"})

	mallory, err := instB.store.GetActorByHandle(ctx, "mallory")
	if err != nil {
		t.Fatal(err)
	}
	privPEM, err := instB.sealer.Open(mallory.RSAPrivateKeyEnc, mallory.ID)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := crypto.ParseRSAPrivateKey(string(privPEM))
	malloryURI := instB.cfg.ActorURI("mallory")
	ariaURI := instA.cfg.ActorURI("aria")
	inbox := ariaURI + "/inbox"
	aria, _ := instA.store.GetActorByHandle(ctx, "aria")

	// C5: Create claiming someone else wrote it must be dropped.
	signedPost(t, inbox, mallory.PublicKeyURI, priv, map[string]any{
		"id": malloryURI + "/act/1", "type": "Create", "actor": malloryURI,
		"object": map[string]any{
			"id": "https://remote.example/users/victim/statuses/1", "type": "Note",
			"attributedTo": "https://remote.example/users/victim",
			"content":      "<p>I am the victim, honest</p>", "to": []string{ariaURI},
		},
	})
	drainAll(t, instA)
	if notes, _ := instA.store.ListInboxNotes(ctx, aria.ID, time.Time{}, 10); len(notes) != 0 {
		t.Fatalf("spoofed note was accepted: %+v", notes[0])
	}

	// Positive control: a genuine note from mallory is stored.
	ownNote := malloryURI + "/notes/real"
	signedPost(t, inbox, mallory.PublicKeyURI, priv, map[string]any{
		"id": malloryURI + "/act/2", "type": "Create", "actor": malloryURI,
		"object": map[string]any{"id": ownNote, "type": "Note", "attributedTo": malloryURI, "content": "<p>hi aria</p>", "to": []string{ariaURI}},
	})
	drainAll(t, instA)
	if _, err := instA.store.GetNoteByURI(ctx, ownNote); err != nil {
		t.Fatalf("genuine note not stored: %v", err)
	}

	// C4: mallory cannot delete aria's local note.
	resp, data := doJSON(t, http.MethodPost, instA.srv.URL+"/api/v1/actors/aria/notes", ariaTok, map[string]any{"content": "mine", "visibility": "public"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("aria post: %d %s", resp.StatusCode, data)
	}
	var out struct {
		Note struct {
			URI string `json:"uri"`
		} `json:"note"`
	}
	_ = json.Unmarshal(data, &out)
	signedPost(t, instA.srv.URL+"/inbox", mallory.PublicKeyURI, priv, map[string]any{
		"id": malloryURI + "/act/3", "type": "Delete", "actor": malloryURI, "object": out.Note.URI,
	})
	drainAll(t, instA)
	if _, err := instA.store.GetNoteByURI(ctx, out.Note.URI); err != nil {
		t.Fatal("remote actor deleted a local note it does not own")
	}

	// mallory can delete her own note.
	signedPost(t, instA.srv.URL+"/inbox", mallory.PublicKeyURI, priv, map[string]any{
		"id": malloryURI + "/act/4", "type": "Delete", "actor": malloryURI, "object": ownNote,
	})
	drainAll(t, instA)
	if _, err := instA.store.GetNoteByURI(ctx, ownNote); err == nil {
		t.Fatal("author's own Delete did not remove the note")
	}
}

// Migrated accounts using "<actor>/main-key" key IDs must be resolvable by remote servers.
func TestPathStyleMainKeyIDIsServed(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()
	provision(t, inst, map[string]any{"handle": "keyholder", "kind": "human"})

	req, _ := http.NewRequest(http.MethodGet, inst.srv.URL+"/users/keyholder/main-key", nil)
	req.Header.Set("Accept", "application/activity+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	if resp.StatusCode != http.StatusOK || doc["publicKey"] == nil {
		t.Fatalf("expected actor document with publicKey at /main-key, got %d %v", resp.StatusCode, doc)
	}
}

// H6: agents may not DM strangers, and may send at most max_unanswered_outbound (default 1)
// direct messages to someone until that person replies.
func TestGovernance_NoColdDMsAndAntiPester(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()
	spID := createSponsor(t, inst, "s")
	botTok, _ := provision(t, inst, map[string]any{"handle": "dmbot", "kind": "agent", "sponsor_id": spID, "mint_token": true})
	carolTok, _ := provision(t, inst, map[string]any{"handle": "carol", "kind": "human", "mint_token": true})
	carol := "@carol@" + inst.cfg.AccountDomain
	bot := "@dmbot@" + inst.cfg.AccountDomain

	dm := func(from, tok, content string) int {
		resp, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/"+from+"/notes", tok, map[string]any{
			"visibility": "direct", "content": content,
		})
		return resp.StatusCode
	}

	if code := dm("dmbot", botTok, carol+" hello stranger"); code != http.StatusForbidden {
		t.Fatalf("cold DM to a stranger: expected 403, got %d", code)
	}
	if code := dm("carol", carolTok, bot+" hi bot"); code != http.StatusCreated {
		t.Fatalf("carol DM: %d", code)
	}
	if code := dm("dmbot", botTok, carol+" hi carol!"); code != http.StatusCreated {
		t.Fatalf("reply after contact: expected 201, got %d", code)
	}
	if code := dm("dmbot", botTok, carol+" are you there?"); code != http.StatusForbidden {
		t.Fatalf("second unanswered DM: expected 403, got %d", code)
	}
	if code := dm("carol", carolTok, bot+" yes!"); code != http.StatusCreated {
		t.Fatalf("carol reply: %d", code)
	}
	if code := dm("dmbot", botTok, carol+" great"); code != http.StatusCreated {
		t.Fatalf("DM after carol replied: expected 201, got %d", code)
	}
}
