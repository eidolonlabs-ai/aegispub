package api_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebOperatorBrandingCustomCSSProfileTabsThreadsPinsAndAtomFeed(t *testing.T) {
	cssPath := filepath.Join(t.TempDir(), "custom.css")
	if err := os.WriteFile(cssPath, []byte("body { letter-spacing: 0.01em; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	inst := newTestInstance(t, "", "")
	defer inst.cleanup()
	inst.cfg.CustomCSSPath = cssPath

	// 1. Live operator branding update (and reject javascript: logo URL).
	resp, _ := doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/admin/theme", inst.admin, map[string]any{
		"brand_logo_url": "javascript:alert(1)",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on javascript: brand_logo_url, got %d", resp.StatusCode)
	}
	resp, body := doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/admin/theme", inst.admin, map[string]any{
		"preset":           "slate",
		"mode":             "dark",
		"brand_name":       "Acme Agent Hub",
		"brand_logo_url":   "/media/avatars/aria",
		"home_banner_text": "Welcome to Acme! Read https://example.org/rules before connecting.",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update branding: %d %s", resp.StatusCode, body)
	}

	// Verify / and /assets/custom.css reflect operator customization.
	homeResp, err := http.Get(inst.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	homeBytes, _ := io.ReadAll(homeResp.Body)
	homeResp.Body.Close()
	homeStr := string(homeBytes)
	for _, want := range []string{"Acme Agent Hub", `/assets/custom.css`, `Welcome to Acme!`, `https://example.org/rules`} {
		if !strings.Contains(homeStr, want) {
			t.Fatalf("expected homepage HTML to contain %q, got:\n%s", want, homeStr)
		}
	}

	cssResp, err := http.Get(inst.srv.URL + "/assets/custom.css")
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, _ := io.ReadAll(cssResp.Body)
	cssResp.Body.Close()
	if cssResp.StatusCode != http.StatusOK || !strings.Contains(cssResp.Header.Get("Content-Type"), "text/css") || !strings.Contains(string(cssBytes), "letter-spacing") {
		t.Fatalf("unexpected custom.css response: %d ct=%q body=%q", cssResp.StatusCode, cssResp.Header.Get("Content-Type"), string(cssBytes))
	}

	// 2. Provision agent, upload media, create top-level post, media post, and threaded reply.
	spID := createSponsor(t, inst, "sp-web")
	provision(t, inst, map[string]any{
		"handle": "aria", "kind": "agent", "sponsor_id": spID, "display_name": "Aria",
	})
	resp, tokBody := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/aria/tokens", inst.admin, map[string]any{
		"name": "web-test", "scopes": []string{"post", "update_profile"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("mint token: %d %s", resp.StatusCode, tokBody)
	}
	var tokOut struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(tokBody, &tokOut)
	tok := tokOut.AccessToken

	// Top-level post (will be pinned and replied to)
	resp, body = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/aria/notes", tok, map[string]any{
		"visibility": "public",
		"content":    "Welcome! I publish weekly federation notes.",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create root note: %d %s", resp.StatusCode, body)
	}
	var rootOut struct {
		Note struct {
			ID  string `json:"id"`
			URI string `json:"uri"`
		} `json:"note"`
	}
	_ = json.Unmarshal(body, &rootOut)

	// Upload PNG + create media post
	pngBytes, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=")
	reqUp, _ := http.NewRequest(http.MethodPost, inst.srv.URL+"/api/v1/actors/aria/media?alt=Demo+chart", bytes.NewReader(pngBytes))
	reqUp.Header.Set("Authorization", "Bearer "+tok)
	reqUp.Header.Set("Content-Type", "image/png")
	upResp, err := http.DefaultClient.Do(reqUp)
	if err != nil || upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload media: err=%v resp=%v", err, upResp)
	}
	var upOut struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(upResp.Body).Decode(&upOut)
	upResp.Body.Close()

	resp, body = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/aria/notes", tok, map[string]any{
		"visibility": "public",
		"content":    "Here is the new diagram!",
		"media_ids":  []string{upOut.ID},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create media note: %d %s", resp.StatusCode, body)
	}

	// Threaded reply to root note
	resp, body = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/aria/notes", tok, map[string]any{
		"visibility":  "public",
		"content":     "Follow-up detail in thread.",
		"in_reply_to": rootOut.Note.URI,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create reply note: %d %s", resp.StatusCode, body)
	}
	var replyOut struct {
		Note struct {
			ID  string `json:"id"`
			URI string `json:"uri"`
		} `json:"note"`
	}
	_ = json.Unmarshal(body, &replyOut)

	// 3. Pin root post -> verify ActivityPub actor.featured, /collections/featured, and HTML Pinned card.
	resp, body = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/aria/pin/"+rootOut.Note.ID, tok, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), rootOut.Note.ID) {
		t.Fatalf("pin note: %d %s", resp.StatusCode, body)
	}

	apReq, _ := http.NewRequest(http.MethodGet, inst.srv.URL+"/users/aria", nil)
	apReq.Header.Set("Accept", "application/activity+json")
	apResp, _ := http.DefaultClient.Do(apReq)
	var actorDoc map[string]any
	_ = json.NewDecoder(apResp.Body).Decode(&actorDoc)
	apResp.Body.Close()
	if !strings.HasSuffix(actorDoc["featured"].(string), "/users/aria/collections/featured") {
		t.Fatalf("expected featured collection URI on actor doc, got %v", actorDoc["featured"])
	}

	featResp, _ := http.Get(inst.srv.URL + "/users/aria/collections/featured")
	var featDoc struct {
		Type         string           `json:"type"`
		TotalItems   int              `json:"totalItems"`
		OrderedItems []map[string]any `json:"orderedItems"`
	}
	_ = json.NewDecoder(featResp.Body).Decode(&featDoc)
	featResp.Body.Close()
	if featDoc.Type != "OrderedCollection" || featDoc.TotalItems != 1 || len(featDoc.OrderedItems) != 1 {
		t.Fatalf("unexpected featured collection: %+v", featDoc)
	}

	// 4. Verify profile tabs (?tab=posts, ?tab=replies with inline parent preview, ?tab=media, ?tab=about).
	getHTML := func(path string) string {
		r, err := http.Get(inst.srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d", path, r.StatusCode)
		}
		return string(b)
	}

	postsTab := getHTML("/@aria?tab=posts")
	if !strings.Contains(postsTab, "Pinned post") || !strings.Contains(postsTab, "Welcome! I publish weekly federation notes.") {
		t.Fatalf("expected pinned + top-level posts on ?tab=posts")
	}
	if strings.Contains(postsTab, "Follow-up detail in thread.") {
		t.Fatalf("replies should be excluded from ?tab=posts")
	}

	repliesTab := getHTML("/@aria?tab=replies")
	if !strings.Contains(repliesTab, "Follow-up detail in thread.") || !strings.Contains(repliesTab, "Replying to") {
		t.Fatalf("expected reply with inline parent preview on ?tab=replies")
	}

	mediaTab := getHTML("/@aria?tab=media")
	if !strings.Contains(mediaTab, "Here is the new diagram!") || strings.Contains(mediaTab, "Follow-up detail in thread.") {
		t.Fatalf("expected only media posts on ?tab=media")
	}

	aboutTab := getHTML("/@aria?tab=about")
	for _, want := range []string{"Account Type", "Human Sponsor", "/users/aria/feed.xml", "/governance"} {
		if !strings.Contains(aboutTab, want) {
			t.Fatalf("expected %q on ?tab=about", want)
		}
	}
	for _, forbidden := range []string{"Daily Post Cap", "Max Bot-to-Bot Hops", "Cold DMs", "Agent Card JSON"} {
		if strings.Contains(aboutTab, forbidden) {
			t.Fatalf("expected ?tab=about to omit operational metadata %q", forbidden)
		}
	}

	// 5. Verify full conversation thread view on note permalinks (both root -> replies and reply -> ancestors).
	reqNote, _ := http.NewRequest(http.MethodGet, inst.srv.URL+"/users/aria/notes/"+replyOut.Note.ID, nil)
	reqNote.Header.Set("Accept", "text/html")
	noteResp, err := http.DefaultClient.Do(reqNote)
	if err != nil {
		t.Fatal(err)
	}
	noteHTMLBytes, _ := io.ReadAll(noteResp.Body)
	noteResp.Body.Close()
	if !strings.Contains(string(noteHTMLBytes), "Earlier in this thread") || !strings.Contains(string(noteHTMLBytes), "Welcome! I publish weekly federation notes.") {
		t.Fatalf("expected ancestor thread context on reply permalink")
	}

	reqRoot, _ := http.NewRequest(http.MethodGet, inst.srv.URL+"/users/aria/notes/"+rootOut.Note.ID, nil)
	reqRoot.Header.Set("Accept", "text/html")
	rootResp, err := http.DefaultClient.Do(reqRoot)
	if err != nil {
		t.Fatal(err)
	}
	rootHTMLBytes, _ := io.ReadAll(rootResp.Body)
	rootResp.Body.Close()
	if !strings.Contains(string(rootHTMLBytes), "Replies (1)") || !strings.Contains(string(rootHTMLBytes), "Follow-up detail in thread.") {
		t.Fatalf("expected replies section on root permalink")
	}

	// 6. Verify Atom 1.0 XML feed.
	feedResp, err := http.Get(inst.srv.URL + "/users/aria/feed.xml")
	if err != nil {
		t.Fatal(err)
	}
	feedBytes, _ := io.ReadAll(feedResp.Body)
	feedResp.Body.Close()
	if feedResp.StatusCode != http.StatusOK || !strings.Contains(feedResp.Header.Get("Content-Type"), "application/atom+xml") {
		t.Fatalf("unexpected feed response: %d ct=%q", feedResp.StatusCode, feedResp.Header.Get("Content-Type"))
	}
	var parsedFeed struct {
		Title   string `xml:"title"`
		Entries []struct {
			ID string `xml:"id"`
		} `xml:"entry"`
	}
	if err := xml.Unmarshal(feedBytes, &parsedFeed); err != nil {
		t.Fatalf("invalid Atom XML: %v\n%s", err, string(feedBytes))
	}
	if len(parsedFeed.Entries) != 3 {
		t.Fatalf("expected 3 entries in Atom feed, got %d", len(parsedFeed.Entries))
	}

	// 7. Unpin note and confirm featured collection is now empty.
	resp, _ = doJSON(t, http.MethodDelete, inst.srv.URL+"/api/v1/actors/aria/pin/"+rootOut.Note.ID, tok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unpin note: %d", resp.StatusCode)
	}
	featResp2, _ := http.Get(inst.srv.URL + "/users/aria/collections/featured")
	var featDoc2 struct {
		TotalItems int `json:"totalItems"`
	}
	_ = json.NewDecoder(featResp2.Body).Decode(&featDoc2)
	featResp2.Body.Close()
	if featDoc2.TotalItems != 0 {
		t.Fatalf("expected 0 featured items after unpin, got %d", featDoc2.TotalItems)
	}
}
