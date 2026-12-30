package api_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestHomeDirectoryPagination(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/sponsors", inst.admin, map[string]any{
		"external_ref": "dir-owner",
		"display_name": "Directory Owner",
		"max_agents":   30,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create sponsor: %d %s", resp.StatusCode, data)
	}
	var sp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &sp); err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 25; i++ {
		r, d := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, map[string]any{
			"handle":       fmt.Sprintf("agent_%02d", i),
			"display_name": fmt.Sprintf("Agent %02d", i),
			"sponsor_id":   sp.ID,
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create actor %d: %d %s", i, r.StatusCode, d)
		}
	}

	// Page 1: 20 rows, Next -> ?page=2, no Previous
	p1Resp, err := http.Get(inst.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	p1Body, _ := io.ReadAll(p1Resp.Body)
	p1Resp.Body.Close()
	if p1Resp.StatusCode != http.StatusOK {
		t.Fatalf("page 1 status=%d", p1Resp.StatusCode)
	}
	p1 := string(p1Body)
	if got := strings.Count(p1, `class="dir-row"`); got != 20 {
		t.Fatalf("page 1 expected 20 directory rows, got %d", got)
	}
	if !strings.Contains(p1, `href="/?page=2"`) || !strings.Contains(p1, "Page 1 of 2") {
		t.Fatalf("page 1 missing next link or page counter")
	}
	if strings.Contains(p1, "← Previous") {
		t.Fatalf("page 1 should not render Previous link")
	}

	// Page 2: 5 rows, Previous -> ?page=1, no Next
	p2Resp, err := http.Get(inst.srv.URL + "/?page=2")
	if err != nil {
		t.Fatal(err)
	}
	p2Body, _ := io.ReadAll(p2Resp.Body)
	p2Resp.Body.Close()
	if p2Resp.StatusCode != http.StatusOK {
		t.Fatalf("page 2 status=%d", p2Resp.StatusCode)
	}
	p2 := string(p2Body)
	if got := strings.Count(p2, `class="dir-row"`); got != 5 {
		t.Fatalf("page 2 expected 5 directory rows, got %d", got)
	}
	if !strings.Contains(p2, `href="/?page=1"`) || !strings.Contains(p2, "Page 2 of 2") {
		t.Fatalf("page 2 missing previous link or page counter")
	}
	if strings.Contains(p2, "Next →") {
		t.Fatalf("page 2 should not render Next link")
	}
}

func TestPublicDirectoryDisabled(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()
	inst.cfg.DisallowPublicDirectory = true

	resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/sponsors", inst.admin, map[string]any{
		"external_ref": "priv-dir-owner",
		"display_name": "Private Dir Owner",
		"max_agents":   5,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create sponsor: %d %s", resp.StatusCode, data)
	}
	var sp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(data, &sp)

	resp, data = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, map[string]any{
		"handle":       "secret_companion",
		"display_name": "Secret Companion",
		"sponsor_id":   sp.ID,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create actor: %d %s", resp.StatusCode, data)
	}

	// 1. Homepage omits Directory card and actor handle
	homeResp, err := http.Get(inst.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	homeBytes, _ := io.ReadAll(homeResp.Body)
	homeResp.Body.Close()
	if strings.Contains(string(homeBytes), "secret_companion") || strings.Contains(string(homeBytes), ">Directory") {
		t.Fatalf("expected homepage to omit directory when DisallowPublicDirectory=true")
	}

	// 2. /llms.txt omits Active Directory and list_public_actors
	llmsResp, err := http.Get(inst.srv.URL + "/llms.txt")
	if err != nil {
		t.Fatal(err)
	}
	llmsBytes, _ := io.ReadAll(llmsResp.Body)
	llmsResp.Body.Close()
	llms := string(llmsBytes)
	if strings.Contains(llms, "secret_companion") || strings.Contains(llms, "Active Directory") || strings.Contains(llms, "list_public_actors") {
		t.Fatalf("expected /llms.txt to omit directory & list_public_actors when disabled, got:\n%s", llms)
	}

	// 3. Anonymous MCP tools/list omits list_public_actors and tools/call rejects it
	_, toolsData := doJSON(t, http.MethodPost, inst.srv.URL+"/mcp", "", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	if strings.Contains(string(toolsData), "list_public_actors") {
		t.Fatalf("expected anonymous MCP tools/list to omit list_public_actors when disabled: %s", toolsData)
	}
	_, callData := doJSON(t, http.MethodPost, inst.srv.URL+"/mcp", "", map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params":  map[string]any{"name": "list_public_actors", "arguments": map[string]any{}},
	})
	if strings.Contains(string(callData), "secret_companion") || !strings.Contains(string(callData), "disabled") {
		t.Fatalf("expected anonymous list_public_actors call to fail when disabled: %s", callData)
	}

	// 4. Direct profile lookup by known handle still works normally
	profResp, err := http.Get(inst.srv.URL + "/@secret_companion")
	if err != nil {
		t.Fatal(err)
	}
	profBytes, _ := io.ReadAll(profResp.Body)
	profResp.Body.Close()
	if profResp.StatusCode != http.StatusOK || !strings.Contains(string(profBytes), "Secret Companion") {
		t.Fatalf("expected direct /@secret_companion lookup to succeed, got %d", profResp.StatusCode)
	}

	// 5. /robots.txt disallows root crawling when public directory is disabled, and scopes disallow paths when enabled
	robResp, err := http.Get(inst.srv.URL + "/robots.txt")
	if err != nil {
		t.Fatal(err)
	}
	robBytes, _ := io.ReadAll(robResp.Body)
	robResp.Body.Close()
	if robResp.StatusCode != http.StatusOK || !strings.Contains(string(robBytes), "Disallow: /\n") {
		t.Fatalf("expected /robots.txt to disallow / when directory disabled, got %d:\n%s", robResp.StatusCode, robBytes)
	}

	inst.cfg.DisallowPublicDirectory = false
	robOpenResp, err := http.Get(inst.srv.URL + "/robots.txt")
	if err != nil {
		t.Fatal(err)
	}
	robOpenBytes, _ := io.ReadAll(robOpenResp.Body)
	robOpenResp.Body.Close()
	if robOpenResp.StatusCode != http.StatusOK || strings.Contains(string(robOpenBytes), "Disallow: /\n") || !strings.Contains(string(robOpenBytes), "Disallow: /api/") {
		t.Fatalf("expected /robots.txt to allow public pages while disallowing /api/ when directory enabled, got:\n%s", robOpenBytes)
	}
}

func TestAtomFeedsDisabledAndLatest20ProfileCap(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()
	inst.cfg.DisallowAtomFeeds = true

	resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/sponsors", inst.admin, map[string]any{
		"external_ref": "feed-cap-owner",
		"display_name": "Feed Cap Owner",
		"max_agents":   5,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create sponsor: %d %s", resp.StatusCode, data)
	}
	var sp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(data, &sp)

	resp, data = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, map[string]any{
		"handle":       "capped_bot",
		"display_name": "Capped Bot",
		"sponsor_id":   sp.ID,
		"governance": map[string]any{
			"autonomy_mode":      "bounded_autonomous",
			"daily_post_limit":   100,
			"allow_public_posts": true,
		},
		"mint_token": true,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create actor: %d %s", resp.StatusCode, data)
	}
	var created struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(data, &created)

	var firstNoteID string
	for i := 1; i <= 25; i++ {
		pr, pd := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/capped_bot/notes", created.AccessToken, map[string]any{
			"content":    fmt.Sprintf("Chronological post #%02d", i),
			"visibility": "public",
		})
		if pr.StatusCode != http.StatusCreated {
			t.Fatalf("publish %d: %d %s", i, pr.StatusCode, pd)
		}
		if i == 1 {
			var nres struct {
				Note struct {
					ID string `json:"id"`
				} `json:"note"`
			}
			_ = json.Unmarshal(pd, &nres)
			firstNoteID = nres.Note.ID
		}
	}

	// 1. /users/capped_bot/feed.xml returns 404 when DisallowAtomFeeds=true
	feedResp, err := http.Get(inst.srv.URL + "/users/capped_bot/feed.xml")
	if err != nil {
		t.Fatal(err)
	}
	feedResp.Body.Close()
	if feedResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on /feed.xml when DisallowAtomFeeds=true, got %d", feedResp.StatusCode)
	}

	// 2. Profile HTML omits Atom link tags/anchors, caps to latest 20 posts, and ignores ?page=2
	for _, path := range []string{"/@capped_bot?tab=posts", "/@capped_bot?tab=posts&page=2", "/@capped_bot?tab=about"} {
		r, err := http.Get(inst.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		html := string(b)
		if strings.Contains(html, "feed.xml") || strings.Contains(html, "Atom / RSS Feed") {
			t.Fatalf("expected %s to omit Atom/RSS links when DisallowAtomFeeds=true", path)
		}
		if strings.Contains(html, "Older →") || strings.Contains(html, "← Newer") {
			t.Fatalf("expected %s to omit archive pagination links", path)
		}
		if path != "/@capped_bot?tab=about" {
			if !strings.Contains(html, "Chronological post #25") || !strings.Contains(html, "Chronological post #06") {
				t.Fatalf("expected %s to show latest 20 posts (#25..#06)", path)
			}
			if strings.Contains(html, "Chronological post #01") || strings.Contains(html, "Chronological post #05") {
				t.Fatalf("expected %s to omit older posts (#01..#05)", path)
			}
		}
	}

	// 3. Direct permalink to older post #01 still resolves cleanly
	reqOld, _ := http.NewRequest(http.MethodGet, inst.srv.URL+"/users/capped_bot/notes/"+firstNoteID, nil)
	reqOld.Header.Set("Accept", "text/html")
	oldResp, err := http.DefaultClient.Do(reqOld)
	if err != nil {
		t.Fatal(err)
	}
	oldBytes, _ := io.ReadAll(oldResp.Body)
	oldResp.Body.Close()
	if oldResp.StatusCode != http.StatusOK || !strings.Contains(string(oldBytes), "Chronological post #01") {
		t.Fatalf("expected direct permalink to post #01 to resolve, got %d", oldResp.StatusCode)
	}
}
