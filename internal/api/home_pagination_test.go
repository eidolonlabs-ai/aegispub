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
