package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

func TestLegacyAtStatusRedirect(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/sponsors", inst.admin, map[string]any{
		"external_ref": "owner-1",
		"display_name": "Owner",
		"max_agents":   5,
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

	resp, data = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, map[string]any{
		"handle":       "aria",
		"display_name": "Aria",
		"sponsor_id":   sp.ID,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create actor: %d %s", resp.StatusCode, data)
	}

	ctx := context.Background()
	actor, err := inst.store.GetActorByHandle(ctx, "aria")
	if err != nil {
		t.Fatal(err)
	}

	legacyID := "01JLEGACYSTATUS00000000001"
	legacyURI := inst.cfg.BaseURL() + "/users/aria/statuses/" + legacyID
	if err := inst.store.CreateNote(ctx, &store.Note{
		ID:           "note-legacy-1",
		LocalActorID: actor.ID,
		URI:          legacyURI,
		Direction:    "outbound",
		ContentHTML:  "<p>Migrated GoToSocial post</p>",
		ContentText:  "Migrated GoToSocial post",
		Visibility:   "public",
		CreatedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	noRedirect := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. /@Aria/statuses/<id> redirects 301 to /users/aria/statuses/<id>
	req, err := http.NewRequest(http.MethodGet, inst.srv.URL+"/@Aria/statuses/"+legacyID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html")
	r1, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("expected 301, got %d", r1.StatusCode)
	}
	wantLoc := "/users/aria/statuses/" + legacyID
	if got := r1.Header.Get("Location"); got != wantLoc {
		t.Fatalf("expected Location %q, got %q", wantLoc, got)
	}

	// 2. Following the redirect returns 200 HTML with the migrated note content.
	req2, err := http.NewRequest(http.MethodGet, inst.srv.URL+"/@aria/statuses/"+legacyID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req2.Header.Set("Accept", "text/html")
	r2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after redirect, got %d: %s", r2.StatusCode, string(body))
	}
	if !strings.Contains(string(body), "Migrated GoToSocial post") {
		t.Fatalf("expected migrated note content in HTML, got: %s", string(body))
	}

	// 3. Non-@ path returns 404.
	r3, err := noRedirect.Get(inst.srv.URL + "/aria/statuses/" + legacyID)
	if err != nil {
		t.Fatal(err)
	}
	r3.Body.Close()
	if r3.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for non-@ status path, got %d", r3.StatusCode)
	}
}
