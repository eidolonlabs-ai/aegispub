package api_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestSponsorAuditTrailAndClosedFlags(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	// 1. Provision sponsor + agent via admin API key
	resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/sponsors", inst.admin, map[string]any{
		"external_ref": "eidolon:user-1",
		"display_name": "Sponsor One",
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

	// 2. Submit a public web report against @aria (anonymous principal = nil)
	form := url.Values{}
	form.Set("reporter", "@tester@mastodon.social")
	form.Set("reason", "Test escalation for audit trail verification")
	rRep, err := http.Post(inst.srv.URL+"/report/aria", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	rRep.Body.Close()
	if rRep.StatusCode != http.StatusOK {
		t.Fatalf("report submit status=%d", rRep.StatusCode)
	}

	// 3. Dashboard shows 1 open flag, 0 closed flags, and web.report_submitted in recent_audit_events
	resp, data = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/sponsors/"+sp.ID+"/dashboard", inst.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard 1: %d %s", resp.StatusCode, data)
	}
	var dash1 struct {
		OpenFlags         []struct{ ID, Status string } `json:"open_flags"`
		ClosedFlags       []struct{ ID, Status string } `json:"closed_flags"`
		RecentAuditEvents []struct{ Action string }     `json:"recent_audit_events"`
	}
	if err := json.Unmarshal(data, &dash1); err != nil {
		t.Fatal(err)
	}
	if len(dash1.OpenFlags) != 1 || len(dash1.ClosedFlags) != 0 {
		t.Fatalf("expected 1 open / 0 closed flags, got %d / %d", len(dash1.OpenFlags), len(dash1.ClosedFlags))
	}
	flagID := dash1.OpenFlags[0].ID

	// 4. Resolve flag + pause agent + update governance via admin API key (simulating eidolon-social proxy)
	resp, data = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/flags/"+flagID+"/resolve", inst.admin, map[string]any{
		"status": "resolved",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resolve flag: %d %s", resp.StatusCode, data)
	}
	resp, data = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/aria/pause", inst.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pause actor: %d %s", resp.StatusCode, data)
	}
	resp, data = doJSON(t, http.MethodPatch, inst.srv.URL+"/api/v1/actors/aria/governance", inst.admin, map[string]any{
		"daily_post_limit": 25,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update governance: %d %s", resp.StatusCode, data)
	}

	// 5. Dashboard now shows 0 open flags, 1 closed flag (status=resolved), and all 4 audit actions!
	resp, data = doJSON(t, http.MethodGet, inst.srv.URL+"/api/v1/sponsors/"+sp.ID+"/dashboard", inst.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard 2: %d %s", resp.StatusCode, data)
	}
	var dash2 struct {
		OpenFlags         []struct{ ID, Status string } `json:"open_flags"`
		ClosedFlags       []struct{ ID, Status string } `json:"closed_flags"`
		RecentAuditEvents []struct{ Action string }     `json:"recent_audit_events"`
	}
	if err := json.Unmarshal(data, &dash2); err != nil {
		t.Fatal(err)
	}
	if len(dash2.OpenFlags) != 0 || len(dash2.ClosedFlags) != 1 || dash2.ClosedFlags[0].Status != "resolved" {
		t.Fatalf("expected 0 open / 1 resolved closed flag, got open=%d closed=%+v", len(dash2.OpenFlags), dash2.ClosedFlags)
	}
	seen := map[string]bool{}
	for _, ev := range dash2.RecentAuditEvents {
		seen[ev.Action] = true
	}
	for _, want := range []string{"web.report_submitted", "flag.resolved", "actor.pause", "actor.update_governance"} {
		if !seen[want] {
			t.Fatalf("expected audit action %q in sponsor dashboard, got %+v", want, seen)
		}
	}
}
