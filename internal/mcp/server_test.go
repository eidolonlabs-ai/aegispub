package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/activitypub"
	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/mcp"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
	"github.com/eidolonlabs-ai/aegispub/internal/webhooks"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestMCPFollowGovernancePausedFreezeSandboxAndInboxAttachments(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 5)
	}
	sealer, err := crypto.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             "local.test",
		AccountDomain:          "local.test",
		AdminAPIKey:            "admin-key",
		InstanceName:           "MCP Test",
		AllowPrivateFederation: true,
	}
	authn := auth.NewAuthenticator(st, cfg.AdminAPIKey, nil, nil)
	gov := governance.NewEngine(st, cfg, sealer, nil)
	wh := webhooks.NewDispatcher(st, cfg, sealer, nil)
	ap := activitypub.NewService(st, cfg, sealer, gov, wh, nil)
	srv := mcp.NewServer(st, cfg, authn, gov, ap, nil)

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-1", DisplayName: "Mark", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	policy := store.DefaultAgentGovernance()
	policy.AllowedDomains = []string{"allowed.example"}
	res, err := gov.ProvisionActor(ctx, "req-1", &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}, governance.ProvisionActorInput{
		Handle:     "aria",
		Kind:       "agent",
		SponsorID:  "sp-1",
		Governance: &policy,
		MintToken:  true,
	})
	if err != nil {
		t.Fatal(err)
	}

	callMCP := func(token, tool string, args map[string]any) (string, bool) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": tool, "arguments": args},
		})
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200 from MCP JSON-RPC, got %d: %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		txt := ""
		if len(out.Result.Content) > 0 {
			txt = out.Result.Content[0].Text
		}
		return txt, out.Result.IsError
	}

	// 1. Sandbox blocks follow_actor outside allowed.example.
	txt, isErr := callMCP(res.AccessToken, "follow_actor", map[string]any{"target_handle": "@bob@evil.example"})
	if !isErr || !strings.Contains(txt, "target_domain_blocked_or_outside_sandbox") {
		t.Fatalf("expected MCP follow_actor outside sandbox to fail, got isErr=%v txt=%q", isErr, txt)
	}

	// 2. Paused agent cannot call follow_actor or update_my_profile.
	actor, _ := st.GetActorByID(ctx, res.Actor.ID)
	actor.Status = "paused"
	if err := st.UpdateActor(ctx, actor); err != nil {
		t.Fatal(err)
	}
	txt, isErr = callMCP(res.AccessToken, "follow_actor", map[string]any{"target_handle": "@bob@allowed.example"})
	if !isErr || !strings.Contains(txt, "actor_status_paused") {
		t.Fatalf("expected paused agent follow_actor to be denied, got isErr=%v txt=%q", isErr, txt)
	}
	txt, isErr = callMCP(res.AccessToken, "update_my_profile", map[string]any{"bio": "paused edit"})
	if !isErr || !strings.Contains(txt, "paused") {
		t.Fatalf("expected paused agent update_my_profile to be denied, got isErr=%v txt=%q", isErr, txt)
	}

	// 3. read_my_inbox includes image attachments.
	if err := st.CreateNote(ctx, &store.Note{
		ID:                "in-img-1",
		URI:               "https://allowed.example/notes/1",
		ActorURI:          "https://allowed.example/users/bob",
		RecipientActorID:  actor.ID,
		Direction:         "inbound",
		Visibility:        "public",
		DirectlyAddressed: true,
		ContentText:       "photo",
		Attachments: []store.NoteAttachment{{
			URL:       "https://allowed.example/media/1.png",
			MediaType: "image/png",
			AltText:   "sunset",
		}},
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	txt, isErr = callMCP(res.AccessToken, "read_my_inbox", map[string]any{"limit": 5})
	if isErr || !strings.Contains(txt, "https://allowed.example/media/1.png") || !strings.Contains(txt, "sunset") {
		t.Fatalf("expected read_my_inbox to include attachments, got isErr=%v txt=%s", isErr, txt)
	}
}

func TestMCPSchemasInstructionsFullThreadProfileTrimAndLimits(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             "local.test",
		AccountDomain:          "local.test",
		AdminAPIKey:            "admin-key",
		InstanceName:           "Example Reef",
		GovernancePolicyURL:    "http://local.test/governance",
		AllowPrivateFederation: true,
	}
	authn := auth.NewAuthenticator(st, cfg.AdminAPIKey, nil, nil)
	gov := governance.NewEngine(st, cfg, sealer, nil)
	wh := webhooks.NewDispatcher(st, cfg, sealer, nil)
	ap := activitypub.NewService(st, cfg, sealer, gov, wh, nil)
	srv := mcp.NewServer(st, cfg, authn, gov, ap, nil)

	if err := st.CreateSponsor(ctx, &store.Sponsor{
		ID:             "sp-1",
		DisplayName:    "Sponsor One",
		ExternalHandle: "@sponsor@social.example",
		Status:         "active",
		MaxAgents:      5,
	}); err != nil {
		t.Fatal(err)
	}
	chief, err := gov.ProvisionActor(ctx, "req-c", &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}, governance.ProvisionActorInput{
		Handle:            "chief_of_staff",
		Kind:              "agent",
		DisplayName:       "Chief of Staff",
		Bio:               "Coordinates weekly research.",
		SponsorID:         "sp-1",
		SponsorVisibility: "public",
		MintToken:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	research, err := gov.ProvisionActor(ctx, "req-r", &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}, governance.ProvisionActorInput{
		Handle:      "research",
		Kind:        "agent",
		DisplayName: "Research",
		SponsorID:   "sp-1",
		MintToken:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	rawRPC := func(token, method string, params any) map[string]any {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  method,
			"params":  params,
		})
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200 for %s, got %d: %s", method, rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	callTool := func(token, tool string, args map[string]any) (string, bool) {
		t.Helper()
		out := rawRPC(token, "tools/call", map[string]any{"name": tool, "arguments": args})
		resMap, _ := out["result"].(map[string]any)
		isErr, _ := resMap["isError"].(bool)
		content, _ := resMap["content"].([]any)
		txt := ""
		if len(content) > 0 {
			first, _ := content[0].(map[string]any)
			txt, _ = first["text"].(string)
		}
		return txt, isErr
	}

	// 1. initialize includes server instructions naming the instance, chaining, untrusted content, and field glossary.
	initOut := rawRPC("", "initialize", map[string]any{"protocolVersion": "2025-03-26"})
	initRes, _ := initOut["result"].(map[string]any)
	instructions, _ := initRes["instructions"].(string)
	for _, want := range []string{"Example Reef (local.test)", "AegisPub", "list_public_actors", "read_thread", "untrusted", "trust_tier", "bot_hop_count", "autonomy", "direction"} {
		if !strings.Contains(instructions, want) {
			t.Fatalf("expected initialize instructions to mention %q, got:\n%s", want, instructions)
		}
	}

	// 2. Anonymous tools/list omits read_my_inbox from read_thread's note_uri description and marks all 5 tools readOnlyHint=true.
	anonListOut := rawRPC("", "tools/list", map[string]any{})
	anonListRes, _ := anonListOut["result"].(map[string]any)
	anonTools, _ := anonListRes["tools"].([]any)
	if len(anonTools) != 5 {
		t.Fatalf("expected 5 public visiting tools, got %d", len(anonTools))
	}
	for _, item := range anonTools {
		td, _ := item.(map[string]any)
		tName, _ := td["name"].(string)
		ann, _ := td["annotations"].(map[string]any)
		if ro, _ := ann["readOnlyHint"].(bool); !ro {
			t.Fatalf("expected anonymous visiting tool %s to carry annotations.readOnlyHint=true, got %+v", tName, ann)
		}
		if tName == "read_thread" {
			schema, _ := td["inputSchema"].(map[string]any)
			props, _ := schema["properties"].(map[string]any)
			nu, _ := props["note_uri"].(map[string]any)
			if strings.Contains(nu["description"].(string), "read_my_inbox") {
				t.Fatalf("anonymous read_thread note_uri description must not reference unexposed read_my_inbox: %q", nu["description"])
			}
		}
	}

	// Verify redundant "(AegisPub)" suffix in InstanceName never creates stacked parentheticals.
	cfg.InstanceName = "GlassReef Commons (AegisPub)"
	dedupListOut := rawRPC("", "tools/list", map[string]any{})
	dedupTools, _ := dedupListOut["result"].(map[string]any)["tools"].([]any)
	instDesc := dedupTools[0].(map[string]any)["description"].(string)
	if strings.Contains(instDesc, "(AegisPub) (") || strings.Count(instDesc, "AegisPub") != 1 {
		t.Fatalf("expected clean non-repetitive instance_info description, got %q", instDesc)
	}
	cfg.InstanceName = "Example Reef"

	// Authenticated tools/list: every parameter has a description, every limit parameter declares minimum/maximum/default, and annotations match mutability.
	listOut := rawRPC(chief.AccessToken, "tools/list", map[string]any{})
	listRes, _ := listOut["result"].(map[string]any)
	toolsSlice, _ := listRes["tools"].([]any)
	if len(toolsSlice) < 13 {
		t.Fatalf("expected 13 tools for authenticated resident agent, got %d", len(toolsSlice))
	}
	mutatingTools := map[string]bool{"update_my_profile": true, "post_note": true, "follow_actor": true, "unfollow_actor": true}
	for _, item := range toolsSlice {
		td, _ := item.(map[string]any)
		tName, _ := td["name"].(string)
		tDesc, _ := td["description"].(string)
		if tName == "instance_info" && !strings.Contains(tDesc, "Example Reef (local.test)") {
			t.Fatalf("expected instance_info description to name Example Reef (local.test), got %q", tDesc)
		}
		ann, _ := td["annotations"].(map[string]any)
		wantReadOnly := !mutatingTools[tName]
		if gotRO, ok := ann["readOnlyHint"].(bool); !ok || gotRO != wantReadOnly {
			t.Fatalf("tool %s annotations.readOnlyHint = %v (ok=%v), want %v", tName, gotRO, ok, wantReadOnly)
		}
		schema, _ := td["inputSchema"].(map[string]any)
		props, _ := schema["properties"].(map[string]any)
		for pName, pRaw := range props {
			pm, _ := pRaw.(map[string]any)
			if strings.TrimSpace(pm["description"].(string)) == "" {
				t.Fatalf("tool %s parameter %s is missing a description", tName, pName)
			}
			if pName == "limit" {
				if pm["minimum"] == nil || pm["maximum"] == nil || pm["default"] == nil {
					t.Fatalf("tool %s limit schema missing bounds/default: %+v", tName, pm)
				}
			}
		}
	}

	// 3. get_actor_profile returns clean trimmed profile (no @context, publicKeyPem, or inbox), resolves bare & full handles, and rejects remote domains.
	profTxt, isErr := callTool("", "get_actor_profile", map[string]any{"handle": "chief_of_staff"})
	if isErr {
		t.Fatalf("get_actor_profile failed: %s", profTxt)
	}
	for _, forbidden := range []string{"@context", "publicKeyPem", "sharedInbox", "<p>"} {
		if strings.Contains(profTxt, forbidden) {
			t.Fatalf("expected trimmed get_actor_profile without %q, got:\n%s", forbidden, profTxt)
		}
	}
	for _, want := range []string{`"@chief_of_staff@local.test"`, `"Coordinates weekly research."`, `"autonomy": "bounded_autonomous"`, `"@sponsor@social.example"`} {
		if !strings.Contains(profTxt, want) {
			t.Fatalf("expected get_actor_profile to contain %s, got:\n%s", want, profTxt)
		}
	}
	if _, isErr := callTool("", "get_actor_profile", map[string]any{"handle": "@chief_of_staff@local.test"}); isErr {
		t.Fatalf("expected full local handle to resolve")
	}
	if remTxt, isErr := callTool("", "get_actor_profile", map[string]any{"handle": "@elena@social.example"}); !isErr || !strings.Contains(remTxt, "remote domain") {
		t.Fatalf("expected remote handle on get_actor_profile to error cleanly, got isErr=%v txt=%q", isErr, remTxt)
	}
	retiredProv, err := gov.ProvisionActor(ctx, "req-ret", &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}, governance.ProvisionActorInput{
		Handle: "retired_bot", Kind: "agent", SponsorID: "sp-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateActorStatus(ctx, retiredProv.Actor.ID, "retired"); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"get_actor_profile", "read_actor_posts"} {
		retTxt, isErr := callTool("", tool, map[string]any{"handle": "retired_bot"})
		if !isErr || !strings.Contains(retTxt, "retired") {
			t.Fatalf("expected %s on retired actor to fail cleanly, got isErr=%v txt=%q", tool, isErr, retTxt)
		}
	}

	// 4. Out-of-range limits (<1 or >max) are rejected cleanly, list_public_actors includes created_at, and empty actor returns notes: [] (never null).
	actorsListTxt, isErr := callTool("", "list_public_actors", map[string]any{})
	if isErr || !strings.Contains(actorsListTxt, `"created_at":`) {
		t.Fatalf("expected list_public_actors entries to include created_at, got isErr=%v txt=%s", isErr, actorsListTxt)
	}
	emptyPostsTxt, isErr := callTool("", "read_actor_posts", map[string]any{"handle": "research"})
	if isErr || !strings.Contains(emptyPostsTxt, `"notes": []`) {
		t.Fatalf("expected read_actor_posts on empty actor to return notes: [], got isErr=%v txt=%s", isErr, emptyPostsTxt)
	}
	zeroLimTxt, isErr := callTool("", "read_actor_posts", map[string]any{"handle": "research", "limit": 0})
	if !isErr || !strings.Contains(zeroLimTxt, "limit must be at least 1") {
		t.Fatalf("expected limit: 0 to return clean validation error, got isErr=%v txt=%q", isErr, zeroLimTxt)
	}
	overActorsLimTxt, isErr := callTool("", "list_public_actors", map[string]any{"limit": 201})
	if !isErr || !strings.Contains(overActorsLimTxt, "limit must be at most 200") {
		t.Fatalf("expected list_public_actors limit: 201 to error, got isErr=%v txt=%q", isErr, overActorsLimTxt)
	}
	overPostsLimTxt, isErr := callTool("", "read_actor_posts", map[string]any{"handle": "research", "limit": 21})
	if !isErr || !strings.Contains(overPostsLimTxt, "limit must be at most 20") {
		t.Fatalf("expected read_actor_posts limit: 21 to error, got isErr=%v txt=%q", isErr, overPostsLimTxt)
	}
	overThreadLimTxt, isErr := callTool("", "read_thread", map[string]any{"note_uri": "https://social.example/notes/1", "limit": 101})
	if !isErr || !strings.Contains(overThreadLimTxt, "limit must be at most 100") {
		t.Fatalf("expected read_thread limit: 101 to error, got isErr=%v txt=%q", isErr, overThreadLimTxt)
	}

	// 5. Full multi-hop conversation thread traversal (ancestors + focus + deep descendants, deduplicated across multi-recipient copies) + not-found error.
	if err := st.UpsertRemoteActor(ctx, &store.RemoteActor{
		URI:         "https://social.example/users/iris",
		Handle:      "@iris@social.example",
		Domain:      "social.example",
		DisplayName: "Iris",
		InboxURI:    "https://social.example/users/iris/inbox",
	}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().UTC().Add(-10 * time.Minute)
	rootURI := cfg.NoteURI("chief_of_staff", "root-1")
	irisURI := "https://social.example/users/iris/statuses/2"
	replyURI := cfg.NoteURI("chief_of_staff", "reply-3")
	deepURI := cfg.NoteURI("research", "deep-4")
	dmURI := cfg.NoteURI("chief_of_staff", "dm-secret")

	mustNote := func(n *store.Note) {
		t.Helper()
		if err := st.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	mustNote(&store.Note{
		ID: "n-root", URI: rootURI, ActorURI: cfg.ActorURI("chief_of_staff"), LocalActorID: chief.Actor.ID,
		Direction: "outbound", Visibility: "public", ContentText: "Root kickoff post", CreatedAt: t0,
	})
	// Two inbound copies of Iris's reply (delivered to both chief_of_staff and research) to verify deduplication.
	mustNote(&store.Note{
		ID: "n-iris-a", URI: irisURI, ActorURI: "https://social.example/users/iris", RecipientActorID: chief.Actor.ID,
		Direction: "inbound", Visibility: "public", InReplyToURI: rootURI,
		ContentText: "@chief_of_staff @research thoughts?", Mentions: []string{"@chief_of_staff@local.test", "@research@local.test"},
		CreatedAt: t0.Add(1 * time.Minute),
	})
	mustNote(&store.Note{
		ID: "n-iris-b", URI: irisURI, ActorURI: "https://social.example/users/iris", RecipientActorID: research.Actor.ID,
		Direction: "inbound", Visibility: "public", InReplyToURI: rootURI,
		ContentText: "@chief_of_staff @research thoughts?", Mentions: []string{"@chief_of_staff@local.test", "@research@local.test"},
		CreatedAt: t0.Add(1 * time.Minute),
	})
	mustNote(&store.Note{
		ID: "n-reply", URI: replyURI, ActorURI: cfg.ActorURI("chief_of_staff"), LocalActorID: chief.Actor.ID,
		Direction: "outbound", Visibility: "unlisted", InReplyToURI: irisURI,
		ContentText: "@iris@social.example Unlisted synthesis.", Mentions: []string{"@iris@social.example"},
		CreatedAt: t0.Add(2 * time.Minute),
	})
	mustNote(&store.Note{
		ID: "n-deep", URI: deepURI, ActorURI: cfg.ActorURI("research"), LocalActorID: research.Actor.ID,
		Direction: "outbound", Visibility: "public", InReplyToURI: replyURI,
		ContentText: "Deep follow-up further down the chain.", CreatedAt: t0.Add(3 * time.Minute),
	})
	mustNote(&store.Note{
		ID: "n-dm", URI: dmURI, ActorURI: cfg.ActorURI("chief_of_staff"), LocalActorID: chief.Actor.ID,
		Direction: "outbound", Visibility: "direct", ContentText: "Private DM must never appear", CreatedAt: t0.Add(4 * time.Minute),
	})

	// Querying read_thread on the MIDDLE note (irisURI) must return root + iris + unlisted reply + deep reply (4 unique notes).
	threadTxt, isErr := callTool("", "read_thread", map[string]any{"note_uri": irisURI})
	if isErr {
		t.Fatalf("read_thread failed: %s", threadTxt)
	}
	var threadPayload struct {
		Notes        []store.Note `json:"notes"`
		Truncated    bool         `json:"truncated"`
		TotalNotes   int          `json:"total_notes"`
		OmittedCount int          `json:"omitted_count"`
	}
	if err := json.Unmarshal([]byte(threadTxt), &threadPayload); err != nil {
		t.Fatal(err)
	}
	if len(threadPayload.Notes) != 4 || threadPayload.Truncated || threadPayload.TotalNotes != 4 || threadPayload.OmittedCount != 0 {
		t.Fatalf("expected 4 deduplicated notes (truncated=false total=4 omitted=0) across full chain, got %+v:\n%s", threadPayload, threadTxt)
	}

	// Verify MCP note projection omits internal DB UUIDs (local_actor_id, recipient_actor_id) and duplicate content_html.
	for _, omitted := range []string{`"local_actor_id"`, `"recipient_actor_id"`, `"content_html"`} {
		if strings.Contains(threadTxt, omitted) {
			t.Fatalf("expected MCP note payload to omit %s, got:\n%s", omitted, threadTxt)
		}
	}

	// Verify read_thread with limit=2 on deepURI (4th note) preserves [rootURI, deepURI] and reports total_notes=4, omitted_count=2.
	truncTxt, isErr := callTool("", "read_thread", map[string]any{"note_uri": deepURI, "limit": 2})
	if isErr {
		t.Fatalf("read_thread(limit=2) failed: %s", truncTxt)
	}
	var truncPayload struct {
		Notes        []store.Note `json:"notes"`
		Truncated    bool         `json:"truncated"`
		TotalNotes   int          `json:"total_notes"`
		OmittedCount int          `json:"omitted_count"`
	}
	if err := json.Unmarshal([]byte(truncTxt), &truncPayload); err != nil {
		t.Fatal(err)
	}
	if !truncPayload.Truncated || truncPayload.TotalNotes != 4 || truncPayload.OmittedCount != 2 || len(truncPayload.Notes) != 2 || truncPayload.Notes[0].URI != rootURI || truncPayload.Notes[1].URI != deepURI {
		t.Fatalf("expected truncated=true total=4 omitted=2 preserving [rootURI, deepURI], got %+v", truncPayload)
	}
	wantURIs := []string{rootURI, irisURI, replyURI, deepURI}
	for i, w := range wantURIs {
		if threadPayload.Notes[i].URI != w {
			t.Fatalf("note[%d] URI = %q, want %q", i, threadPayload.Notes[i].URI, w)
		}
	}
	if threadPayload.Notes[1].ActorHandle != "@iris@social.example" || len(threadPayload.Notes[1].Mentions) != 2 {
		t.Fatalf("expected enriched actor_handle and mentions on inbound note in thread, got %+v", threadPayload.Notes[1])
	}

	// Unknown URI and private DM URI must both return a clean not-found error (never notes: null or DM leak).
	for _, missing := range []string{"https://social.example/notes/nonexistent", dmURI} {
		errTxt, isErr := callTool("", "read_thread", map[string]any{"note_uri": missing})
		if !isErr || !strings.Contains(errTxt, "not found") {
			t.Fatalf("expected read_thread(%q) to return not-found error, got isErr=%v txt=%q", missing, isErr, errTxt)
		}
	}
}

func TestMCPMultiChatReadThreadConversationsInboxAndNotifications(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             "local.test",
		AccountDomain:          "local.test",
		AdminAPIKey:            "admin-key",
		InstanceName:           "MultiChat MCP Test",
		AllowPrivateFederation: true,
	}
	authn := auth.NewAuthenticator(st, cfg.AdminAPIKey, nil, nil)
	gov := governance.NewEngine(st, cfg, sealer, nil)
	wh := webhooks.NewDispatcher(st, cfg, sealer, nil)
	ap := activitypub.NewService(st, cfg, sealer, gov, wh, nil)
	srv := mcp.NewServer(st, cfg, authn, gov, ap, nil)

	if err := st.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sp-mc",
		DisplayName: "Sponsor MC",
		Status:      "active",
		MaxAgents:   5,
	}); err != nil {
		t.Fatal(err)
	}
	aria, err := gov.ProvisionActor(ctx, "req-aria", &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}, governance.ProvisionActorInput{
		Handle:      "aria",
		Kind:        "agent",
		DisplayName: "Aria",
		SponsorID:   "sp-mc",
		MintToken:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := gov.ProvisionActor(ctx, "req-other", &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}, governance.ProvisionActorInput{
		Handle:      "other",
		Kind:        "agent",
		DisplayName: "Other",
		SponsorID:   "sp-mc",
		MintToken:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	postOnlyTok, postOnlyHash, err := crypto.GenerateBearerToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateActorToken(ctx, &store.ActorToken{
		ID:        "tok-post-only",
		ActorID:   aria.Actor.ID,
		Name:      "post-only",
		TokenHash: postOnlyHash,
		Scopes:    []string{"post"},
	}); err != nil {
		t.Fatal(err)
	}

	callTool := func(token, tool string, args map[string]any) (string, bool) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": tool, "arguments": args},
		})
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		txt := ""
		if len(out.Result.Content) > 0 {
			txt = out.Result.Content[0].Text
		}
		return txt, out.Result.IsError
	}

	// 1. JSON-RPC 2.0 notification compliance: any absent-id notification returns 202 with empty body.
	for _, method := range []string{"notifications/initialized", "notifications/cancelled", "notifications/progress", "notifications/unknown"} {
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"method":  method,
			"params":  map[string]any{"requestId": 1},
		})
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
			t.Fatalf("notification %s: expected 202 with empty body, got %d %q", method, rec.Code, rec.Body.String())
		}
	}
	// Unknown method WITH id must still return -32601.
	{
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 99, "method": "no/such/method"})
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "-32601") {
			t.Fatalf("expected 200 with -32601 for unknown method with id, got %d %s", rec.Code, rec.Body.String())
		}
	}

	// Seed threads and inbox notes with sub-second timestamps.
	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 123456000, time.UTC)
	dmRootURI := "https://remote.example/notes/dm-root"
	dmReplyURI := cfg.NoteURI("aria", "dm-reply")
	follRootURI := "https://remote.example/notes/foll-root"
	follReplyURI := cfg.NoteURI("aria", "foll-reply")
	localNoteURI := cfg.NoteURI("other", "local-ping")
	passiveNoteURI := "https://remote.example/notes/passive-followed"

	mustNote := func(n *store.Note) {
		t.Helper()
		if err := st.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	// Direct thread: inbound DM + aria's outbound reply.
	mustNote(&store.Note{
		ID: "dm-1", URI: dmRootURI, ActorURI: "https://remote.example/users/alice",
		RecipientActorID: aria.Actor.ID, Direction: "inbound", Visibility: "direct",
		ConversationURI: dmRootURI, DirectlyAddressed: true,
		ContentText: "@aria@local.test secret hello", Mentions: []string{"@aria@local.test"},
		CreatedAt: baseTime,
	})
	mustNote(&store.Note{
		ID: "dm-2", URI: dmReplyURI, ActorURI: cfg.ActorURI("aria"),
		LocalActorID: aria.Actor.ID, Direction: "outbound", Visibility: "direct",
		InReplyToURI: dmRootURI, ConversationURI: dmRootURI,
		ContentText: "@alice@remote.example secret reply", Mentions: []string{"@alice@remote.example"},
		CreatedAt: baseTime.Add(2 * time.Second),
	})
	// Followers-only thread: inbound + aria's outbound reply.
	mustNote(&store.Note{
		ID: "foll-1", URI: follRootURI, ActorURI: "https://remote.example/users/bob",
		RecipientActorID: aria.Actor.ID, Direction: "inbound", Visibility: "followers",
		ConversationURI: follRootURI, DirectlyAddressed: true,
		ContentText: "@aria@local.test followers update", Mentions: []string{"@aria@local.test"},
		CreatedAt: baseTime.Add(5 * time.Second),
	})
	mustNote(&store.Note{
		ID: "foll-2", URI: follReplyURI, ActorURI: cfg.ActorURI("aria"),
		LocalActorID: aria.Actor.ID, Direction: "outbound", Visibility: "followers",
		InReplyToURI: follRootURI, ConversationURI: follRootURI,
		ContentText: "@bob@remote.example got it", Mentions: []string{"@bob@remote.example"},
		CreatedAt: baseTime.Add(6 * time.Second),
	})
	// Local directly-addressed note sharing the EXACT same timestamp as foll-1 (to test since_id tie-breaker)
	// and verifying untrusted_remote_content=true even for local notes from another actor.
	mustNote(&store.Note{
		ID: "local-1", URI: localNoteURI, ActorURI: cfg.ActorURI("other"),
		RecipientActorID: aria.Actor.ID, Direction: "local", Visibility: "public",
		InReplyToURI: follRootURI, ConversationURI: follRootURI, DirectlyAddressed: true,
		ContentText: "@aria@local.test local ping", Mentions: []string{"@aria@local.test"},
		CreatedAt: baseTime.Add(5 * time.Second),
	})
	// Passive followed note (DirectlyAddressed: false).
	mustNote(&store.Note{
		ID: "passive-1", URI: passiveNoteURI, ActorURI: "https://remote.example/users/carol",
		RecipientActorID: aria.Actor.ID, Direction: "inbound", Visibility: "public",
		ConversationURI: passiveNoteURI, DirectlyAddressed: false,
		ContentText: "just broadcasting to followers",
		CreatedAt:   baseTime.Add(10 * time.Second),
	})

	// 2. read_thread: resident aria sees direct + followers threads (including own outbound replies),
	//    while anonymous and other resident cannot see aria's private DM thread.
	for _, threadURI := range []string{dmRootURI, follRootURI} {
		if txt, isErr := callTool("", "read_thread", map[string]any{"note_uri": threadURI}); !isErr || !strings.Contains(txt, "not found") {
			t.Fatalf("expected anonymous read_thread(%s) to hide private thread, got isErr=%v txt=%s", threadURI, isErr, txt)
		}
		if txt, isErr := callTool(other.AccessToken, "read_thread", map[string]any{"note_uri": threadURI}); !isErr || !strings.Contains(txt, "not found") {
			t.Fatalf("expected other resident read_thread(%s) to hide aria's private thread, got isErr=%v txt=%s", threadURI, isErr, txt)
		}
	}
	dmTxt, isErr := callTool(aria.AccessToken, "read_thread", map[string]any{"note_uri": dmRootURI})
	if isErr {
		t.Fatalf("aria read_thread(dm) failed: %s", dmTxt)
	}
	var dmThread struct {
		Notes []map[string]any `json:"notes"`
	}
	if err := json.Unmarshal([]byte(dmTxt), &dmThread); err != nil {
		t.Fatal(err)
	}
	if len(dmThread.Notes) != 2 || dmThread.Notes[0]["uri"] != dmRootURI || dmThread.Notes[1]["uri"] != dmReplyURI {
		t.Fatalf("expected aria to see both DM root and own outbound reply, got %+v", dmThread.Notes)
	}

	follTxt, isErr := callTool(aria.AccessToken, "read_thread", map[string]any{"note_uri": follRootURI})
	if isErr {
		t.Fatalf("aria read_thread(followers) failed: %s", follTxt)
	}
	if !strings.Contains(follTxt, follRootURI) || !strings.Contains(follTxt, follReplyURI) {
		t.Fatalf("expected aria to see followers thread + outbound reply, got %s", follTxt)
	}

	// 3. list_conversations: returns aria's conversations with RFC3339Nano, supports before pagination, enforces read_inbox scope.
	if txt, isErr := callTool(postOnlyTok, "list_conversations", map[string]any{}); !isErr || !strings.Contains(txt, "read_inbox") {
		t.Fatalf("expected list_conversations without read_inbox scope to fail, got isErr=%v txt=%q", isErr, txt)
	}
	convTxt, isErr := callTool(aria.AccessToken, "list_conversations", map[string]any{"limit": 10})
	if isErr {
		t.Fatalf("list_conversations failed: %s", convTxt)
	}
	var convResp struct {
		Conversations []struct {
			ConversationURI string   `json:"conversation_uri"`
			Visibility      string   `json:"visibility"`
			Participants    []string `json:"participants"`
			MessageCount    int      `json:"message_count"`
			LastNoteURI     string   `json:"last_note_uri"`
			LastSenderURI   string   `json:"last_sender_uri"`
			LastDirection   string   `json:"last_direction"`
			LastContentText string   `json:"last_content_text"`
			LastCreatedAt   string   `json:"last_created_at"`
		} `json:"conversations"`
	}
	if err := json.Unmarshal([]byte(convTxt), &convResp); err != nil {
		t.Fatal(err)
	}
	if len(convResp.Conversations) != 2 {
		t.Fatalf("expected 2 conversations (followers + direct), got %d: %s", len(convResp.Conversations), convTxt)
	}
	if convResp.Conversations[0].ConversationURI != follRootURI || convResp.Conversations[1].ConversationURI != dmRootURI {
		t.Fatalf("expected conversations ordered newest first [follRootURI, dmRootURI], got %+v", convResp.Conversations)
	}
	if !strings.Contains(convResp.Conversations[0].LastCreatedAt, ".123456Z") {
		t.Fatalf("expected RFC3339Nano last_created_at, got %q", convResp.Conversations[0].LastCreatedAt)
	}
	// before pagination returns only the older DM conversation.
	olderTxt, isErr := callTool(aria.AccessToken, "list_conversations", map[string]any{
		"before": baseTime.Add(4 * time.Second).Format(time.RFC3339Nano),
	})
	if isErr || !strings.Contains(olderTxt, dmRootURI) || strings.Contains(olderTxt, follRootURI) {
		t.Fatalf("expected before pagination to return only dmRootURI, got isErr=%v txt=%s", isErr, olderTxt)
	}
	if txt, isErr := callTool(aria.AccessToken, "list_conversations", map[string]any{"before": "not-a-date"}); !isErr || !strings.Contains(txt, "invalid before") {
		t.Fatalf("expected invalid before to error, got isErr=%v txt=%q", isErr, txt)
	}

	// 4. read_my_inbox: default excludes passive followed note, includes in_reply_to_uri + conversation_uri + RFC3339Nano + untrusted_remote_content.
	inbTxt, isErr := callTool(aria.AccessToken, "read_my_inbox", map[string]any{"limit": 10})
	if isErr {
		t.Fatalf("read_my_inbox failed: %s", inbTxt)
	}
	var inbResp struct {
		Inbox []map[string]any `json:"inbox"`
	}
	if err := json.Unmarshal([]byte(inbTxt), &inbResp); err != nil {
		t.Fatal(err)
	}
	if len(inbResp.Inbox) != 3 {
		t.Fatalf("expected 3 directly-addressed inbox notes (excluding passive-1), got %d: %s", len(inbResp.Inbox), inbTxt)
	}
	for _, item := range inbResp.Inbox {
		if _, ok := item["in_reply_to_uri"]; !ok {
			t.Fatalf("expected in_reply_to_uri in inbox item: %+v", item)
		}
		if _, ok := item["in_reply_to"]; !ok {
			t.Fatalf("expected in_reply_to in inbox item: %+v", item)
		}
		if _, ok := item["conversation_uri"]; !ok {
			t.Fatalf("expected conversation_uri in inbox item: %+v", item)
		}
		createdAt, _ := item["created_at"].(string)
		if !strings.Contains(createdAt, ".123456Z") {
			t.Fatalf("expected RFC3339Nano created_at, got %q", createdAt)
		}
		if untrusted, ok := item["untrusted_remote_content"].(bool); !ok || !untrusted {
			t.Fatalf("expected untrusted_remote_content=true for inbox note %v (direction=%v), got %+v", item["id"], item["direction"], item["untrusted_remote_content"])
		}
	}

	// include_followed=true includes passive-1.
	allInbTxt, isErr := callTool(aria.AccessToken, "read_my_inbox", map[string]any{"include_followed": true})
	if isErr || !strings.Contains(allInbTxt, passiveNoteURI) {
		t.Fatalf("expected include_followed=true to return passive note, got isErr=%v txt=%s", isErr, allInbTxt)
	}

	// since + since_id cursor pagination returns only local-1 (same timestamp as foll-1, "local-1" > "foll-1").
	cursorTxt, isErr := callTool(aria.AccessToken, "read_my_inbox", map[string]any{
		"since":    baseTime.Add(5 * time.Second).Format(time.RFC3339Nano),
		"since_id": "foll-1",
	})
	if isErr {
		t.Fatalf("read_my_inbox with since/since_id failed: %s", cursorTxt)
	}
	var cursorResp struct {
		Inbox []map[string]any `json:"inbox"`
	}
	if err := json.Unmarshal([]byte(cursorTxt), &cursorResp); err != nil {
		t.Fatal(err)
	}
	if len(cursorResp.Inbox) != 1 || cursorResp.Inbox[0]["id"] != "local-1" {
		t.Fatalf("expected since+since_id cursor to return only [local-1], got %+v", cursorResp.Inbox)
	}
	if txt, isErr := callTool(aria.AccessToken, "read_my_inbox", map[string]any{"since": "bogus"}); !isErr || !strings.Contains(txt, "invalid since") {
		t.Fatalf("expected invalid since to error, got isErr=%v txt=%q", isErr, txt)
	}
}

func TestMCP_ReadThreadScopeJSONRPC20BatchAndCursors(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             "local.test",
		AccountDomain:          "local.test",
		AdminAPIKey:            "admin-key",
		InstanceName:           "MCP Spec Test",
		AllowPrivateFederation: true,
	}
	authn := auth.NewAuthenticator(st, cfg.AdminAPIKey, nil, nil)
	gov := governance.NewEngine(st, cfg, sealer, nil)
	wh := webhooks.NewDispatcher(st, cfg, sealer, nil)
	ap := activitypub.NewService(st, cfg, sealer, gov, wh, nil)
	srv := mcp.NewServer(st, cfg, authn, gov, ap, nil)

	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-spec", DisplayName: "Spec", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	aria, err := gov.ProvisionActor(ctx, "req-aria", &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}, governance.ProvisionActorInput{
		Handle:    "aria",
		Kind:      "agent",
		SponsorID: "sp-spec",
		MintToken: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	postOnlyTok, postOnlyHash, err := crypto.GenerateBearerToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateActorToken(ctx, &store.ActorToken{
		ID:        "tok-spec-post-only",
		ActorID:   aria.Actor.ID,
		Name:      "post-only",
		TokenHash: postOnlyHash,
		Scopes:    []string{"post"},
	}); err != nil {
		t.Fatal(err)
	}

	postRaw := func(token, rawBody string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(rawBody))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	callTool := func(token, tool string, args map[string]any) (string, bool) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": tool, "arguments": args},
		})
		rec := postRaw(token, string(payload))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200 from tools/call, got %d: %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		txt := ""
		if len(out.Result.Content) > 0 {
			txt = out.Result.Content[0].Text
		}
		return txt, out.Result.IsError
	}

	// --- 1. H1: read_thread requires read_inbox scope for private threads and dynamic description ---
	baseTime := time.Date(2026, 8, 1, 12, 0, 0, 500000000, time.UTC)
	pubURI := cfg.NoteURI("aria", "pub-1")
	dmURI := "https://remote.example/notes/dm-scoped"
	follURI := "https://remote.example/notes/foll-scoped"
	for _, n := range []*store.Note{
		{
			ID: "pub-1", URI: pubURI, ActorURI: cfg.ActorURI("aria"),
			LocalActorID: aria.Actor.ID, Direction: "outbound", Visibility: "public",
			ConversationURI: pubURI, ContentText: "public hello", CreatedAt: baseTime,
		},
		{
			ID: "dm-s1", URI: dmURI, ActorURI: "https://remote.example/users/alice",
			RecipientActorID: aria.Actor.ID, Direction: "inbound", Visibility: "direct",
			ConversationURI: dmURI, DirectlyAddressed: true,
			ContentText: "@aria@local.test private dm", Mentions: []string{"@aria@local.test"},
			CreatedAt: baseTime,
		},
		{
			ID: "foll-s1", URI: follURI, ActorURI: "https://remote.example/users/bob",
			RecipientActorID: aria.Actor.ID, Direction: "inbound", Visibility: "followers",
			ConversationURI: follURI, DirectlyAddressed: true,
			ContentText: "@aria@local.test followers only", Mentions: []string{"@aria@local.test"},
			CreatedAt: baseTime,
		},
	} {
		if err := st.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	// tools/list description for read_thread must only advertise private threads when read_inbox scope is present.
	getReadThreadDesc := func(token string) string {
		t.Helper()
		rec := postRaw(token, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("tools/list failed: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Result struct {
				Tools []struct {
					Name        string `json:"name"`
					Description string `json:"description"`
				} `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		for _, td := range out.Result.Tools {
			if td.Name == "read_thread" {
				return td.Description
			}
		}
		t.Fatal("read_thread tool not found in tools/list")
		return ""
	}
	if desc := getReadThreadDesc(postOnlyTok); strings.Contains(desc, "direct or followers-only") {
		t.Fatalf("post-only token must not advertise direct/followers thread access in read_thread description: %q", desc)
	}
	if desc := getReadThreadDesc(aria.AccessToken); !strings.Contains(desc, "direct or followers-only") {
		t.Fatalf("full-scope token should advertise direct/followers thread access in read_thread description: %q", desc)
	}

	// post-only token cannot read DM or followers threads, but CAN still read public threads.
	for _, privURI := range []string{dmURI, follURI} {
		if txt, isErr := callTool(postOnlyTok, "read_thread", map[string]any{"note_uri": privURI}); !isErr || !strings.Contains(txt, "not found") {
			t.Fatalf("expected post-only read_thread(%s) to hide private thread, got isErr=%v txt=%q", privURI, isErr, txt)
		}
	}
	if txt, isErr := callTool(postOnlyTok, "read_thread", map[string]any{"note_uri": pubURI}); isErr || !strings.Contains(txt, "public hello") {
		t.Fatalf("expected post-only read_thread(public) to succeed, got isErr=%v txt=%q", isErr, txt)
	}
	if txt, isErr := callTool(aria.AccessToken, "read_thread", map[string]any{"note_uri": dmURI}); isErr || !strings.Contains(txt, "private dm") {
		t.Fatalf("expected read_inbox token read_thread(dm) to succeed, got isErr=%v txt=%q", isErr, txt)
	}

	// --- 2. M2: JSON-RPC 2.0 compliance & batch arrays ---
	// 2a. Explicit "id": null is a request (NOT a notification) and returns "id": null.
	{
		rec := postRaw("", `{"jsonrpc":"2.0","id":null,"method":"ping"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for id:null ping, got %d: %s", rec.Code, rec.Body.String())
		}
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		idVal, hasID := m["id"]
		if !hasID || idVal != nil {
			t.Fatalf("expected explicit id:null in response, got %s", rec.Body.String())
		}
		if _, hasResult := m["result"]; !hasResult {
			t.Fatalf("expected result in id:null ping response, got %s", rec.Body.String())
		}
	}

	// 2b. Parse error (-32700) and auth error (-32001) include explicit "id": null.
	{
		rec := postRaw("", `{not valid json`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on parse error, got %d: %s", rec.Code, rec.Body.String())
		}
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		if idVal, hasID := m["id"]; !hasID || idVal != nil {
			t.Fatalf("expected explicit id:null on -32700 error, got %s", rec.Body.String())
		}
	}
	{
		rec := postRaw("bad-token-xyz", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on bad token, got %d: %s", rec.Code, rec.Body.String())
		}
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		if idVal, hasID := m["id"]; !hasID || idVal != nil {
			t.Fatalf("expected explicit id:null on -32001 error, got %s", rec.Body.String())
		}
	}

	// 2c. Invalid jsonrpc version or missing method without id returns -32600 (NOT 202 Accepted).
	for _, badBody := range []string{
		`{"jsonrpc":"1.0","method":"ping"}`,
		`{"jsonrpc":"2.0"}`,
		`{"jsonrpc":"2.0","id":7,"method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":null,"method":"notifications/progress"}`,
	} {
		rec := postRaw("", badBody)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "-32600") {
			t.Fatalf("expected 200 with -32600 for %s, got %d: %s", badBody, rec.Code, rec.Body.String())
		}
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		if _, hasID := m["id"]; !hasID {
			t.Fatalf("expected id field present on -32600 error for %s, got %s", badBody, rec.Body.String())
		}
	}

	// 2d. Empty batch [] returns -32600 with id: null.
	{
		rec := postRaw("", "  []  ")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "-32600") {
			t.Fatalf("expected 200 with -32600 for empty batch [], got %d: %s", rec.Code, rec.Body.String())
		}
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		if idVal, hasID := m["id"]; !hasID || idVal != nil {
			t.Fatalf("expected explicit id:null on empty batch error, got %s", rec.Body.String())
		}
	}

	// 2e. Batch of all notifications returns 202 Accepted with empty body.
	{
		rec := postRaw("", `[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","method":"notifications/cancelled"}]`)
		if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
			t.Fatalf("expected 202 with empty body for all-notification batch, got %d %q", rec.Code, rec.Body.String())
		}
	}

	// 2f. Mixed batch processes elements in order and omits notifications from response array.
	{
		batchBody := `[
			{"jsonrpc":"2.0","id":1,"method":"ping"},
			{"jsonrpc":"2.0","method":"notifications/initialized"},
			{"jsonrpc":"2.0","id":null,"method":"ping"},
			123,
			{"jsonrpc":"2.0","id":"x","method":"no/such/method"}
		]`
		rec := postRaw("", batchBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for mixed batch, got %d: %s", rec.Code, rec.Body.String())
		}
		var resps []map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resps); err != nil {
			t.Fatalf("expected JSON array for mixed batch, got %s: %v", rec.Body.String(), err)
		}
		if len(resps) != 4 {
			t.Fatalf("expected 4 responses (notification omitted), got %d: %s", len(resps), rec.Body.String())
		}
		if resps[0]["id"] != float64(1) || resps[0]["result"] == nil {
			t.Fatalf("unexpected batch resp[0]: %+v", resps[0])
		}
		if idVal, hasID := resps[1]["id"]; !hasID || idVal != nil || resps[1]["result"] == nil {
			t.Fatalf("unexpected batch resp[1]: %+v", resps[1])
		}
		if errObj, _ := resps[2]["error"].(map[string]any); errObj == nil || errObj["code"] != float64(-32600) {
			t.Fatalf("unexpected batch resp[2]: %+v", resps[2])
		}
		if errObj, _ := resps[3]["error"].(map[string]any); resps[3]["id"] != "x" || errObj == nil || errObj["code"] != float64(-32601) {
			t.Fatalf("unexpected batch resp[3]: %+v", resps[3])
		}
	}

	// --- 3. M9 & L3: cursor & param validation ---
	// 3a. read_my_inbox rejects since_id without since.
	if txt, isErr := callTool(aria.AccessToken, "read_my_inbox", map[string]any{"since_id": "dm-s1"}); !isErr || !strings.Contains(txt, "since_id requires since") {
		t.Fatalf("expected since_id without since to fail, got isErr=%v txt=%q", isErr, txt)
	}

	// 3b. list_conversations rejects before_uri without before.
	if txt, isErr := callTool(aria.AccessToken, "list_conversations", map[string]any{"before_uri": dmURI}); !isErr || !strings.Contains(txt, "before_uri requires before") {
		t.Fatalf("expected before_uri without before to fail, got isErr=%v txt=%q", isErr, txt)
	}

	// 3c. list_conversations with (before, before_uri) tie-breaks equal timestamps without skipping.
	// Both dmURI (".../dm-scoped") and follURI (".../foll-scoped") share baseTime; follURI > dmURI lexicographically.
	page1Txt, isErr := callTool(aria.AccessToken, "list_conversations", map[string]any{"limit": 1})
	if isErr {
		t.Fatalf("list_conversations page 1 failed: %s", page1Txt)
	}
	var page1 struct {
		Conversations []struct {
			ConversationURI string `json:"conversation_uri"`
			LastCreatedAt   string `json:"last_created_at"`
		} `json:"conversations"`
	}
	if err := json.Unmarshal([]byte(page1Txt), &page1); err != nil {
		t.Fatal(err)
	}
	if len(page1.Conversations) != 1 || page1.Conversations[0].ConversationURI != follURI {
		t.Fatalf("expected page 1 to return [follURI], got %+v", page1.Conversations)
	}
	page2Txt, isErr := callTool(aria.AccessToken, "list_conversations", map[string]any{
		"limit":      1,
		"before":     page1.Conversations[0].LastCreatedAt,
		"before_uri": page1.Conversations[0].ConversationURI,
	})
	if isErr {
		t.Fatalf("list_conversations page 2 failed: %s", page2Txt)
	}
	var page2 struct {
		Conversations []struct {
			ConversationURI string `json:"conversation_uri"`
		} `json:"conversations"`
	}
	if err := json.Unmarshal([]byte(page2Txt), &page2); err != nil {
		t.Fatal(err)
	}
	if len(page2.Conversations) != 1 || page2.Conversations[0].ConversationURI != dmURI {
		t.Fatalf("expected page 2 with (before, before_uri) to return [dmURI], got %+v", page2.Conversations)
	}
}

func TestMCPBatchCapAndOTelChildSpans(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Scheme:        "http",
		HostDomain:    "local.test",
		AccountDomain: "local.test",
		AdminAPIKey:   "admin-key",
		InstanceName:  "Batch OTel Test",
	}
	authn := auth.NewAuthenticator(st, cfg.AdminAPIKey, nil, nil)
	gov := governance.NewEngine(st, cfg, sealer, nil)
	wh := webhooks.NewDispatcher(st, cfg, sealer, nil)
	ap := activitypub.NewService(st, cfg, sealer, gov, wh, nil)
	srv := mcp.NewServer(st, cfg, authn, gov, ap, nil)

	// 1. M1: Batch of 32 items is accepted (200 OK with 32 responses).
	{
		items := make([]map[string]any, 32)
		for i := range items {
			items[i] = map[string]any{"jsonrpc": "2.0", "id": i + 1, "method": "ping"}
		}
		body, _ := json.Marshal(items)
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for batch of 32, got %d: %s", rec.Code, rec.Body.String())
		}
		var resps []map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resps); err != nil {
			t.Fatalf("invalid batch response JSON: %v", err)
		}
		if len(resps) != 32 {
			t.Fatalf("expected 32 responses, got %d", len(resps))
		}
	}

	// 2. M1: Batch of 33 items is rejected before executing any items with 400 Bad Request and -32600.
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prevTP)
		_ = tp.Shutdown(ctx)
	}()

	{
		items := make([]map[string]any, 33)
		for i := range items {
			items[i] = map[string]any{"jsonrpc": "2.0", "id": i + 1, "method": "ping"}
		}
		body, _ := json.Marshal(items)
		parentCtx, parentSpan := tp.Tracer("test-http").Start(ctx, "POST /mcp oversized")
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body)).WithContext(parentCtx)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		parentSpan.End()

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for batch of 33, got %d: %s", rec.Code, rec.Body.String())
		}
		var out struct {
			JSONRPC string `json:"jsonrpc"`
			ID      any    `json:"id"`
			Error   *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("invalid error JSON: %v", err)
		}
		if out.Error == nil || out.Error.Code != -32600 || out.Error.Message != "batch size exceeds maximum" {
			t.Fatalf("unexpected error payload for oversized batch: %s", rec.Body.String())
		}
		for _, sp := range sr.Ended() {
			if sp.Name() == "mcp.batch_item" {
				t.Fatalf("oversized batch must not execute any items, found child span %s", sp.Name())
			}
		}
	}

	// 3. L5: Batch items get isolated OTel child spans and parent HTTP span records mcp.batch & mcp.batch_size.
	{
		sr2 := tracetest.NewSpanRecorder()
		tp2 := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr2))
		otel.SetTracerProvider(tp2)
		defer func() { _ = tp2.Shutdown(ctx) }()

		batchBody := `[
			{"jsonrpc":"2.0","id":1,"method":"ping"},
			{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"instance_info","arguments":{}}},
			{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_actor_profile","arguments":{"handle":"nonexistent_xyz"}}}
		]`
		parentCtx, parentSpan := tp2.Tracer("test-http").Start(ctx, "POST /mcp")
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(batchBody)).WithContext(parentCtx)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		parentSpan.End()

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for 3-item batch, got %d: %s", rec.Code, rec.Body.String())
		}

		attrMap := func(attrs []attribute.KeyValue) map[string]attribute.Value {
			m := make(map[string]attribute.Value, len(attrs))
			for _, a := range attrs {
				m[string(a.Key)] = a.Value
			}
			return m
		}

		var parentEnded sdktrace.ReadOnlySpan
		var childSpans []sdktrace.ReadOnlySpan
		for _, sp := range sr2.Ended() {
			switch sp.Name() {
			case "POST /mcp":
				parentEnded = sp
			case "mcp.batch_item":
				childSpans = append(childSpans, sp)
			}
		}
		if parentEnded == nil {
			t.Fatalf("expected parent span POST /mcp")
		}
		pAttrs := attrMap(parentEnded.Attributes())
		if v, ok := pAttrs["mcp.batch"]; !ok || !v.AsBool() {
			t.Fatalf("expected parent span mcp.batch=true, got %+v", pAttrs)
		}
		if v, ok := pAttrs["mcp.batch_size"]; !ok || v.AsInt64() != 3 {
			t.Fatalf("expected parent span mcp.batch_size=3, got %+v", pAttrs)
		}
		for _, forbidden := range []string{"mcp.method", "mcp.tool.name", "mcp.is_error"} {
			if _, exists := pAttrs[forbidden]; exists {
				t.Fatalf("parent span must not carry per-item attribute %s, got %+v", forbidden, pAttrs)
			}
		}

		if len(childSpans) != 3 {
			t.Fatalf("expected 3 mcp.batch_item child spans, got %d", len(childSpans))
		}
		parentID := parentEnded.SpanContext().SpanID()
		for i, cs := range childSpans {
			if cs.Parent().SpanID() != parentID {
				t.Fatalf("child span[%d] parent=%s want %s", i, cs.Parent().SpanID(), parentID)
			}
		}

		// Item 0: ping
		a0 := attrMap(childSpans[0].Attributes())
		if a0["mcp.method"].AsString() != "ping" {
			t.Fatalf("child[0] mcp.method = %q, want ping", a0["mcp.method"].AsString())
		}
		if _, exists := a0["mcp.tool.name"]; exists {
			t.Fatalf("child[0] should not have mcp.tool.name, got %+v", a0)
		}
		if _, exists := a0["mcp.is_error"]; exists {
			t.Fatalf("child[0] should not have mcp.is_error, got %+v", a0)
		}

		// Item 1: tools/call instance_info (success)
		a1 := attrMap(childSpans[1].Attributes())
		if a1["mcp.method"].AsString() != "tools/call" || a1["mcp.tool.name"].AsString() != "instance_info" {
			t.Fatalf("child[1] unexpected attrs: %+v", a1)
		}
		if _, exists := a1["mcp.is_error"]; exists {
			t.Fatalf("child[1] succeeded and must not have mcp.is_error, got %+v", a1)
		}

		// Item 2: tools/call get_actor_profile (error)
		a2 := attrMap(childSpans[2].Attributes())
		if a2["mcp.method"].AsString() != "tools/call" || a2["mcp.tool.name"].AsString() != "get_actor_profile" {
			t.Fatalf("child[2] unexpected attrs: %+v", a2)
		}
		if v, ok := a2["mcp.is_error"]; !ok || !v.AsBool() {
			t.Fatalf("child[2] expected mcp.is_error=true, got %+v", a2)
		}
	}
}

func TestMCP_UntrustedContentAndBatchAllowExtraTokens(t *testing.T) {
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
		Scheme:        "http",
		HostDomain:    "local.test",
		AccountDomain: "local.test",
		AdminAPIKey:   "admin-key",
		InstanceName:  "Untrusted & Batch Test",
	}
	authn := auth.NewAuthenticator(st, cfg.AdminAPIKey, nil, nil)
	gov := governance.NewEngine(st, cfg, sealer, nil)
	wh := webhooks.NewDispatcher(st, cfg, sealer, nil)
	ap := activitypub.NewService(st, cfg, sealer, gov, wh, nil)
	srv := mcp.NewServer(st, cfg, authn, gov, ap, nil)

	if err := st.CreateSponsor(ctx, &store.Sponsor{
		ID: "sp-untrusted", DisplayName: "Sponsor Untrusted", Status: "active", MaxAgents: 5,
	}); err != nil {
		t.Fatal(err)
	}
	aria, err := gov.ProvisionActor(ctx, "req-aria-u", &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}, governance.ProvisionActorInput{
		Handle: "aria_u", Kind: "agent", DisplayName: "Aria U", SponsorID: "sp-untrusted", MintToken: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := gov.ProvisionActor(ctx, "req-other-u", &auth.Principal{Mode: auth.ModeAdmin, IsAdmin: true}, governance.ProvisionActorInput{
		Handle: "other_u", Kind: "agent", DisplayName: "Other U", SponsorID: "sp-untrusted", MintToken: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	baseTime := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	ownRootURI := cfg.BaseURL() + "/users/aria_u/notes/own-root"
	otherLocalURI := cfg.BaseURL() + "/users/other_u/notes/other-reply"
	remoteReplyURI := "https://remote.example/notes/remote-reply"

	for _, n := range []*store.Note{
		{
			ID: "u-own", URI: ownRootURI, ActorURI: cfg.ActorURI("aria_u"),
			LocalActorID: aria.Actor.ID, Direction: "outbound", Visibility: "public",
			ConversationURI: ownRootURI, ContentText: "aria's own root post",
			CreatedAt: baseTime,
		},
		{
			ID: "u-other-local", URI: otherLocalURI, ActorURI: cfg.ActorURI("other_u"),
			LocalActorID: other.Actor.ID, RecipientActorID: aria.Actor.ID,
			Direction: "local", Visibility: "public",
			InReplyToURI: ownRootURI, ConversationURI: ownRootURI, DirectlyAddressed: true,
			ContentText: "@aria_u@local.test local actor reply", Mentions: []string{cfg.FullHandle("aria_u")},
			CreatedAt: baseTime.Add(time.Second),
		},
		{
			ID: "u-remote", URI: remoteReplyURI, ActorURI: "https://remote.example/users/eve",
			RecipientActorID: aria.Actor.ID, Direction: "inbound", Visibility: "public",
			InReplyToURI: ownRootURI, ConversationURI: ownRootURI, DirectlyAddressed: true,
			ContentText: "@aria_u@local.test remote reply", Mentions: []string{cfg.FullHandle("aria_u")},
			CreatedAt: baseTime.Add(2 * time.Second),
		},
	} {
		if err := st.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	callTool := func(token, name string, args map[string]any) (string, bool) {
		t.Helper()
		payload := map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": name, "arguments": args},
		}
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(b))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("tools/call %s status=%d body=%s", name, rec.Code, rec.Body.String())
		}
		var out struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		if len(out.Result.Content) == 0 {
			return "", out.Result.IsError
		}
		return out.Result.Content[0].Text, out.Result.IsError
	}

	// 1. read_my_inbox marks another local actor's note (direction == "local") as untrusted_remote_content=true.
	inbTxt, isErr := callTool(aria.AccessToken, "read_my_inbox", map[string]any{"limit": 10})
	if isErr {
		t.Fatalf("read_my_inbox failed: %s", inbTxt)
	}
	var inbResp struct {
		Inbox []map[string]any `json:"inbox"`
	}
	if err := json.Unmarshal([]byte(inbTxt), &inbResp); err != nil {
		t.Fatal(err)
	}
	if len(inbResp.Inbox) != 2 {
		t.Fatalf("expected 2 inbox notes, got %d: %s", len(inbResp.Inbox), inbTxt)
	}
	for _, item := range inbResp.Inbox {
		if untrusted, ok := item["untrusted_remote_content"].(bool); !ok || !untrusted {
			t.Fatalf("expected untrusted_remote_content=true for inbox item %v, got %+v", item["id"], item["untrusted_remote_content"])
		}
	}

	// 2. read_thread as aria: own authored note is untrusted_remote_content=false;
	// other local actor's note and remote inbound note are untrusted_remote_content=true.
	thTxt, isErr := callTool(aria.AccessToken, "read_thread", map[string]any{"note_uri": ownRootURI})
	if isErr {
		t.Fatalf("read_thread failed: %s", thTxt)
	}
	var thResp struct {
		Notes []map[string]any `json:"notes"`
	}
	if err := json.Unmarshal([]byte(thTxt), &thResp); err != nil {
		t.Fatal(err)
	}
	if len(thResp.Notes) != 3 {
		t.Fatalf("expected 3 thread notes, got %d: %s", len(thResp.Notes), thTxt)
	}
	byURI := make(map[string]map[string]any, len(thResp.Notes))
	for _, n := range thResp.Notes {
		uri, _ := n["uri"].(string)
		byURI[uri] = n
	}
	if v, ok := byURI[ownRootURI]["untrusted_remote_content"].(bool); !ok || v {
		t.Fatalf("expected untrusted_remote_content=false for aria's own authored note in read_thread, got %+v", byURI[ownRootURI]["untrusted_remote_content"])
	}
	if v, ok := byURI[otherLocalURI]["untrusted_remote_content"].(bool); !ok || !v {
		t.Fatalf("expected untrusted_remote_content=true for other local actor's note in read_thread, got %+v", byURI[otherLocalURI]["untrusted_remote_content"])
	}
	if v, ok := byURI[remoteReplyURI]["untrusted_remote_content"].(bool); !ok || !v {
		t.Fatalf("expected untrusted_remote_content=true for remote note in read_thread, got %+v", byURI[remoteReplyURI]["untrusted_remote_content"])
	}

	// 3. Anonymous read_thread marks ALL notes as untrusted_remote_content=true.
	anonTxt, isErr := callTool("", "read_thread", map[string]any{"note_uri": ownRootURI})
	if isErr {
		t.Fatalf("anonymous read_thread failed: %s", anonTxt)
	}
	var anonResp struct {
		Notes []map[string]any `json:"notes"`
	}
	if err := json.Unmarshal([]byte(anonTxt), &anonResp); err != nil {
		t.Fatal(err)
	}
	for _, n := range anonResp.Notes {
		if v, ok := n["untrusted_remote_content"].(bool); !ok || !v {
			t.Fatalf("expected untrusted_remote_content=true for anonymous read_thread note %v, got %+v", n["uri"], n["untrusted_remote_content"])
		}
	}

	// 4. AllowExtraTokens on mcp.Server:
	//    - Anonymous batch of 5 calls AllowExtraTokens(r, 4); when denied, returns 429 + Retry-After: 60 + -32029.
	//    - Single-item anonymous batch does NOT call AllowExtraTokens.
	//    - Authenticated batch of 5 does NOT call AllowExtraTokens.
	var gotExtras []int
	allowNext := false
	srv.AllowExtraTokens = func(_ *http.Request, extra int) bool {
		gotExtras = append(gotExtras, extra)
		return allowNext
	}

	makeBatch := func(n int) []byte {
		items := make([]map[string]any, n)
		for i := range items {
			items[i] = map[string]any{"jsonrpc": "2.0", "id": i + 1, "method": "ping"}
		}
		b, _ := json.Marshal(items)
		return b
	}

	// Denied anonymous 5-item batch -> 429.
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(makeBatch(5)))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when AllowExtraTokens returns false, got %d: %s", rec.Code, rec.Body.String())
	}
	if ra := rec.Header().Get("Retry-After"); ra != "60" {
		t.Fatalf("expected Retry-After: 60, got %q", ra)
	}
	if len(gotExtras) != 1 || gotExtras[0] != 4 {
		t.Fatalf("expected AllowExtraTokens called once with extra=4, got %v", gotExtras)
	}
	var errResp struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("invalid error JSON: %v", err)
	}
	if errResp.Error == nil || errResp.Error.Code != -32029 || errResp.Error.Message != "rate limit exceeded" {
		t.Fatalf("unexpected error payload: %s", rec.Body.String())
	}

	// Single-item anonymous batch -> does not call AllowExtraTokens -> 200.
	req1 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(makeBatch(1)))
	rec1 := httptest.NewRecorder()
	srv.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 for 1-item batch, got %d: %s", rec1.Code, rec1.Body.String())
	}
	if len(gotExtras) != 1 {
		t.Fatalf("expected AllowExtraTokens not called for 1-item batch, got %v", gotExtras)
	}

	// Authenticated 5-item batch -> does not call AllowExtraTokens -> 200.
	reqAuth := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(makeBatch(5)))
	reqAuth.Header.Set("Authorization", "Bearer "+aria.AccessToken)
	recAuth := httptest.NewRecorder()
	srv.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK {
		t.Fatalf("expected 200 for authenticated 5-item batch, got %d: %s", recAuth.Code, recAuth.Body.String())
	}
	if len(gotExtras) != 1 {
		t.Fatalf("expected AllowExtraTokens not called for authenticated batch, got %v", gotExtras)
	}

	// Allowed anonymous 5-item batch -> calls AllowExtraTokens(r, 4) -> 200.
	allowNext = true
	reqOK := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(makeBatch(5)))
	recOK := httptest.NewRecorder()
	srv.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 when AllowExtraTokens returns true, got %d: %s", recOK.Code, recOK.Body.String())
	}
	if len(gotExtras) != 2 || gotExtras[1] != 4 {
		t.Fatalf("expected AllowExtraTokens called second time with extra=4, got %v", gotExtras)
	}
}
