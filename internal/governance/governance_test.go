package governance_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
)

func TestRecordAuditCapturesMultiHopDelegationChain(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(prevTP)
	})

	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	eng := governance.NewEngine(st, &config.Config{HostDomain: "example.test", AccountDomain: "example.test"}, sealer, nil)

	p := &auth.Principal{
		Mode:            auth.ModeOIDCOBO,
		SponsorID:       "sp-1",
		ActorID:         "act-research",
		Handle:          "research",
		Subject:         "kc-human-42",
		DelegationChain: []string{"agent-chief-of-staff", "agent-research"},
	}

	tr := tp.Tracer("test")
	spanCtx, span := tr.Start(ctx, "test.delegated.post")
	eng.RecordAudit(spanCtx, "req-123", p, "note.publish", "note", "note-1", "allowed", "", map[string]any{"visibility": "public"})
	span.End()

	// Verify persisted audit log carries delegation_chain + delegation_subject alongside original diff fields.
	events, err := st.ListAuditEvents(ctx, "sp-1", "", 10)
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 audit event, got %d", len(events))
	}
	var diff map[string]any
	if err := json.Unmarshal(events[0].DiffJSON, &diff); err != nil {
		t.Fatalf("unmarshal diff_json: %v", err)
	}
	if diff["visibility"] != "public" {
		t.Fatalf("expected visibility=public preserved, got %v", diff["visibility"])
	}
	if diff["delegation_subject"] != "kc-human-42" {
		t.Fatalf("expected delegation_subject=kc-human-42, got %v", diff["delegation_subject"])
	}
	rawChain, ok := diff["delegation_chain"].([]any)
	if !ok || len(rawChain) != 2 || rawChain[0] != "agent-chief-of-staff" || rawChain[1] != "agent-research" {
		t.Fatalf("unexpected delegation_chain in audit diff: %#v", diff["delegation_chain"])
	}

	// Verify OTel span attributes carry aegis.delegation_chain and aegis.delegation_depth.
	ended := sr.Ended()
	if len(ended) != 1 {
		t.Fatalf("expected 1 span, got %d", len(ended))
	}
	var gotChain []string
	var gotDepth int64
	for _, kv := range ended[0].Attributes() {
		switch string(kv.Key) {
		case "aegis.delegation_chain":
			gotChain = kv.Value.AsStringSlice()
		case "aegis.delegation_depth":
			gotDepth = kv.Value.AsInt64()
		}
	}
	if gotDepth != 2 || len(gotChain) != 2 || gotChain[0] != "agent-chief-of-staff" || gotChain[1] != "agent-research" {
		t.Fatalf("unexpected span delegation attrs: depth=%d chain=%v", gotDepth, gotChain)
	}
}

func setupGovernanceAgent(t *testing.T, st *store.Store, eng *governance.Engine, handle string, gov store.GovernancePolicy) *store.Actor {
	t.Helper()
	ctx := context.Background()
	sponsorID := "sp-" + handle
	if err := st.CreateSponsor(ctx, &store.Sponsor{
		ID: sponsorID, DisplayName: "Sponsor " + handle, Status: "active", MaxAgents: 5,
	}); err != nil {
		t.Fatalf("CreateSponsor: %v", err)
	}
	res, err := eng.ProvisionActor(ctx, "req-prov", &auth.Principal{IsAdmin: true}, governance.ProvisionActorInput{
		Handle: handle, Kind: "agent", SponsorID: sponsorID, Governance: &gov,
	})
	if err != nil {
		t.Fatalf("ProvisionActor %s: %v", handle, err)
	}
	return res.Actor
}

func TestEvaluateOutboundNoteMultiRecipientAndGroupDMCoParticipants(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Scheme: "https", HostDomain: "example.test", AccountDomain: "example.test"}
	eng := governance.NewEngine(st, cfg, sealer, nil)

	gov := store.DefaultAgentGovernance()
	gov.AllowColdDMs = false
	gov.MaxUnansweredOutbound = 1
	agentA := setupGovernanceAgent(t, st, eng, "agent_a", gov)
	agentB := setupGovernanceAgent(t, st, eng, "agent_b", gov)

	now := time.Now().UTC().Truncate(time.Microsecond)
	groupURI := "https://remote.test/notes/group-dm-1"
	aliceURI := "https://remote.test/users/alice"
	// Insert agent_a's copy FIRST so ambiguous GetNoteByURI(groupURI) would return agent_a's copy.
	if err := st.CreateNote(ctx, &store.Note{
		ID: "copy-a", URI: groupURI, ActorURI: aliceURI, RecipientActorID: agentA.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: groupURI, DirectlyAddressed: true,
		Mentions:    []string{"@agent_a@example.test", "@agent_b@example.test", "@bob@remote.test"},
		ContentText: "hello group", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNote(ctx, &store.Note{
		ID: "copy-b", URI: groupURI, ActorURI: aliceURI, RecipientActorID: agentB.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: groupURI, DirectlyAddressed: true,
		Mentions:    []string{"@agent_a@example.test", "@agent_b@example.test", "@bob@remote.test"},
		ContentText: "hello group", CreatedAt: now.Add(time.Millisecond),
	}); err != nil {
		t.Fatal(err)
	}

	pB := &auth.Principal{ActorID: agentB.ID, Handle: agentB.Handle, SponsorID: agentB.SponsorID}
	// Agent B replies to the group DM mentioning sender (@alice) + co-participant (@bob who never messaged or followed agent_b).
	dec, err := eng.EvaluateOutboundNote(ctx, "req-1", pB, agentB, governance.OutboundCheckRequest{
		Visibility:   "direct",
		ContentText:  "replying to group",
		InReplyToURI: groupURI,
		Mentions:     []string{"@alice@remote.test", "@bob@remote.test"},
	})
	if err != nil {
		t.Fatalf("EvaluateOutboundNote co-participants: %v", err)
	}
	if dec.Decision != "allowed" {
		t.Fatalf("expected co-participant group DM reply to be allowed, got %+v", dec)
	}

	// Adding a brand-new stranger (@charlie) not on the parent note must still be denied.
	dec, err = eng.EvaluateOutboundNote(ctx, "req-2", pB, agentB, governance.OutboundCheckRequest{
		Visibility:   "direct",
		ContentText:  "adding stranger",
		InReplyToURI: groupURI,
		Mentions:     []string{"@alice@remote.test", "@bob@remote.test", "@charlie@remote.test"},
	})
	if err != nil {
		t.Fatalf("EvaluateOutboundNote stranger: %v", err)
	}
	if dec.Decision != "denied" || dec.Reason != "cold_dm_to_stranger" {
		t.Fatalf("expected cold_dm_to_stranger for newly added handle, got %+v", dec)
	}

	// Explicit handle blocklist still applies to co-participants.
	agentB.Governance.BlockedHandles = []string{"@bob@remote.test"}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-3", pB, agentB, governance.OutboundCheckRequest{
		Visibility:   "direct",
		ContentText:  "replying with blocked co-participant",
		InReplyToURI: groupURI,
		Mentions:     []string{"@alice@remote.test", "@bob@remote.test"},
	})
	if err != nil {
		t.Fatalf("EvaluateOutboundNote blocked co-participant: %v", err)
	}
	if dec.Decision != "denied" || dec.Reason != "target_handle_blocked" {
		t.Fatalf("expected target_handle_blocked, got %+v", dec)
	}
}

func TestEvaluateOutboundNoteConversationScopedAntiPester(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Scheme: "https", HostDomain: "example.test", AccountDomain: "example.test"}
	eng := governance.NewEngine(st, cfg, sealer, nil)

	gov := store.DefaultAgentGovernance()
	gov.AllowColdDMs = true
	gov.MaxUnansweredOutbound = 1
	agent := setupGovernanceAgent(t, st, eng, "agent_conv", gov)
	p := &auth.Principal{ActorID: agent.ID, Handle: agent.Handle, SponsorID: agent.SponsorID}

	aliceURI := "https://remote.test/users/alice"
	if err := st.UpsertRemoteActor(ctx, &store.RemoteActor{
		URI: aliceURI, Handle: "@alice@remote.test", Domain: "remote.test",
		InboxURI: "https://remote.test/inbox",
	}); err != nil {
		t.Fatal(err)
	}

	t0 := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	// Conversation 1: Alice sends c1-in, Agent sends 1 unanswered reply c1-out.
	c1In := "https://remote.test/notes/c1-in"
	c1Out := "https://example.test/users/agent_conv/notes/c1-out"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "c1-in", URI: c1In, ActorURI: aliceURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: c1In, DirectlyAddressed: true,
		ContentText: "thread 1", CreatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNote(ctx, &store.Note{
		ID: "c1-out", URI: c1Out, ActorURI: cfg.ActorURI(agent.Handle), LocalActorID: agent.ID,
		Direction: "outbound", Visibility: "direct", InReplyToURI: c1In, ConversationURI: c1In,
		Mentions: []string{"@alice@remote.test"}, ContentText: "reply 1", CreatedAt: t0.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Second outbound in Conversation 1 (replying to c1-in) -> denied.
	dec, err := eng.EvaluateOutboundNote(ctx, "req-c1-dup", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "double text", InReplyToURI: c1In,
		Mentions: []string{"@alice@remote.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
		t.Fatalf("expected max_unanswered_outbound_reached in conv 1, got dec=%+v err=%v", dec, err)
	}

	// Replying to agent's own c1-out in Conversation 1 must also be denied (cannot bypass via self-reply).
	dec, err = eng.EvaluateOutboundNote(ctx, "req-c1-self", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "self-reply double text", InReplyToURI: c1Out,
		Mentions: []string{"@alice@remote.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
		t.Fatalf("expected max_unanswered_outbound_reached on self-reply in conv 1, got dec=%+v err=%v", dec, err)
	}

	// Conversation 2: Alice sends c2-in -> Agent replying in Conversation 2 is ALLOWED despite unanswered c1-out.
	c2In := "https://remote.test/notes/c2-in"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "c2-in", URI: c2In, ActorURI: aliceURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: c2In, DirectlyAddressed: true,
		ContentText: "thread 2", CreatedAt: t0.Add(2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-c2", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "reply in thread 2", InReplyToURI: c2In,
		Mentions: []string{"@alice@remote.test"},
	})
	if err != nil || dec.Decision != "allowed" {
		t.Fatalf("expected reply in conv 2 to be allowed, got dec=%+v err=%v", dec, err)
	}

	// Brand-new DM (no InReplyToURI) falls back to global CountDirectMentionsSince:
	// insert an outbound DM after c2-in, then another brand-new DM must be denied.
	if err := st.CreateNote(ctx, &store.Note{
		ID: "c2-out", URI: "https://example.test/users/agent_conv/notes/c2-out",
		ActorURI: cfg.ActorURI(agent.Handle), LocalActorID: agent.ID,
		Direction: "outbound", Visibility: "direct", ConversationURI: "https://example.test/users/agent_conv/notes/c2-out",
		Mentions: []string{"@alice@remote.test"}, ContentText: "new dm", CreatedAt: t0.Add(3 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-brand-new", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "second brand new dm",
		Mentions: []string{"@alice@remote.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
		t.Fatalf("expected global max_unanswered_outbound_reached for brand-new DM, got dec=%+v err=%v", dec, err)
	}
}

func TestEvaluateOutboundNoteCoMentionRestrictionsAndSilentTimestamp(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Scheme: "https", HostDomain: "example.test", AccountDomain: "example.test"}
	eng := governance.NewEngine(st, cfg, sealer, nil)

	gov := store.DefaultAgentGovernance()
	gov.AllowColdDMs = false
	gov.MaxUnansweredOutbound = 1
	agent := setupGovernanceAgent(t, st, eng, "agent_h5", gov)
	p := &auth.Principal{ActorID: agent.ID, Handle: agent.Handle, SponsorID: agent.SponsorID}

	t0 := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	strangerURI := "https://remote.test/users/mallory"
	followerURI := "https://remote.test/users/alice"

	// 1. Public stranger post mentioning @bob@remote.test must NOT authorize direct DM to @bob@remote.test.
	pubStrangerURI := "https://remote.test/notes/pub-stranger"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "pub-stranger", URI: pubStrangerURI, ActorURI: strangerURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "public", ConversationURI: pubStrangerURI, DirectlyAddressed: true,
		TrustTier: "stranger", Mentions: []string{"@agent_h5@example.test", "@bob@remote.test"},
		ContentText: "hey public", CreatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	dec, err := eng.EvaluateOutboundNote(ctx, "req-pub-stranger", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "dm to co-mentioned stranger", InReplyToURI: pubStrangerURI,
		Mentions: []string{"@mallory@remote.test", "@bob@remote.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "cold_dm_to_stranger" {
		t.Fatalf("expected cold_dm_to_stranger for public stranger co-mention, got dec=%+v err=%v", dec, err)
	}

	// 2. Direct stranger post mentioning @bob@remote.test must NOT authorize direct DM to @bob@remote.test.
	dmStrangerURI := "https://remote.test/notes/dm-stranger"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "dm-stranger", URI: dmStrangerURI, ActorURI: strangerURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: dmStrangerURI, DirectlyAddressed: true,
		TrustTier: "stranger", Mentions: []string{"@agent_h5@example.test", "@bob@remote.test"},
		ContentText: "hey dm", CreatedAt: t0.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-dm-stranger", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "dm to stranger's co-mention", InReplyToURI: dmStrangerURI,
		Mentions: []string{"@mallory@remote.test", "@bob@remote.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "cold_dm_to_stranger" {
		t.Fatalf("expected cold_dm_to_stranger for direct stranger co-mention, got dec=%+v err=%v", dec, err)
	}
	// Replying solely to the stranger author of the DM is still allowed.
	dec, err = eng.EvaluateOutboundNote(ctx, "req-dm-stranger-author", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "reply to author only", InReplyToURI: dmStrangerURI,
		Mentions: []string{"@mallory@remote.test"},
	})
	if err != nil || dec.Decision != "allowed" {
		t.Fatalf("expected reply to stranger DM author to be allowed, got dec=%+v err=%v", dec, err)
	}

	// 3. Direct follower group DM: Alice's subsequent reply must NOT reset silent Bob's anti-pester clock.
	groupConv := "https://remote.test/notes/group-follower-1"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "gf-1", URI: groupConv, ActorURI: followerURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: groupConv, DirectlyAddressed: true,
		TrustTier: "follower", Mentions: []string{"@agent_h5@example.test", "@bob@remote.test"},
		ContentText: "group 1", CreatedAt: t0.Add(2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	// Agent sends first reply mentioning Alice + Bob.
	if err := st.CreateNote(ctx, &store.Note{
		ID: "gf-out-1", URI: "https://example.test/notes/gf-out-1", ActorURI: cfg.ActorURI(agent.Handle),
		LocalActorID: agent.ID, Direction: "outbound", Visibility: "direct",
		InReplyToURI: groupConv, ConversationURI: groupConv,
		Mentions:    []string{"@alice@remote.test", "@bob@remote.test"},
		ContentText: "reply 1", CreatedAt: t0.Add(3 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	// Alice sends a follow-up in the group DM while Bob remains silent.
	gf2URI := "https://remote.test/notes/group-follower-2"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "gf-2", URI: gf2URI, ActorURI: followerURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", InReplyToURI: "https://example.test/notes/gf-out-1",
		ConversationURI: groupConv, DirectlyAddressed: true, TrustTier: "follower",
		Mentions:    []string{"@agent_h5@example.test", "@bob@remote.test"},
		ContentText: "group 2", CreatedAt: t0.Add(4 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	// Replying to Alice + silent Bob must be denied (Bob's unanswered count is still 1).
	dec, err = eng.EvaluateOutboundNote(ctx, "req-gf-silent-bob", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "pinging silent bob again", InReplyToURI: gf2URI,
		Mentions: []string{"@alice@remote.test", "@bob@remote.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
		t.Fatalf("expected max_unanswered_outbound_reached for silent co-participant Bob, got dec=%+v err=%v", dec, err)
	}
	// Replying to Alice alone is allowed because Alice spoke at t0+4m.
	dec, err = eng.EvaluateOutboundNote(ctx, "req-gf-alice-only", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "replying to alice", InReplyToURI: gf2URI,
		Mentions: []string{"@alice@remote.test"},
	})
	if err != nil || dec.Decision != "allowed" {
		t.Fatalf("expected reply to Alice alone to be allowed, got dec=%+v err=%v", dec, err)
	}
}

func TestEvaluateOutboundNoteAntiPesterFabricatedReplyAndAliases(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Scheme: "https", HostDomain: "example.test", AccountDomain: "example.test"}
	eng := governance.NewEngine(st, cfg, sealer, nil)

	gov := store.DefaultAgentGovernance()
	gov.AllowColdDMs = true
	gov.MaxUnansweredOutbound = 1
	agent := setupGovernanceAgent(t, st, eng, "agent_m11", gov)
	p := &auth.Principal{ActorID: agent.ID, Handle: agent.Handle, SponsorID: agent.SponsorID}

	aliceURI := "https://remote.test/users/alice"
	if err := st.UpsertRemoteActor(ctx, &store.RemoteActor{
		URI: aliceURI, Handle: "@alice@alias.example", Domain: "remote.test",
		InboxURI: "https://remote.test/inbox",
	}); err != nil {
		t.Fatal(err)
	}

	t0 := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	// Earlier unanswered outbound DM mentioning Alice's alias handle.
	if err := st.CreateNote(ctx, &store.Note{
		ID: "out-alias-1", URI: "https://example.test/notes/out-alias-1",
		ActorURI: cfg.ActorURI(agent.Handle), LocalActorID: agent.ID,
		Direction: "outbound", Visibility: "direct", ConversationURI: "https://example.test/notes/out-alias-1",
		Mentions: []string{"@alice@alias.example"}, ContentText: "first cold dm", CreatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Fabricated InReplyToURI must fall back to global anti-pester and deny.
	dec, err := eng.EvaluateOutboundNote(ctx, "req-fake-reply", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "bypass attempt", InReplyToURI: "https://evil.test/fake-note-999",
		Mentions: []string{"@alice@alias.example"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
		t.Fatalf("expected fabricated InReplyToURI to fall back to global anti-pester, got dec=%+v err=%v", dec, err)
	}

	// 2. Replying to an unrelated inbound note from Bob while mentioning Alice (not in Bob's note) must fall back to global anti-pester.
	bobNoteURI := "https://remote.test/notes/bob-only"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "bob-only", URI: bobNoteURI, ActorURI: "https://remote.test/users/bob", RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: bobNoteURI, DirectlyAddressed: true,
		TrustTier: "follower", Mentions: []string{"@agent_m11@example.test"},
		ContentText: "hi from bob", CreatedAt: t0.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-unrelated-parent", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "sneaking alice into bob's thread", InReplyToURI: bobNoteURI,
		Mentions: []string{"@bob@remote.test", "@alice@alias.example"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
		t.Fatalf("expected unrelated parent to fall back to global anti-pester for Alice, got dec=%+v err=%v", dec, err)
	}

	// 3. Handle alias evasion: Alice's inbound note is from aliceURI (cached handle @alice@alias.example),
	//    agent already sent an unanswered reply mentioning @alice@alias.example in conv-alias,
	//    now tries to send a second DM mentioning @alice@remote.test -> must be denied via alias lookup.
	convAlias := "https://remote.test/notes/conv-alias-in"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "conv-alias-in", URI: convAlias, ActorURI: aliceURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: convAlias, DirectlyAddressed: true,
		TrustTier: "follower", ContentText: "hi", CreatedAt: t0.Add(2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNote(ctx, &store.Note{
		ID: "conv-alias-out", URI: "https://example.test/notes/conv-alias-out",
		ActorURI: cfg.ActorURI(agent.Handle), LocalActorID: agent.ID,
		Direction: "outbound", Visibility: "direct", InReplyToURI: convAlias, ConversationURI: convAlias,
		Mentions: []string{"@alice@alias.example"}, ContentText: "reply 1", CreatedAt: t0.Add(3 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-alias-evasion", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "reply 2 with host alias", InReplyToURI: convAlias,
		Mentions: []string{"@alice@remote.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
		t.Fatalf("expected alias evasion to be denied with max_unanswered_outbound_reached, got dec=%+v err=%v", dec, err)
	}
}

func TestEvaluateOutboundNoteRound2Hardening(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Scheme: "https", HostDomain: "example.test", AccountDomain: "example.test"}
	eng := governance.NewEngine(st, cfg, sealer, nil)

	gov := store.DefaultAgentGovernance()
	gov.AllowColdDMs = false
	gov.MaxUnansweredOutbound = 1
	allowFollowers := true
	gov.AllowFollowersPosts = &allowFollowers
	agent := setupGovernanceAgent(t, st, eng, "agent_r2", gov)
	p := &auth.Principal{ActorID: agent.ID, Handle: agent.Handle, SponsorID: agent.SponsorID}

	t0 := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Microsecond)
	aliceURI := "https://ap.remote.test/users/alice"
	malloryURI := "https://remote.test/users/mallory"

	if err := st.UpsertRemoteActor(ctx, &store.RemoteActor{
		URI: aliceURI, Handle: "@alice@remote.test", Domain: "ap.remote.test",
		InboxURI: "https://ap.remote.test/inbox",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertFollow(ctx, &store.Follow{
		ID: "f-alice-r2", LocalActorID: agent.ID, RemoteActorURI: aliceURI,
		Direction: "inbound", State: "accepted",
	}); err != nil {
		t.Fatal(err)
	}

	// --- H4: Cross-conversation silent co-mention anti-pester ---
	conv1 := "https://ap.remote.test/notes/group-1"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r2-g1-in", URI: conv1, ActorURI: aliceURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: conv1, DirectlyAddressed: true,
		TrustTier: "follower", Mentions: []string{"@agent_r2@example.test", "@bob@remote.test"},
		ContentText: "group 1", CreatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	// Agent already sent 1 unanswered DM mentioning silent Bob in conv1.
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r2-g1-out", URI: "https://example.test/notes/r2-g1-out", ActorURI: cfg.ActorURI(agent.Handle),
		LocalActorID: agent.ID, Direction: "outbound", Visibility: "direct",
		InReplyToURI: conv1, ConversationURI: conv1,
		Mentions:    []string{"@alice@remote.test", "@bob@remote.test"},
		ContentText: "reply in group 1", CreatedAt: t0.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	// Alice opens a brand-new group DM conv2 mentioning silent Bob again.
	conv2 := "https://ap.remote.test/notes/group-2"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r2-g2-in", URI: conv2, ActorURI: aliceURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: conv2, DirectlyAddressed: true,
		TrustTier: "follower", Mentions: []string{"@agent_r2@example.test", "@bob@remote.test"},
		ContentText: "group 2", CreatedAt: t0.Add(2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	// Replying to Alice + silent Bob in conv2 must fall back to global anti-pester for Bob and deny.
	dec, err := eng.EvaluateOutboundNote(ctx, "req-h4-cross-conv", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "pinging silent bob in new thread", InReplyToURI: conv2,
		Mentions: []string{"@alice@remote.test", "@bob@remote.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
		t.Fatalf("H4: expected cross-conversation silent co-mention to be denied, got dec=%+v err=%v", dec, err)
	}
	// Replying to Alice alone in conv2 is allowed because Alice spoke in conv2.
	dec, err = eng.EvaluateOutboundNote(ctx, "req-h4-alice-only", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "replying to alice in conv2", InReplyToURI: conv2,
		Mentions: []string{"@alice@remote.test"},
	})
	if err != nil || dec.Decision != "allowed" {
		t.Fatalf("H4: expected reply to Alice alone in conv2 to be allowed, got dec=%+v err=%v", dec, err)
	}

	// --- M4: followers-visibility co-mention restrictions ---
	strangerPub := "https://remote.test/notes/mallory-pub"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r2-stranger-pub", URI: strangerPub, ActorURI: malloryURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "public", ConversationURI: strangerPub, DirectlyAddressed: true,
		TrustTier: "stranger", Mentions: []string{"@agent_r2@example.test", "@carol@remote.test"},
		ContentText: "stranger public", CreatedAt: t0.Add(3 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-m4-stranger-pub", p, agent, governance.OutboundCheckRequest{
		Visibility: "followers", ContentText: "followers reply to stranger co-mention", InReplyToURI: strangerPub,
		Mentions: []string{"@mallory@remote.test", "@carol@remote.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "cold_mention_to_non_follower" {
		t.Fatalf("M4: expected cold_mention_to_non_follower from stranger public post, got dec=%+v err=%v", dec, err)
	}

	followerPub := "https://ap.remote.test/notes/alice-pub"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r2-follower-pub", URI: followerPub, ActorURI: aliceURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "public", ConversationURI: followerPub, DirectlyAddressed: true,
		TrustTier: "follower", Mentions: []string{"@agent_r2@example.test", "@carol@remote.test"},
		ContentText: "follower public", CreatedAt: t0.Add(4 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-m4-follower-pub", p, agent, governance.OutboundCheckRequest{
		Visibility: "followers", ContentText: "followers reply to public post co-mention", InReplyToURI: followerPub,
		Mentions: []string{"@alice@remote.test", "@carol@remote.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "cold_mention_to_non_follower" {
		t.Fatalf("M4: expected cold_mention_to_non_follower from follower public post, got dec=%+v err=%v", dec, err)
	}

	followerOnly := "https://ap.remote.test/notes/alice-followers"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r2-follower-only", URI: followerOnly, ActorURI: aliceURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "followers", ConversationURI: followerOnly, DirectlyAddressed: true,
		TrustTier: "follower", Mentions: []string{"@agent_r2@example.test", "@carol@remote.test"},
		ContentText: "follower-only post", CreatedAt: t0.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-m4-follower-only", p, agent, governance.OutboundCheckRequest{
		Visibility: "followers", ContentText: "followers reply to follower-only co-mention", InReplyToURI: followerOnly,
		Mentions: []string{"@alice@remote.test", "@carol@remote.test"},
	})
	if err != nil || dec.Decision != "allowed" {
		t.Fatalf("M4: expected followers reply to follower-only co-mention to be allowed, got dec=%+v err=%v", dec, err)
	}

	// --- M6: Symmetric split-domain aliases & lookupURI ---
	// Reverse order: earlier unanswered outbound DM used @alice@ap.remote.test (host domain),
	// now agent tries @alice@remote.test (WebFinger handle domain) -> must be denied.
	convSplit := "https://ap.remote.test/notes/conv-split-1"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r2-split-in", URI: convSplit, ActorURI: aliceURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: convSplit, DirectlyAddressed: true,
		TrustTier: "follower", ContentText: "hi split", CreatedAt: t0.Add(6 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	// First reply using split host alias @alice@ap.remote.test (where targetURI == "" and lookupURI = parent.ActorURI) is allowed.
	dec, err = eng.EvaluateOutboundNote(ctx, "req-m6-first-host", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "reply 1 using host alias", InReplyToURI: convSplit,
		Mentions: []string{"@alice@ap.remote.test"},
	})
	if err != nil || dec.Decision != "allowed" {
		t.Fatalf("M6: expected first reply via host alias to be allowed, got dec=%+v err=%v", dec, err)
	}
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r2-split-out-1", URI: "https://example.test/notes/r2-split-out-1",
		ActorURI: cfg.ActorURI(agent.Handle), LocalActorID: agent.ID,
		Direction: "outbound", Visibility: "direct", InReplyToURI: convSplit, ConversationURI: convSplit,
		Mentions: []string{"@alice@ap.remote.test"}, ContentText: "reply 1 using host alias", CreatedAt: t0.Add(7 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	// Second reply alternating to @alice@remote.test must be denied!
	dec, err = eng.EvaluateOutboundNote(ctx, "req-m6-reverse-alias", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "reply 2 using webfinger handle", InReplyToURI: convSplit,
		Mentions: []string{"@alice@remote.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
		t.Fatalf("M6: expected reverse split-domain alias (@alice@ap.remote.test -> @alice@remote.test) to be denied, got dec=%+v err=%v", dec, err)
	}
}

func TestEvaluateOutboundNoteRound3SplitDomainAndSelfChainedAntiPester(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Scheme: "https", HostDomain: "example.test", AccountDomain: "example.test"}
	eng := governance.NewEngine(st, cfg, sealer, nil)

	gov := store.DefaultAgentGovernance()
	gov.AllowColdDMs = false
	gov.MaxUnansweredOutbound = 1
	agent := setupGovernanceAgent(t, st, eng, "agent_r3", gov)
	p := &auth.Principal{ActorID: agent.ID, Handle: agent.Handle, SponsorID: agent.SponsorID}

	t0 := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Microsecond)

	// --- M3 Part 1: Split-domain @user@actor_host lookup when parent == nil ---
	aliceURI := "https://ap.split.test/users/alice"
	danaURI := "https://ap.port.test:8443/users/dana"
	impostorURI := "https://ap.split.test/users/impostor"
	for _, ra := range []*store.RemoteActor{
		{
			URI: aliceURI, Handle: "@alice@split.test", Domain: "ap.split.test",
			InboxURI: "https://ap.split.test/inbox", FetchedAt: t0,
		},
		{
			URI: danaURI, Handle: "@dana@port.test", Domain: "ap.port.test",
			InboxURI: "https://ap.port.test:8443/inbox", FetchedAt: t0,
		},
		{
			// Handle claims @victim@other.test on ap.split.test, but URI path ends in /impostor (not /victim).
			URI: impostorURI, Handle: "@victim@other.test", Domain: "ap.split.test",
			InboxURI: "https://ap.split.test/inbox", FetchedAt: t0.Add(time.Second),
		},
	} {
		if err := st.UpsertRemoteActor(ctx, ra); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []*store.Follow{
		{ID: "f-r3-alice", LocalActorID: agent.ID, RemoteActorURI: aliceURI, Direction: "inbound", State: "accepted"},
		{ID: "f-r3-dana", LocalActorID: agent.ID, RemoteActorURI: danaURI, Direction: "inbound", State: "accepted"},
		{ID: "f-r3-impostor", LocalActorID: agent.ID, RemoteActorURI: impostorURI, Direction: "inbound", State: "accepted"},
	} {
		if err := st.UpsertFollow(ctx, f); err != nil {
			t.Fatal(err)
		}
	}

	// Top-level DM (parent == nil) to follower Alice via her ActivityPub host handle @alice@ap.split.test must resolve aliceURI and be allowed.
	dec, err := eng.EvaluateOutboundNote(ctx, "req-r3-split-top-allow", p, agent, governance.OutboundCheckRequest{
		Visibility:  "direct",
		ContentText: "hello via actor host handle",
		Mentions:    []string{"@alice@ap.split.test"},
	})
	if err != nil || dec.Decision != "allowed" {
		t.Fatalf("M3: expected top-level DM via split actor-host handle to be allowed, got dec=%+v err=%v", dec, err)
	}

	// Top-level DM with explicit port handle @dana@ap.port.test:8443 (where Domain is ap.port.test) must resolve danaURI via ph.Host fallback.
	dec, err = eng.EvaluateOutboundNote(ctx, "req-r3-split-port-allow", p, agent, governance.OutboundCheckRequest{
		Visibility:  "direct",
		ContentText: "hello via actor host:port handle",
		Mentions:    []string{"@dana@ap.port.test:8443"},
	})
	if err != nil || dec.Decision != "allowed" {
		t.Fatalf("M3: expected top-level DM via split actor-host:port handle to be allowed, got dec=%+v err=%v", dec, err)
	}

	// Mismatched URI path (/users/impostor) must fail mentionMatchesActorURI for @victim@ap.split.test.
	dec, err = eng.EvaluateOutboundNote(ctx, "req-r3-split-impostor", p, agent, governance.OutboundCheckRequest{
		Visibility:  "direct",
		ContentText: "hello victim",
		Mentions:    []string{"@victim@ap.split.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "cold_dm_to_stranger" {
		t.Fatalf("M3: expected mismatched URI path not to resolve @victim@ap.split.test, got dec=%+v err=%v", dec, err)
	}

	// Persist unanswered top-level DM to @alice@split.test, then verify a second top-level DM (parent == nil)
	// alternating to @alice@ap.split.test is denied by global anti-pester!
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r3-top-out-1", URI: "https://example.test/notes/r3-top-out-1",
		ActorURI: cfg.ActorURI(agent.Handle), LocalActorID: agent.ID,
		Direction: "outbound", Visibility: "direct", ConversationURI: "https://example.test/notes/r3-top-out-1",
		Mentions: []string{"@alice@split.test"}, ContentText: "first top-level dm", CreatedAt: t0.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-r3-split-top-pester", p, agent, governance.OutboundCheckRequest{
		Visibility:  "direct",
		ContentText: "second top-level dm alternating to actor host",
		Mentions:    []string{"@alice@ap.split.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
		t.Fatalf("M3: expected second top-level DM via @alice@ap.split.test to hit max_unanswered_outbound_reached, got dec=%+v err=%v", dec, err)
	}

	// --- M3 Part 2: Self-chained ownParent anti-pester across two conversations ---
	bobURI := "https://ap.split.test/users/bob"
	if err := st.UpsertRemoteActor(ctx, &store.RemoteActor{
		URI: bobURI, Handle: "@bob@split.test", Domain: "ap.split.test",
		InboxURI: "https://ap.split.test/inbox", FetchedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}

	// Conversation A: Bob messages agent at t0+2m, agent sends 1 unanswered reply convAOut1 at t0+3m.
	convA := "https://ap.split.test/notes/conv-a-in"
	convAOut1 := "https://example.test/notes/conv-a-out-1"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r3-conva-in", URI: convA, ActorURI: bobURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: convA, DirectlyAddressed: true,
		TrustTier: "follower", ContentText: "hello in conv A", CreatedAt: t0.Add(2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r3-conva-out-1", URI: convAOut1, ActorURI: cfg.ActorURI(agent.Handle), LocalActorID: agent.ID,
		Direction: "outbound", Visibility: "direct", InReplyToURI: convA, ConversationURI: convA,
		Mentions: []string{"@bob@split.test"}, ContentText: "reply 1 in conv A", CreatedAt: t0.Add(3 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Conversation B: Bob speaks MORE RECENTLY at t0+4m in a separate conversation convB.
	convB := "https://ap.split.test/notes/conv-b-in"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r3-convb-in", URI: convB, ActorURI: bobURI, RecipientActorID: agent.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: convB, DirectlyAddressed: true,
		TrustTier: "follower", ContentText: "separate topic in conv B", CreatedAt: t0.Add(4 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Self-chaining onto convAOut1 in convA (both with ConversationURI pre-populated as PublishNote does,
	// and without ConversationURI, and even alternating to @bob@ap.split.test) MUST stay scoped to convA
	// and be DENIED despite Bob's newer message in convB!
	for _, tc := range []struct {
		name    string
		convURI string
		mention string
	}{
		{name: "with_conv_uri_and_webfinger_handle", convURI: convA, mention: "@bob@split.test"},
		{name: "without_conv_uri_and_actor_host_handle", convURI: "", mention: "@bob@ap.split.test"},
		{name: "spoofed_conv_b_uri_on_own_parent_in_conv_a", convURI: convB, mention: "@bob@split.test"},
	} {
		dec, err = eng.EvaluateOutboundNote(ctx, "req-r3-ownparent-"+tc.name, p, agent, governance.OutboundCheckRequest{
			Visibility:      "direct",
			ContentText:     "self-chained double text in conv A",
			InReplyToURI:    convAOut1,
			ConversationURI: tc.convURI,
			Mentions:        []string{tc.mention},
		})
		if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
			t.Fatalf("M3 (%s): expected self-chained reply in convA to stay scoped to convA and deny, got dec=%+v err=%v", tc.name, dec, err)
		}
	}

	// Meanwhile, replying in convB is allowed; and with MaxUnansweredOutbound=2, self-chaining a 2nd message in convB
	// stays scoped to convB (allowed at 1 < 2, denied at 2 >= 2) without counting convA's unanswered message!
	agent.Governance.MaxUnansweredOutbound = 2
	convBOut1 := "https://example.test/notes/conv-b-out-1"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r3-convb-out-1", URI: convBOut1, ActorURI: cfg.ActorURI(agent.Handle), LocalActorID: agent.ID,
		Direction: "outbound", Visibility: "direct", InReplyToURI: convB, ConversationURI: convB,
		Mentions: []string{"@bob@split.test"}, ContentText: "reply 1 in conv B", CreatedAt: t0.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-r3-convb-self-2", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "self-chained follow-up 2 in conv B",
		InReplyToURI: convBOut1, ConversationURI: convB, Mentions: []string{"@bob@ap.split.test"},
	})
	if err != nil || dec.Decision != "allowed" {
		t.Fatalf("M3: expected 2nd message (self-chained) in convB with MaxUnansweredOutbound=2 to be allowed, got dec=%+v err=%v", dec, err)
	}
	convBOut2 := "https://example.test/notes/conv-b-out-2"
	if err := st.CreateNote(ctx, &store.Note{
		ID: "r3-convb-out-2", URI: convBOut2, ActorURI: cfg.ActorURI(agent.Handle), LocalActorID: agent.ID,
		Direction: "outbound", Visibility: "direct", InReplyToURI: convBOut1, ConversationURI: convB,
		Mentions: []string{"@bob@ap.split.test"}, ContentText: "reply 2 in conv B", CreatedAt: t0.Add(6 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-r3-convb-self-3", p, agent, governance.OutboundCheckRequest{
		Visibility: "direct", ContentText: "self-chained follow-up 3 in conv B",
		InReplyToURI: convBOut2, ConversationURI: convB, Mentions: []string{"@bob@split.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "max_unanswered_outbound_reached" {
		t.Fatalf("M3: expected 3rd self-chained message in convB to be denied, got dec=%+v err=%v", dec, err)
	}
}

func TestEvaluateOutboundNoteAndFollowAllowedDomainsLocalExemption(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Scheme: "https", HostDomain: "ap.example.test", AccountDomain: "example.test"}
	eng := governance.NewEngine(st, cfg, sealer, nil)

	gov := store.DefaultAgentGovernance()
	gov.AllowedDomains = []string{"partner.example"}
	gov.AllowColdDMs = true
	gov.AllowPublicPosts = true
	gov.AllowSelfFollow = true
	agent := setupGovernanceAgent(t, st, eng, "agent_local_exempt", gov)
	p := &auth.Principal{
		ActorID:   agent.ID,
		Handle:    agent.Handle,
		SponsorID: agent.SponsorID,
		Scopes:    map[string]bool{"post": true, "manage_follows": true},
	}

	// 1. Same-instance local mentions (AccountDomain and HostDomain) are exempt from AllowedDomains.
	for _, localHandle := range []string{"@bob@example.test", "@bob@ap.example.test"} {
		dec, err := eng.EvaluateOutboundNote(ctx, "req-loc-ok", p, agent, governance.OutboundCheckRequest{
			Visibility:  "direct",
			ContentText: "hello local " + localHandle,
			Mentions:    []string{localHandle},
		})
		if err != nil || dec.Decision != "allowed" {
			t.Fatalf("expected local handle %s allowed despite external AllowedDomains, got dec=%+v err=%v", localHandle, dec, err)
		}
		if err := eng.EvaluateFollow(ctx, "req-fol-loc-ok", p, agent, localHandle, "actor.follow"); err != nil {
			t.Fatalf("expected local follow %s allowed despite external AllowedDomains, got err=%v", localHandle, err)
		}
	}

	// 2. External allowed domain passes; external non-allowed domain is denied.
	dec, err := eng.EvaluateOutboundNote(ctx, "req-ext-ok", p, agent, governance.OutboundCheckRequest{
		Visibility:  "public",
		ContentText: "hello partner",
		Mentions:    []string{"@alice@partner.example"},
	})
	if err != nil || dec.Decision != "allowed" {
		t.Fatalf("expected partner.example allowed, got dec=%+v err=%v", dec, err)
	}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-ext-deny", p, agent, governance.OutboundCheckRequest{
		Visibility:  "public",
		ContentText: "hello outsider",
		Mentions:    []string{"@alice@outsider.example"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "target_domain_not_in_sandbox_allowlist" {
		t.Fatalf("expected outsider.example denied by allowlist, got dec=%+v err=%v", dec, err)
	}
	if err := eng.EvaluateFollow(ctx, "req-fol-ext-deny", p, agent, "@alice@outsider.example", "actor.follow"); err == nil {
		t.Fatal("expected external follow outside AllowedDomains to fail")
	}

	// 3. BlockedHandles still blocks same-instance local targets.
	agent.Governance.BlockedHandles = []string{"@bob@example.test"}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-loc-bh", p, agent, governance.OutboundCheckRequest{
		Visibility:  "direct",
		ContentText: "hello blocked bob",
		Mentions:    []string{"@bob@example.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "target_handle_blocked" {
		t.Fatalf("expected local BlockedHandles to deny, got dec=%+v err=%v", dec, err)
	}
	if err := eng.EvaluateFollow(ctx, "req-fol-loc-bh", p, agent, "@bob@example.test", "actor.follow"); err == nil {
		t.Fatal("expected local follow blocked by BlockedHandles to fail")
	}

	// 4. BlockedDomains still blocks same-instance local targets.
	agent.Governance.BlockedHandles = nil
	agent.Governance.BlockedDomains = []string{"example.test"}
	dec, err = eng.EvaluateOutboundNote(ctx, "req-loc-bd", p, agent, governance.OutboundCheckRequest{
		Visibility:  "direct",
		ContentText: "hello blocked local domain",
		Mentions:    []string{"@bob@example.test"},
	})
	if err != nil || dec.Decision != "denied" || dec.Reason != "target_domain_blocked" {
		t.Fatalf("expected local BlockedDomains to deny, got dec=%+v err=%v", dec, err)
	}
	if err := eng.EvaluateFollow(ctx, "req-fol-loc-bd", p, agent, "@bob@example.test", "actor.follow"); err == nil {
		t.Fatal("expected local follow blocked by BlockedDomains to fail")
	}
}
