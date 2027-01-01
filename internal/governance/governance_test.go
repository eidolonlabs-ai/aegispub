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
		Mentions: []string{"@agent_a@example.test", "@agent_b@example.test", "@bob@remote.test"},
		ContentText: "hello group", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNote(ctx, &store.Note{
		ID: "copy-b", URI: groupURI, ActorURI: aliceURI, RecipientActorID: agentB.ID,
		Direction: "inbound", Visibility: "direct", ConversationURI: groupURI, DirectlyAddressed: true,
		Mentions: []string{"@agent_a@example.test", "@agent_b@example.test", "@bob@remote.test"},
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
