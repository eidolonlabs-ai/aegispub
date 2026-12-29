package governance_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

func TestRecordAuditCapturesMultiHopDelegationChain(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "gov.db"))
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
