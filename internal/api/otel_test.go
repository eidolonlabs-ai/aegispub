package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestOTelHealthFilterTraceparentAndDomainSpans(t *testing.T) {
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	prevTP := otel.GetTracerProvider()
	prevProp := otel.GetTextMapPropagator()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(prevTP)
		otel.SetTextMapPropagator(prevProp)
	})

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	instA := newTestInstance(t, whSrv.URL, "wh-secret-test")
	defer instA.cleanup()
	instB := newTestInstance(t, "", "")
	defer instB.cleanup()

	// 1. /healthz and /readyz must be filtered out of OTel spans.
	for _, path := range []string{"/healthz", "/readyz"} {
		resp, err := http.Get(instA.srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d", path, resp.StatusCode)
		}
	}
	if got := len(sr.Ended()); got != 0 {
		t.Fatalf("expected 0 spans for health probes, got %d", got)
	}

	// 2. Upstream W3C traceparent header stitches into child span + governance RecordAudit attributes/event.
	const upstreamTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const upstreamSpanID = "00f067aa0ba902b7"
	spBody, _ := json.Marshal(map[string]any{
		"id":           "sp-otel-1",
		"display_name": "OTel Sponsor",
	})
	req, _ := http.NewRequest(http.MethodPost, instA.srv.URL+"/api/v1/sponsors", bytes.NewReader(spBody))
	req.Header.Set("Authorization", "Bearer "+instA.admin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("traceparent", "00-"+upstreamTraceID+"-"+upstreamSpanID+"-01")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/v1/sponsors: %v", err)
	}
	var sponsorOut struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&sponsorOut)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || sponsorOut.ID == "" {
		t.Fatalf("POST /api/v1/sponsors status=%d id=%q", resp.StatusCode, sponsorOut.ID)
	}
	if got := resp.Header.Get("X-Trace-Id"); got != upstreamTraceID {
		t.Fatalf("expected X-Trace-Id=%s, got %q", upstreamTraceID, got)
	}

	ended := sr.Ended()
	if len(ended) == 0 {
		t.Fatal("expected HTTP span for POST /api/v1/sponsors")
	}
	httpSpan := ended[len(ended)-1]
	if got := httpSpan.SpanContext().TraceID().String(); got != upstreamTraceID {
		t.Fatalf("expected stitched trace_id %s, got %s", upstreamTraceID, got)
	}
	if got := httpSpan.Parent().SpanID().String(); got != upstreamSpanID {
		t.Fatalf("expected parent span_id %s, got %s", upstreamSpanID, got)
	}

	foundAction, foundReqID := false, false
	for _, kv := range httpSpan.Attributes() {
		if string(kv.Key) == "aegis.action" && kv.Value.AsString() == "sponsor.create" {
			foundAction = true
		}
		if string(kv.Key) == "aegis.request_id" && kv.Value.AsString() != "" {
			foundReqID = true
		}
	}
	if !foundAction {
		t.Fatalf("expected aegis.action=sponsor.create attribute on span, got %v", httpSpan.Attributes())
	}
	if !foundReqID {
		t.Fatalf("expected aegis.request_id attribute on span, got %v", httpSpan.Attributes())
	}
	if len(httpSpan.Events()) == 0 || httpSpan.Events()[0].Name != "aegis.audit" {
		t.Fatalf("expected aegis.audit event on span, got %v", httpSpan.Events())
	}

	// 3. Federated Follow exercises both aegispub.delivery and aegispub.inbox.process domain spans.
	ariaTok, _ := provision(t, instA, map[string]any{"handle": "aria", "kind": "agent", "sponsor_id": sponsorOut.ID, "mint_token": true})
	_, _ = provision(t, instB, map[string]any{"handle": "alice", "kind": "human", "mint_token": true})
	aliceHandle := "@alice@" + instB.cfg.AccountDomain

	fresp, fdata := doJSON(t, http.MethodPost, instA.srv.URL+"/api/v1/actors/aria/follow", ariaTok, map[string]any{"target_handle": aliceHandle})
	if fresp.StatusCode != http.StatusAccepted {
		t.Fatalf("aria follow alice: %d %s", fresp.StatusCode, fdata)
	}
	drainAll(t, instA, instB)

	var foundDelivery, foundInbox bool
	for _, s := range sr.Ended() {
		switch s.Name() {
		case "aegispub.delivery":
			foundDelivery = true
		case "aegispub.inbox.process":
			for _, kv := range s.Attributes() {
				if string(kv.Key) == "aegis.activity_type" && kv.Value.AsString() == "Follow" {
					foundInbox = true
				}
			}
		}
	}
	if !foundDelivery {
		t.Fatal("expected aegispub.delivery span from delivery worker")
	}
	if !foundInbox {
		t.Fatal("expected aegispub.inbox.process span with aegis.activity_type=Follow")
	}

	// 4. MCP list_my_followers & read_my_inbox enrich remote handles and attach mcp.tool.name on OTel spans.
	aliceTok, _ := provision(t, instB, map[string]any{"handle": "bob", "kind": "human", "mint_token": true})
	ariaHandle := "@aria@" + instA.cfg.AccountDomain
	_, _ = doJSON(t, http.MethodPost, instB.srv.URL+"/api/v1/actors/bob/follow", aliceTok, map[string]any{"target_handle": ariaHandle})
	drainAll(t, instA, instB)
	_, _ = doJSON(t, http.MethodPost, instB.srv.URL+"/api/v1/actors/bob/notes", aliceTok, map[string]any{
		"visibility": "direct",
		"content":    ariaHandle + " ping via federation",
	})
	drainAll(t, instA, instB)

	mresp, mdata := doJSON(t, http.MethodPost, instA.srv.URL+"/mcp", ariaTok, map[string]any{
		"jsonrpc": "2.0", "id": 41, "method": "tools/call",
		"params": map[string]any{"name": "list_my_followers", "arguments": map[string]any{}},
	})
	if mresp.StatusCode != http.StatusOK || !strings.Contains(string(mdata), "@bob@"+instB.cfg.AccountDomain) {
		t.Fatalf("expected enriched remote_handle in MCP list_my_followers, got %d %s", mresp.StatusCode, mdata)
	}

	iresp, idata := doJSON(t, http.MethodPost, instA.srv.URL+"/mcp", ariaTok, map[string]any{
		"jsonrpc": "2.0", "id": 42, "method": "tools/call",
		"params": map[string]any{"name": "read_my_inbox", "arguments": map[string]any{"limit": 5}},
	})
	if iresp.StatusCode != http.StatusOK || !strings.Contains(string(idata), "sender_handle") || !strings.Contains(string(idata), "@bob@"+instB.cfg.AccountDomain) {
		t.Fatalf("expected enriched sender_handle in MCP read_my_inbox, got %d %s", iresp.StatusCode, idata)
	}

	foundMCPToolSpan, foundWebhookSpan := false, false
	for _, s := range sr.Ended() {
		if s.Name() == "aegispub.webhook.deliver" {
			foundWebhookSpan = true
		}
		for _, kv := range s.Attributes() {
			if string(kv.Key) == "mcp.tool.name" && kv.Value.AsString() == "read_my_inbox" {
				foundMCPToolSpan = true
			}
		}
	}
	if !foundMCPToolSpan {
		t.Fatal("expected mcp.tool.name=read_my_inbox attribute on MCP HTTP span")
	}
	if !foundWebhookSpan {
		t.Fatal("expected aegispub.webhook.deliver span from webhook dispatcher")
	}
}
