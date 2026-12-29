package api_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
)

func TestMultiHopOBODelegationEndToEndRESTMCPAuditAndOTel(t *testing.T) {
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

	// Spin up an RS256 OIDC IdP with discovery + JWKS (simulating Keycloak 26.8 Token Exchange).
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "kc-multihop-kid"
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   idp.URL,
				"jwks_uri": idp.URL + "/jwks.json",
			})
		case "/jwks.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
					"n": base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	inst := newTestInstanceWith(t, testOpts{
		issuers: []config.OIDCIssuerConfig{{
			Name:      "keycloak-test",
			IssuerURL: idp.URL,
			Audience:  "aegispub",
		}},
		idpClient: idp.Client(),
	})
	defer inst.cleanup()

	signJWT := func(claims jwt.MapClaims) string {
		claims["iss"] = idp.URL
		if _, ok := claims["aud"]; !ok {
			claims["aud"] = "aegispub"
		}
		claims["exp"] = time.Now().Add(5 * time.Minute).Unix()
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// Register human sponsor + agent with oidc_client_id = agent-research.
	resp, body := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/sponsors", inst.admin, map[string]any{
		"external_ref": "kc-human-mark",
		"display_name": "Mark",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create sponsor: %d %s", resp.StatusCode, body)
	}
	var spOut struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &spOut); err != nil || spOut.ID == "" {
		t.Fatalf("decode sponsor id: %v body=%s", err, body)
	}
	resp, body = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors", inst.admin, map[string]any{
		"handle":         "research",
		"display_name":   "Research Agent",
		"actor_type":     "agent",
		"sponsor_id":     spOut.ID,
		"autonomy_mode":  "bounded_autonomous",
		"oidc_client_id": "agent-research",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create actor: %d %s", resp.StatusCode, body)
	}

	// Mint a 2-hop RFC 8693 OBO JWT: Human (kc-human-mark) -> agent-chief-of-staff -> agent-research -> AegisPub.
	oboToken := signJWT(jwt.MapClaims{
		"sub":   "kc-human-mark",
		"scope": "post read_inbox",
		"act": map[string]any{
			"client_id": "agent-research",
			"act": map[string]any{
				"client_id": "agent-chief-of-staff",
			},
		},
	})

	// 1. Audience mismatch must be rejected (no token passthrough).
	wrongAudToken := signJWT(jwt.MapClaims{
		"sub":   "kc-human-mark",
		"aud":   "some-other-service",
		"scope": "post",
		"act":   map[string]any{"client_id": "agent-research"},
	})
	resp, _ = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", wrongAudToken, map[string]any{
		"content":    "should fail",
		"visibility": "public",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong audience token, got %d", resp.StatusCode)
	}

	// 2. REST POST /api/v1/actors/me/notes with 2-hop OBO JWT.
	sr.Reset()
	resp, body = doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/me/notes", oboToken, map[string]any{
		"content":    "Delegated multi-hop note",
		"visibility": "public",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("REST multi-hop OBO post failed: %d %s", resp.StatusCode, body)
	}

	// Verify audit_logs persisted the chronological delegation chain.
	events, err := inst.store.ListAuditEvents(context.Background(), spOut.ID, "", 20)
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	foundAuditChain := false
	for _, ev := range events {
		if ev.AuthMode == "oidc_obo" && strings.Contains(string(ev.DiffJSON), `"agent-chief-of-staff","agent-research"`) &&
			strings.Contains(string(ev.DiffJSON), `"delegation_subject":"kc-human-mark"`) {
			foundAuditChain = true
			break
		}
	}
	if !foundAuditChain {
		t.Fatalf("expected audit_logs entry with chronological delegation_chain, got %+v", events)
	}

	// Verify REST OTel span captured aegis.delegation_chain and aegis.delegation_depth=2.
	assertSpanHasDelegation(t, sr.Ended(), []string{"agent-chief-of-staff", "agent-research"}, 2)

	// 3. MCP POST /mcp tools/call (read_my_inbox) with 2-hop OBO JWT.
	sr.Reset()
	resp, body = doJSON(t, http.MethodPost, inst.srv.URL+"/mcp", oboToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      42,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "read_my_inbox",
			"arguments": map[string]any{"limit": 5},
		},
	})
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), `"error"`) {
		t.Fatalf("MCP multi-hop OBO read_my_inbox failed: %d %s", resp.StatusCode, body)
	}
	assertSpanHasDelegation(t, sr.Ended(), []string{"agent-chief-of-staff", "agent-research"}, 2)
}

func assertSpanHasDelegation(t *testing.T, spans []sdktrace.ReadOnlySpan, wantChain []string, wantDepth int64) {
	t.Helper()
	for _, sp := range spans {
		var gotChain []string
		var gotDepth int64
		for _, kv := range sp.Attributes() {
			switch string(kv.Key) {
			case "aegis.delegation_chain":
				gotChain = kv.Value.AsStringSlice()
			case "aegis.delegation_depth":
				gotDepth = kv.Value.AsInt64()
			}
		}
		if gotDepth == wantDepth && len(gotChain) == len(wantChain) {
			match := true
			for i := range wantChain {
				if gotChain[i] != wantChain[i] {
					match = false
					break
				}
			}
			if match {
				return
			}
		}
	}
	t.Fatalf("no ended span had aegis.delegation_chain=%v aegis.delegation_depth=%d (saw %d spans)", wantChain, wantDepth, len(spans))
}
