package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
)

// TestMultiIssuerOIDCIsolation_BlocksCrossIdPImpersonation reproduces Blocker 7:
// With two configured OIDC issuers, a token from Issuer B bearing the same sub or client_id
// as a sponsor/agent registered under Issuer A must NOT authenticate as Issuer A's sponsor or agent.
func TestMultiIssuerOIDCIsolation_BlocksCrossIdPImpersonation(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	makeIdP := func(kid string) (*httptest.Server, *rsa.PrivateKey) {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "jwks_uri": srv.URL + "/jwks"})
			case "/jwks":
				eBytes := big.NewInt(int64(priv.PublicKey.E)).Bytes()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"keys": []map[string]any{{
						"kty": "RSA",
						"kid": kid,
						"n":   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
						"e":   base64.RawURLEncoding.EncodeToString(eBytes),
					}},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		return srv, priv
	}

	idpA, privA := makeIdP("key-a")
	idpB, privB := makeIdP("key-b")

	// Sponsor 1 and Agent 1 belong to Issuer A with sub="shared-sub-42" and oidc_client_id="shared-bot-client".
	if err := st.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sp-a",
		OIDCIssuer:  idpA.URL,
		ExternalRef: "shared-sub-42",
		DisplayName: "Sponsor A",
		Status:      "active",
		MaxAgents:   5,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateActor(ctx, &store.Actor{
		ID:               "act-a",
		Handle:           "bot_a",
		Kind:             "agent",
		SponsorID:        "sp-a",
		OIDCIssuer:       idpA.URL,
		OIDCClientID:     "shared-bot-client",
		DisplayName:      "Bot A",
		RSAPrivateKeyEnc: "v1:dummy",
		RSAPublicKeyPEM:  "dummy",
		PublicKeyURI:     "https://agents.example.com/users/bot_a#main-key",
		Governance:       store.DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}

	// Sponsor 2 can register under Issuer B with the exact same ExternalRef ("shared-sub-42") without DB collision.
	if err := st.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sp-b",
		OIDCIssuer:  idpB.URL,
		ExternalRef: "shared-sub-42",
		DisplayName: "Sponsor B",
		Status:      "active",
		MaxAgents:   5,
	}); err != nil {
		t.Fatalf("expected distinct (oidc_issuer, external_ref) to succeed without unique collision: %v", err)
	}

	// Also seed a legacy unscoped row (oidc_issuer == "") to verify multi-issuer mode never falls back to unscoped rows.
	if err := st.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sp-unscoped",
		OIDCIssuer:  "",
		ExternalRef: "legacy-sub",
		DisplayName: "Legacy Unscoped",
		Status:      "active",
		MaxAgents:   5,
	}); err != nil {
		t.Fatal(err)
	}

	authn := NewAuthenticator(st, "admin-key", []config.OIDCIssuerConfig{
		{Name: "idp-a", IssuerURL: idpA.URL, Audience: "aegispub"},
		{Name: "idp-b", IssuerURL: idpB.URL, Audience: "aegispub"},
	}, http.DefaultClient)

	mint := func(iss string, priv *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
		claims["iss"] = iss
		claims["aud"] = "aegispub"
		claims["exp"] = time.Now().Add(5 * time.Minute).Unix()
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// 1. Issuer A human token resolves Sponsor A.
	tokA := mint(idpA.URL, privA, "key-a", jwt.MapClaims{"sub": "shared-sub-42"})
	pA, err := authn.Authenticate(ctx, "Bearer "+tokA)
	if err != nil || pA.SponsorID != "sp-a" {
		t.Fatalf("expected Issuer A token to resolve sp-a, got p=%+v err=%v", pA, err)
	}

	// 2. Issuer B human token with the SAME sub resolves Sponsor B (never Sponsor A).
	tokB := mint(idpB.URL, privB, "key-b", jwt.MapClaims{"sub": "shared-sub-42"})
	pB, err := authn.Authenticate(ctx, "Bearer "+tokB)
	if err != nil || pB.SponsorID != "sp-b" {
		t.Fatalf("expected Issuer B token to resolve sp-b, got p=%+v err=%v", pB, err)
	}

	// 3. Issuer B workload token with client_id="shared-bot-client" MUST NOT resolve Issuer A's agent act-a.
	m2mB := mint(idpB.URL, privB, "key-b", jwt.MapClaims{"sub": "service-account-shared-bot-client", "client_id": "shared-bot-client"})
	pM2MB, err := authn.Authenticate(ctx, "Bearer "+m2mB)
	if err != nil {
		t.Fatal(err)
	}
	if pM2MB.ActorID != "" || pM2MB.Mode == ModeOIDCClientCreds {
		t.Fatalf("Issuer B client_id impersonated Issuer A agent: %+v", pM2MB)
	}

	// 4. Multi-issuer mode must NOT match unscoped legacy rows (oidc_issuer == "").
	tokLegacy := mint(idpB.URL, privB, "key-b", jwt.MapClaims{"sub": "legacy-sub"})
	pLeg, err := authn.Authenticate(ctx, "Bearer "+tokLegacy)
	if err != nil || pLeg.SponsorID != "" {
		t.Fatalf("expected multi-issuer mode not to bind unscoped legacy row, got p=%+v err=%v", pLeg, err)
	}
}
