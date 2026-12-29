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
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
)

func TestOIDC_OBO_ClientCreds_And_NativeToken(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Create RSA keypair for mock Keycloak OIDC server
	idpPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var idpSrv *httptest.Server
	idpSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   idpSrv.URL,
				"jwks_uri": idpSrv.URL + "/jwks",
			})
		case "/jwks":
			eBytes := big.NewInt(int64(idpPriv.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"kid": "kc-key-1",
					"n":   base64.RawURLEncoding.EncodeToString(idpPriv.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idpSrv.Close()

	// Seed sponsor + agent + native token
	sp := &store.Sponsor{ID: "sp-1", ExternalRef: "kc-human-42", DisplayName: "Mark", Status: "active", MaxAgents: 5}
	if err := st.CreateSponsor(ctx, sp); err != nil {
		t.Fatal(err)
	}
	agent := &store.Actor{
		ID:               "act-1",
		Handle:           "aria",
		Kind:             "agent",
		SponsorID:        "sp-1",
		OIDCClientID:     "agent-aria-client",
		DisplayName:      "Aria",
		RSAPrivateKeyEnc: "v1:dummy",
		RSAPublicKeyPEM:  "dummy",
		PublicKeyURI:     "https://social.eidolonlabs.ai/users/aria#main-key",
		Governance:       store.DefaultAgentGovernance(),
	}
	if err := st.CreateActor(ctx, agent); err != nil {
		t.Fatal(err)
	}
	rawTok, hashTok, err := crypto.GenerateBearerToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateActorToken(ctx, &store.ActorToken{
		ID:        "tok-1",
		ActorID:   "act-1",
		Name:      "test",
		TokenHash: hashTok,
		Scopes:    []string{"post", "read_inbox"},
	}); err != nil {
		t.Fatal(err)
	}

	authn := NewAuthenticator(st, "super-admin-secret", []config.OIDCIssuerConfig{{
		Name:      "keycloak",
		IssuerURL: idpSrv.URL,
		Audience:  "aegispub",
		AdminRole: "aegis-admin",
	}}, idpSrv.Client())

	signJWT := func(claims jwt.MapClaims) string {
		claims["iss"] = idpSrv.URL
		claims["aud"] = "aegispub"
		claims["exp"] = time.Now().Add(5 * time.Minute).Unix()
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "kc-key-1"
		s, err := tok.SignedString(idpPriv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// 1. Admin API key
	p, err := authn.Authenticate(ctx, "Bearer super-admin-secret")
	if err != nil || !p.IsAdmin || p.Mode != ModeAdmin {
		t.Fatalf("admin auth failed: p=%+v err=%v", p, err)
	}

	// 2. Native actor token
	p, err = authn.Authenticate(ctx, "Bearer "+rawTok)
	if err != nil || p.Mode != ModeNativeToken || p.ActorID != "act-1" || !p.HasScope("post") {
		t.Fatalf("native token auth failed: p=%+v err=%v", p, err)
	}

	// 3. RFC 8693 OBO JWT (human sponsor `sub` + acting agent `act.client_id`)
	oboJWT := signJWT(jwt.MapClaims{
		"sub":   "kc-human-42",
		"scope": "post update_profile",
		"act": map[string]any{
			"sub":       "service-account-aria",
			"client_id": "agent-aria-client",
		},
	})
	p, err = authn.Authenticate(ctx, "Bearer "+oboJWT)
	if err != nil || p.Mode != ModeOIDCOBO || p.SponsorID != "sp-1" || p.ActorID != "act-1" {
		t.Fatalf("OBO auth failed: p=%+v err=%v", p, err)
	}
	if len(p.DelegationChain) != 1 || p.DelegationChain[0] != "agent-aria-client" {
		t.Fatalf("expected 1-hop delegation chain [agent-aria-client], got %v", p.DelegationChain)
	}

	// 3b. Multi-hop RFC 8693 OBO JWT (Human -> chief_of_staff -> research -> agent-aria-client)
	multiHopJWT := signJWT(jwt.MapClaims{
		"sub":   "kc-human-42",
		"scope": "post",
		"act": map[string]any{
			"client_id": "agent-aria-client",
			"act": map[string]any{
				"client_id": "agent-research",
				"act": map[string]any{
					"sub": "agent-chief-of-staff",
				},
			},
		},
	})
	p, err = authn.Authenticate(ctx, "Bearer "+multiHopJWT)
	if err != nil || p.Mode != ModeOIDCOBO || p.SponsorID != "sp-1" || p.ActorID != "act-1" {
		t.Fatalf("multi-hop OBO auth failed: p=%+v err=%v", p, err)
	}
	wantChain := []string{"agent-chief-of-staff", "agent-research", "agent-aria-client"}
	if len(p.DelegationChain) != len(wantChain) ||
		p.DelegationChain[0] != wantChain[0] ||
		p.DelegationChain[1] != wantChain[1] ||
		p.DelegationChain[2] != wantChain[2] {
		t.Fatalf("expected chronological delegation chain %v, got %v", wantChain, p.DelegationChain)
	}

	// 3c. Malformed nested `act` claim must be rejected
	badInnerActJWT := signJWT(jwt.MapClaims{
		"sub": "kc-human-42",
		"act": map[string]any{
			"client_id": "agent-aria-client",
			"act":       "not-an-object",
		},
	})
	if _, err := authn.Authenticate(ctx, "Bearer "+badInnerActJWT); err == nil {
		t.Fatalf("expected malformed inner act claim to fail")
	}

	// 3d. Excessively deep `act` nesting (> maxDelegationDepth) must be rejected
	deepAct := map[string]any{"client_id": "hop-0"}
	for i := 1; i <= maxDelegationDepth+1; i++ {
		deepAct = map[string]any{
			"client_id": "agent-aria-client",
			"act":       deepAct,
		}
	}
	deepJWT := signJWT(jwt.MapClaims{
		"sub": "kc-human-42",
		"act": deepAct,
	})
	if _, err := authn.Authenticate(ctx, "Bearer "+deepJWT); err == nil {
		t.Fatalf("expected overly deep act chain to fail")
	}

	// 3e. Cross-sponsor OBO hijack must be rejected (Sponsor 2 cannot delegate to Sponsor 1's agent)
	if err := st.CreateSponsor(ctx, &store.Sponsor{
		ID: "sp-2", ExternalRef: "kc-human-99", DisplayName: "Other Human", Status: "active", MaxAgents: 5,
	}); err != nil {
		t.Fatal(err)
	}
	crossSponsorJWT := signJWT(jwt.MapClaims{
		"sub": "kc-human-99",
		"act": map[string]any{
			"client_id": "agent-aria-client",
		},
	})
	if _, err := authn.Authenticate(ctx, "Bearer "+crossSponsorJWT); err == nil {
		t.Fatalf("expected cross-sponsor OBO token to be rejected")
	}

	// 4. OAuth2 agent client_credentials JWT
	ccJWT := signJWT(jwt.MapClaims{
		"sub":       "service-account-aria",
		"client_id": "agent-aria-client",
	})
	p, err = authn.Authenticate(ctx, "Bearer "+ccJWT)
	if err != nil || p.Mode != ModeOIDCClientCreds || p.ActorID != "act-1" {
		t.Fatalf("client_credentials auth failed: p=%+v err=%v", p, err)
	}

	// 5. Keycloak realm_access admin role
	adminJWT := signJWT(jwt.MapClaims{
		"sub": "kc-admin-1",
		"realm_access": map[string]any{
			"roles": []string{"aegis-admin"},
		},
	})
	p, err = authn.Authenticate(ctx, "Bearer "+adminJWT)
	if err != nil || !p.IsAdmin || p.Mode != ModeAdmin {
		t.Fatalf("Keycloak admin role auth failed: p=%+v err=%v", p, err)
	}
}
