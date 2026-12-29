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
