package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

// AuthMode identifies how the request was authenticated.
const (
	ModeAnonymous       = "anonymous"
	ModeAdmin           = "admin"
	ModeNativeToken     = "native_token"
	ModeOIDCHuman       = "oidc_human"
	ModeOIDCOBO         = "oidc_obo"
	ModeOIDCClientCreds = "oidc_client_creds"
)

// Principal is the authenticated identity resolved for an API or MCP request.
type Principal struct {
	Mode            string
	IsAdmin         bool
	SponsorID       string
	ActorID         string
	Handle          string
	Subject         string
	Issuer          string
	Scopes          map[string]bool
	DelegationChain []string // Chronological RFC 8693 `act` hop chain: earliest intermediary -> immediate caller.
}

// maxDelegationDepth caps nested RFC 8693 `act` claims to guard against malformed or abusive tokens.
const maxDelegationDepth = 10

// extractDelegationChain unrolls an RFC 8693 `act` claim (including nested `act.act` multi-hop chains)
// into chronological order [earliest_intermediary, ..., immediate_caller].
// Per RFC 8693 Section 4.1, the outermost `act` is the most recent acting party and inner `act`
// objects represent prior actors in the delegation chain.
func extractDelegationChain(actRaw any, maxDepth int) ([]string, error) {
	if maxDepth <= 0 {
		maxDepth = maxDelegationDepth
	}
	var reverse []string
	cur := actRaw
	for depth := 0; cur != nil; depth++ {
		if depth >= maxDepth {
			return nil, errors.New("oidc obo delegation chain exceeds max depth")
		}
		actMap, ok := cur.(map[string]any)
		if !ok {
			return nil, errors.New("malformed oidc obo act claim")
		}
		id, _ := actMap["client_id"].(string)
		if id == "" {
			id, _ = actMap["sub"].(string)
		}
		id = strings.TrimSpace(id)
		if id == "" {
			return nil, errors.New("oidc obo act claim missing client_id and sub")
		}
		reverse = append(reverse, id)
		cur = actMap["act"]
	}
	if len(reverse) == 0 {
		return nil, errors.New("empty oidc obo act claim")
	}
	chain := make([]string, len(reverse))
	for i := range reverse {
		chain[i] = reverse[len(reverse)-1-i]
	}
	return chain, nil
}

// HasScope checks if the principal has the requested scope (or is admin).
func (p *Principal) HasScope(scope string) bool {
	if p == nil {
		return false
	}
	if p.IsAdmin {
		return true
	}
	if p.Scopes["*"] || p.Scopes[scope] {
		return true
	}
	return false
}

// IsSponsorOf reports whether the principal is the authenticated human sponsor with the given (non-empty) sponsor ID.
// An empty sponsor ID never matches, so unregistered OIDC users cannot "own" unsponsored actors.
func (p *Principal) IsSponsorOf(sponsorID string) bool {
	return p != nil && p.Mode == ModeOIDCHuman && p.SponsorID != "" && p.SponsorID == sponsorID
}

// Authenticator validates Admin keys, native scoped bearer tokens, and multi-issuer OIDC JWTs
// (including Keycloak realm/client roles, RFC 8693 OBO `act` claims, and OAuth2 client_credentials).
type Authenticator struct {
	adminAPIKey string
	store       *store.Store
	httpClient  *http.Client
	issuers     map[string]*oidcIssuerState
}

type oidcIssuerState struct {
	cfg     config.OIDCIssuerConfig
	jwksURI string
	mu      sync.RWMutex
	keys    map[string]any // kid -> *rsa.PublicKey | *ecdsa.PublicKey | ed25519.PublicKey
	fetched time.Time
}

// NewAuthenticator creates a multi-issuer Authenticator.
func NewAuthenticator(st *store.Store, adminAPIKey string, issuers []config.OIDCIssuerConfig, httpClient *http.Client) *Authenticator {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	m := make(map[string]*oidcIssuerState, len(issuers))
	for _, iss := range issuers {
		norm := strings.TrimRight(strings.TrimSpace(iss.IssuerURL), "/")
		if norm == "" {
			continue
		}
		iss.IssuerURL = norm
		m[norm] = &oidcIssuerState{
			cfg:  iss,
			keys: make(map[string]any),
		}
	}
	return &Authenticator{
		adminAPIKey: adminAPIKey,
		store:       st,
		httpClient:  httpClient,
		issuers:     m,
	}
}

// Authenticate inspects the Authorization header and resolves a Principal.
// Missing Authorization returns ModeAnonymous with nil error.
func (a *Authenticator) Authenticate(ctx context.Context, authHeader string) (*Principal, error) {
	authHeader = strings.TrimSpace(authHeader)
	if authHeader == "" {
		return &Principal{Mode: ModeAnonymous, Scopes: map[string]bool{}}, nil
	}
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return nil, errors.New("unsupported authorization scheme")
	}
	token := strings.TrimSpace(authHeader[7:])
	if token == "" {
		return nil, errors.New("empty bearer token")
	}

	// 1. Static Admin API Key
	if a.adminAPIKey != "" && subtle.ConstantTimeCompare([]byte(token), []byte(a.adminAPIKey)) == 1 {
		return &Principal{
			Mode:    ModeAdmin,
			IsAdmin: true,
			Subject: "admin-api-key",
			Scopes:  map[string]bool{"*": true},
		}, nil
	}

	// 2. Native scoped actor bearer token ("aegis_<hex>")
	if strings.HasPrefix(token, "aegis_") {
		return a.authenticateNativeToken(ctx, token)
	}

	// 3. Multi-issuer OIDC JWT (Keycloak, Firebase, Authentik, Auth0, RFC 8693 OBO, client_credentials)
	if strings.Count(token, ".") == 2 && len(a.issuers) > 0 {
		return a.authenticateOIDC(ctx, token)
	}

	return nil, errors.New("invalid or unrecognized bearer token")
}

func (a *Authenticator) authenticateNativeToken(ctx context.Context, raw string) (*Principal, error) {
	hash := crypto.HashToken(raw)
	tok, err := a.store.GetActorTokenByHash(ctx, hash)
	if err != nil {
		return nil, errors.New("invalid actor token")
	}
	if tok.RevokedAt != nil {
		return nil, errors.New("actor token revoked")
	}
	if tok.ExpiresAt != nil && time.Now().UTC().After(*tok.ExpiresAt) {
		return nil, errors.New("actor token expired")
	}
	actor, err := a.store.GetActorByID(ctx, tok.ActorID)
	if err != nil {
		return nil, errors.New("actor not found")
	}
	if err := a.checkActorActive(ctx, actor); err != nil {
		return nil, err
	}
	scopes := make(map[string]bool, len(tok.Scopes))
	for _, sc := range tok.Scopes {
		scopes[sc] = true
	}
	return &Principal{
		Mode:      ModeNativeToken,
		SponsorID: actor.SponsorID,
		ActorID:   actor.ID,
		Handle:    actor.Handle,
		Subject:   actor.ID,
		Scopes:    scopes,
	}, nil
}

func (a *Authenticator) authenticateOIDC(ctx context.Context, rawJWT string) (*Principal, error) {
	// Parse unverified claims first solely to route to the configured trusted issuer.
	parser := jwt.NewParser()
	unverifiedClaims := jwt.MapClaims{}
	unverifiedTok, _, err := parser.ParseUnverified(rawJWT, unverifiedClaims)
	if err != nil {
		return nil, fmt.Errorf("malformed jwt: %w", err)
	}
	issStr, _ := unverifiedClaims["iss"].(string)
	issNorm := strings.TrimRight(strings.TrimSpace(issStr), "/")
	state, ok := a.issuers[issNorm]
	if !ok {
		return nil, fmt.Errorf("untrusted oidc issuer %q", issNorm)
	}

	kid, _ := unverifiedTok.Header["kid"].(string)
	pubKey, err := a.resolveJWK(ctx, state, kid, false)
	if err != nil {
		// Retry once forcing JWKS refresh (handles key rotation)
		pubKey, err = a.resolveJWK(ctx, state, kid, true)
		if err != nil {
			return nil, fmt.Errorf("oidc key lookup failed: %w", err)
		}
	}

	var opts []jwt.ParserOption
	opts = append(opts, jwt.WithIssuer(issStr), jwt.WithExpirationRequired())
	if state.cfg.Audience != "" {
		opts = append(opts, jwt.WithAudience(state.cfg.Audience))
	}

	opts = append(opts, jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}))

	claims := jwt.MapClaims{}
	verifiedTok, err := jwt.ParseWithClaims(rawJWT, claims, func(t *jwt.Token) (any, error) {
		return pubKey, nil
	}, opts...)
	if err != nil || !verifiedTok.Valid {
		return nil, fmt.Errorf("oidc jwt verification failed: %w", err)
	}

	sub, _ := claims["sub"].(string)
	azp, _ := claims["azp"].(string)
	clientID, _ := claims["client_id"].(string)
	// Only fall back to azp when sub is not a registered human sponsor: a human who signed in
	// through the agent's OIDC client must not be treated as the agent itself.
	if clientID == "" && azp != "" {
		if _, err := a.store.GetSponsorByExternalRef(ctx, sub); err != nil {
			clientID = azp
		}
	}

	// Check for OIDC admin role (e.g. Keycloak realm_access.roles).
	if hasAdminRole(claims, state.cfg.AdminRole, state.cfg.AdminClaim) {
		p := &Principal{
			Mode:    ModeAdmin,
			IsAdmin: true,
			Subject: sub,
			Issuer:  issNorm,
			Scopes:  map[string]bool{"*": true},
		}
		if sub != "" {
			if sp, err := a.store.GetSponsorByExternalRef(ctx, sub); err == nil && sp.Status == "active" {
				p.SponsorID = sp.ID
				p.ActorID = sp.PublicActorID
			}
		}
		return p, nil
	}

	// RFC 8693 On-Behalf-Of (OBO), including multi-hop nested `act.act` delegation chains:
	// token carries human sponsor (`sub`) AND outermost acting agent (`act.client_id` or `act.sub`),
	// with any prior intermediate agents nested under `act.act`.
	if actRaw, hasAct := claims["act"]; hasAct {
		chain, err := extractDelegationChain(actRaw, maxDelegationDepth)
		if err != nil {
			return nil, err
		}
		actClient := chain[len(chain)-1]
		if sub == "" {
			return nil, errors.New("oidc obo token missing sub identity")
		}
		sponsor, err := a.store.GetSponsorByExternalRef(ctx, sub)
		if err != nil {
			return nil, errors.New("oidc obo human sponsor not registered")
		}
		actor, err := a.store.GetActorByOIDCClientID(ctx, actClient)
		if err != nil {
			return nil, errors.New("oidc obo acting agent not registered")
		}
		if actor.SponsorID != sponsor.ID {
			return nil, errors.New("oidc obo acting agent does not belong to sponsor")
		}
		if err := a.checkActorActive(ctx, actor); err != nil {
			return nil, err
		}
		return &Principal{
			Mode:            ModeOIDCOBO,
			SponsorID:       sponsor.ID,
			ActorID:         actor.ID,
			Handle:          actor.Handle,
			Subject:         sub,
			Issuer:          issNorm,
			Scopes:          parseScopes(claims, true),
			DelegationChain: chain,
		}, nil
	}

	// OAuth2 Agent Credentials (`client_credentials` / Keycloak service account): matches actors.oidc_client_id.
	if clientID != "" {
		if actor, err := a.store.GetActorByOIDCClientID(ctx, clientID); err == nil {
			if err := a.checkActorActive(ctx, actor); err != nil {
				return nil, err
			}
			return &Principal{
				Mode:      ModeOIDCClientCreds,
				SponsorID: actor.SponsorID,
				ActorID:   actor.ID,
				Handle:    actor.Handle,
				Subject:   sub,
				Issuer:    issNorm,
				Scopes:    parseScopes(claims, true),
			}, nil
		}
	}

	// Human OIDC JWT: matches sponsors.external_ref. Unregistered humans get a principal with no
	// SponsorID, which owns nothing and can only use registration (when REGISTRATION_MODE allows).
	p := &Principal{
		Mode:    ModeOIDCHuman,
		Subject: sub,
		Issuer:  issNorm,
		Scopes:  parseScopes(claims, false),
	}
	if sp, err := a.store.GetSponsorByExternalRef(ctx, sub); err == nil {
		if sp.Status != "active" {
			return nil, fmt.Errorf("sponsor is %s", sp.Status)
		}
		p.SponsorID = sp.ID
		p.ActorID = sp.PublicActorID
	}
	return p, nil
}

// checkActorActive rejects credentials for suspended/retired actors or actors whose sponsor is not active.
// Paused actors may still authenticate (to inspect governance); governance blocks their outbound actions.
func (a *Authenticator) checkActorActive(ctx context.Context, actor *store.Actor) error {
	if actor.Status == "suspended" || actor.Status == "retired" {
		return fmt.Errorf("actor is %s", actor.Status)
	}
	if actor.SponsorID != "" {
		sp, err := a.store.GetSponsorByID(ctx, actor.SponsorID)
		if err != nil || sp.Status != "active" {
			return errors.New("sponsor is not active")
		}
	}
	return nil
}

func (a *Authenticator) resolveJWK(ctx context.Context, st *oidcIssuerState, kid string, forceRefresh bool) (any, error) {
	st.mu.RLock()
	if !forceRefresh && time.Since(st.fetched) < 10*time.Minute && len(st.keys) > 0 {
		if key, ok := st.keys[kid]; ok {
			st.mu.RUnlock()
			return key, nil
		}
		if kid == "" && len(st.keys) == 1 {
			for _, k := range st.keys {
				st.mu.RUnlock()
				return k, nil
			}
		}
	}
	st.mu.RUnlock()

	st.mu.Lock()
	defer st.mu.Unlock()

	if st.jwksURI == "" {
		discURL := st.cfg.IssuerURL + "/.well-known/openid-configuration"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := a.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("oidc discovery status %d", resp.StatusCode)
		}
		var doc struct {
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
			return nil, err
		}
		if doc.JWKSURI == "" {
			return nil, errors.New("oidc discovery missing jwks_uri")
		}
		st.jwksURI = doc.JWKSURI
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, st.jwksURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch status %d", resp.StatusCode)
	}
	var jwks struct {
		Keys []jwkKey `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, err
	}

	parsed := make(map[string]any, len(jwks.Keys))
	for _, k := range jwks.Keys {
		pub, err := k.toPublicKey()
		if err != nil {
			continue
		}
		parsed[k.Kid] = pub
	}
	st.keys = parsed
	st.fetched = time.Now().UTC()

	if key, ok := st.keys[kid]; ok {
		return key, nil
	}
	if kid == "" && len(st.keys) == 1 {
		for _, k := range st.keys {
			return k, nil
		}
	}
	return nil, fmt.Errorf("jwk kid %q not found", kid)
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (k jwkKey) toPublicKey() (any, error) {
	switch k.Kty {
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		eInt := 0
		for _, b := range eb {
			eInt = (eInt << 8) | int(b)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: eInt}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		return ed25519.PublicKey(xb), nil
	default:
		return nil, fmt.Errorf("unsupported kty %q", k.Kty)
	}
}

// knownScopes are the AegisPub capability scopes recognized in OIDC scope / scp claims.
var knownScopes = []string{"post", "read_inbox", "update_profile", "manage_follows"}

// parseScopes extracts AegisPub scopes. If the token carries none of them (e.g. only "openid profile"),
// humans get all scopes (still gated by ownership checks) and agents get read-only "read_inbox".
func parseScopes(claims jwt.MapClaims, isAgent bool) map[string]bool {
	out := map[string]bool{}
	if sc, ok := claims["scope"].(string); ok {
		for _, s := range strings.Fields(sc) {
			out[s] = true
		}
	}
	if scp, ok := claims["scp"].([]any); ok {
		for _, item := range scp {
			if s, ok := item.(string); ok {
				out[s] = true
			}
		}
	}
	hasKnown := false
	for _, k := range knownScopes {
		if out[k] {
			hasKnown = true
			break
		}
	}
	if !hasKnown {
		if isAgent {
			out["read_inbox"] = true
		} else {
			for _, k := range knownScopes {
				out[k] = true
			}
		}
	}
	return out
}

func hasAdminRole(claims jwt.MapClaims, adminRole, adminClaim string) bool {
	if adminRole == "" {
		adminRole = "aegis-admin"
	}
	// Keycloak standard: realm_access.roles
	if ra, ok := claims["realm_access"].(map[string]any); ok {
		if roles, ok := ra["roles"].([]any); ok {
			for _, r := range roles {
				if s, ok := r.(string); ok && s == adminRole {
					return true
				}
			}
		}
	}
	// Flat roles / custom claim
	claimKey := adminClaim
	if claimKey == "" {
		claimKey = "roles"
	}
	if roles, ok := claims[claimKey].([]any); ok {
		for _, r := range roles {
			if s, ok := r.(string); ok && s == adminRole {
				return true
			}
		}
	}
	return false
}
