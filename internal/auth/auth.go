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
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/httpclient"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/telemetry"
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
	Telemetry   *telemetry.Telemetry
}

type oidcIssuerState struct {
	cfg                config.OIDCIssuerConfig
	fetchMu            sync.Mutex
	mu                 sync.RWMutex
	jwksURI            string
	keys               map[string]any // kid -> *rsa.PublicKey | *ecdsa.PublicKey | ed25519.PublicKey
	fetched            time.Time
	lastRefreshAttempt time.Time
}

const minJWKSForceRefreshInterval = 30 * time.Second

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

type cachedAuthKey struct{}

type cachedAuthResult struct {
	principal *Principal
	err       error
}

// WithCachedResult attaches a resolved Principal (or error) to ctx so downstream REST or MCP
// handlers do not re-verify the same Authorization header twice within a single HTTP request.
func WithCachedResult(ctx context.Context, p *Principal, err error) context.Context {
	return context.WithValue(ctx, cachedAuthKey{}, cachedAuthResult{principal: p, err: err})
}

// AuthenticateRequest returns a cached authentication result from ctx when available,
// falling back to Authenticate(ctx, authHeader).
func (a *Authenticator) AuthenticateRequest(ctx context.Context, authHeader string) (*Principal, error) {
	if cached, ok := ctx.Value(cachedAuthKey{}).(cachedAuthResult); ok {
		return cached.principal, cached.err
	}
	return a.Authenticate(ctx, authHeader)
}

func (a *Authenticator) logAuthFailure(ctx context.Context, authKind, reason string, err error) {
	if a.Telemetry != nil && a.Telemetry.Metrics != nil {
		a.Telemetry.Metrics.AuthFailed.Add(ctx, 1, metric.WithAttributes(
			attribute.String("auth_kind", authKind),
			attribute.String("reason", reason),
		))
	}
	slog.WarnContext(ctx, "auth failed",
		"auth_kind", authKind,
		"reason", reason,
		"error", err.Error(),
	)
}

// Authenticate inspects the Authorization header and resolves a Principal.
// Missing Authorization returns ModeAnonymous with nil error.
func (a *Authenticator) Authenticate(ctx context.Context, authHeader string) (*Principal, error) {
	authHeader = strings.TrimSpace(authHeader)
	if authHeader == "" {
		return &Principal{Mode: ModeAnonymous, Scopes: map[string]bool{}}, nil
	}
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		err := errors.New("unsupported authorization scheme")
		a.logAuthFailure(ctx, "unknown", "unsupported_scheme", err)
		return nil, err
	}
	token := strings.TrimSpace(authHeader[7:])
	if token == "" {
		err := errors.New("empty bearer token")
		a.logAuthFailure(ctx, "bearer", "empty_token", err)
		return nil, err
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
		p, err := a.authenticateNativeToken(ctx, token)
		if err != nil {
			a.logAuthFailure(ctx, "native", "native_token_failed", err)
		}
		return p, err
	}

	// 3. Multi-issuer OIDC JWT (Keycloak, Firebase, Authentik, Auth0, RFC 8693 OBO, client_credentials)
	if strings.Count(token, ".") == 2 && len(a.issuers) > 0 {
		p, err := a.authenticateOIDC(ctx, token)
		if err != nil {
			a.logAuthFailure(ctx, "oidc", "oidc_verify_failed", err)
		}
		return p, err
	}

	err := errors.New("invalid or unrecognized bearer token")
	a.logAuthFailure(ctx, "bearer", "unrecognized_token", err)
	return nil, err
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
	now := time.Now().UTC()
	if tok.ExpiresAt != nil && now.After(*tok.ExpiresAt) {
		return nil, errors.New("actor token expired")
	}
	actor, err := a.store.GetActorByID(ctx, tok.ActorID)
	if err != nil {
		return nil, errors.New("actor not found")
	}
	if err := a.checkActorActive(ctx, actor); err != nil {
		return nil, err
	}
	if tok.LastUsedAt == nil || now.Sub(*tok.LastUsedAt) >= 5*time.Minute {
		_ = a.store.TouchActorTokenLastUsed(ctx, tok.ID, now)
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
	clientID := extractWorkloadClientID(claims)
	singleIssuer := len(a.issuers) == 1

	// Check for OIDC admin role/claim when explicitly configured on this issuer.
	if hasAdminRole(claims, state.cfg.AdminRole, state.cfg.AdminClaim, state.cfg.Audience, state.cfg.AdminClientID) {
		p := &Principal{
			Mode:    ModeAdmin,
			IsAdmin: true,
			Subject: sub,
			Issuer:  issNorm,
			Scopes:  map[string]bool{"*": true},
		}
		if sub != "" {
			if sp, err := a.store.GetSponsorByIssuerAndExternalRef(ctx, issNorm, sub, singleIssuer); err == nil && sp.Status == "active" {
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
		sponsor, err := a.store.GetSponsorByIssuerAndExternalRef(ctx, issNorm, sub, singleIssuer)
		if err != nil {
			return nil, errors.New("oidc obo human sponsor not registered")
		}
		actor, err := a.store.GetActorByIssuerAndClientID(ctx, issNorm, actClient, singleIssuer)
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

	// OAuth2 Agent Credentials (`client_credentials` / Keycloak service account): matches actors.(oidc_issuer, oidc_client_id).
	if clientID != "" {
		if actor, err := a.store.GetActorByIssuerAndClientID(ctx, issNorm, clientID, singleIssuer); err == nil {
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

	// Human OIDC JWT: matches sponsors.(oidc_issuer, external_ref). Unregistered humans get a principal with no
	// SponsorID, which owns nothing and can only use registration (when REGISTRATION_MODE allows).
	p := &Principal{
		Mode:    ModeOIDCHuman,
		Subject: sub,
		Issuer:  issNorm,
		Scopes:  parseScopes(claims, false),
	}
	if sp, err := a.store.GetSponsorByIssuerAndExternalRef(ctx, issNorm, sub, singleIssuer); err == nil {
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
	lookupCached := func() (any, bool) {
		if key, ok := st.keys[kid]; ok {
			return key, true
		}
		if kid == "" && len(st.keys) == 1 {
			for _, k := range st.keys {
				return k, true
			}
		}
		return nil, false
	}

	st.mu.RLock()
	cacheFresh := time.Since(st.fetched) < 10*time.Minute && len(st.keys) > 0
	if !forceRefresh && cacheFresh {
		key, ok := lookupCached()
		st.mu.RUnlock()
		if ok {
			return key, nil
		}
		return nil, fmt.Errorf("jwk kid %q not found in cached jwks", kid)
	}
	if forceRefresh && len(st.keys) > 0 && time.Since(st.lastRefreshAttempt) < minJWKSForceRefreshInterval {
		key, ok := lookupCached()
		st.mu.RUnlock()
		if ok {
			return key, nil
		}
		return nil, fmt.Errorf("jwk kid %q not found (refresh cooldown active)", kid)
	}
	st.mu.RUnlock()

	// Serialize outbound discovery/JWKS refreshes per issuer without blocking concurrent RLock readers.
	st.fetchMu.Lock()
	defer st.fetchMu.Unlock()

	st.mu.RLock()
	if !forceRefresh && time.Since(st.fetched) < 10*time.Minute && len(st.keys) > 0 {
		key, ok := lookupCached()
		st.mu.RUnlock()
		if ok {
			return key, nil
		}
		return nil, fmt.Errorf("jwk kid %q not found in cached jwks", kid)
	}
	if forceRefresh && len(st.keys) > 0 && time.Since(st.lastRefreshAttempt) < minJWKSForceRefreshInterval {
		key, ok := lookupCached()
		st.mu.RUnlock()
		if ok {
			return key, nil
		}
		return nil, fmt.Errorf("jwk kid %q not found (refresh cooldown active)", kid)
	}
	jwksURI := st.jwksURI
	st.mu.RUnlock()

	st.mu.Lock()
	st.lastRefreshAttempt = time.Now().UTC()
	st.mu.Unlock()

	if jwksURI == "" {
		discURL := st.cfg.IssuerURL + "/.well-known/openid-configuration"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := a.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		discBytes, readErr := httpclient.ReadBounded(resp.Body, 512<<10)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("oidc discovery status %d", resp.StatusCode)
		}
		if readErr != nil {
			return nil, readErr
		}
		var doc struct {
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.Unmarshal(discBytes, &doc); err != nil {
			return nil, err
		}
		if doc.JWKSURI == "" {
			return nil, errors.New("oidc discovery missing jwks_uri")
		}
		jwksURI = doc.JWKSURI
		st.mu.Lock()
		st.jwksURI = jwksURI
		st.mu.Unlock()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	jwksBytes, readErr := httpclient.ReadBounded(resp.Body, 512<<10)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch status %d", resp.StatusCode)
	}
	if readErr != nil {
		return nil, readErr
	}
	var jwks struct {
		Keys []jwkKey `json:"keys"`
	}
	if err := json.Unmarshal(jwksBytes, &jwks); err != nil {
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
	now := time.Now().UTC()
	st.mu.Lock()
	st.keys = parsed
	st.fetched = now
	key, ok := lookupCached()
	st.mu.Unlock()

	if ok {
		return key, nil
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
		if len(nb) < 256 || eInt < 3 {
			return nil, errors.New("rsa jwk key too small or invalid exponent")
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
		x, y := new(big.Int).SetBytes(xb), new(big.Int).SetBytes(yb)
		if x.Sign() == 0 || y.Sign() == 0 || !curve.IsOnCurve(x, y) {
			return nil, errors.New("ec jwk point is not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		if len(xb) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 public key length %d", len(xb))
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

// extractWorkloadClientID deterministically extracts an OAuth2 M2M / client_credentials client ID
// from JWT claims without depending on mutable database state.
func extractWorkloadClientID(claims jwt.MapClaims) string {
	if cid, _ := claims["client_id"].(string); strings.TrimSpace(cid) != "" {
		return strings.TrimSpace(cid)
	}
	sub, _ := claims["sub"].(string)
	sub = strings.TrimSpace(sub)
	prefUser, _ := claims["preferred_username"].(string)
	prefUser = strings.TrimSpace(prefUser)
	azp, _ := claims["azp"].(string)
	azp = strings.TrimSpace(azp)

	if azp != "" && (sub == azp || strings.HasSuffix(sub, "@clients") || strings.HasPrefix(prefUser, "service-account-")) {
		return azp
	}
	if strings.HasSuffix(sub, "@clients") {
		return strings.TrimSuffix(sub, "@clients")
	}
	return ""
}

func sliceContainsRole(raw any, want string) bool {
	switch roles := raw.(type) {
	case []any:
		for _, r := range roles {
			if s, ok := r.(string); ok && s == want {
				return true
			}
		}
	case []string:
		for _, s := range roles {
			if s == want {
				return true
			}
		}
	}
	return false
}

func hasAdminRole(claims jwt.MapClaims, adminRole, adminClaim, audience, adminClientID string) bool {
	adminRole = strings.TrimSpace(adminRole)
	adminClaim = strings.TrimSpace(adminClaim)
	audience = strings.TrimSpace(audience)
	adminClientID = strings.TrimSpace(adminClientID)
	if adminRole == "" && adminClaim == "" {
		return false
	}

	// Custom top-level claim (e.g. Firebase boolean {"admin": true}, string, or role list).
	if adminClaim != "" {
		if val, exists := claims[adminClaim]; exists {
			switch v := val.(type) {
			case bool:
				if v {
					return true
				}
			case string:
				if (adminRole != "" && v == adminRole) || (adminRole == "" && strings.EqualFold(strings.TrimSpace(v), "true")) {
					return true
				}
			default:
				if adminRole != "" && sliceContainsRole(v, adminRole) {
					return true
				}
			}
		}
	}

	if adminRole == "" {
		return false
	}

	// Support explicit "client_id:role_name" syntax in admin_role for Keycloak client roles.
	if clientKey, roleName, hasColon := strings.Cut(adminRole, ":"); hasColon && clientKey != "" && roleName != "" {
		if resAcc, ok := claims["resource_access"].(map[string]any); ok {
			if cm, ok := resAcc[clientKey].(map[string]any); ok && sliceContainsRole(cm["roles"], roleName) {
				return true
			}
		}
		return false
	}

	// Keycloak standard: realm_access.roles
	if ra, ok := claims["realm_access"].(map[string]any); ok {
		if sliceContainsRole(ra["roles"], adminRole) {
			return true
		}
	}
	// Keycloak client roles: ONLY check resource_access for the configured AdminClientID and/or Audience,
	// never unrelated client entries in the same realm.
	if resAcc, ok := claims["resource_access"].(map[string]any); ok {
		if adminClientID != "" {
			if cm, ok := resAcc[adminClientID].(map[string]any); ok && sliceContainsRole(cm["roles"], adminRole) {
				return true
			}
		}
		if audience != "" {
			if cm, ok := resAcc[audience].(map[string]any); ok && sliceContainsRole(cm["roles"], adminRole) {
				return true
			}
		}
	}
	// Top-level roles array
	if sliceContainsRole(claims["roles"], adminRole) {
		return true
	}
	return false
}
