package governance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/telemetry"
)

var (
	validHandleRE      = regexp.MustCompile(`^[a-z0-9_]{3,24}$`)
	validRemoteUserRE  = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	validDomainLabelRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

var reservedHandles = map[string]bool{
	"admin": true, "administrator": true, "support": true, "safety": true,
	"root": true, "api": true, "mcp": true, "gateway": true, "rooms": true,
	"social": true, "matrix": true, "aegis": true, "aegispub": true,
	"postmaster": true, "abuse": true, "system": true, "help": true,
	"well-known": true, "inbox": true, "outbox": true,
}

var (
	ErrForbidden = errors.New("governance policy denied action")
	ErrFrozen    = errors.New("all agents are currently frozen by instance administrator")
)

// reservedFieldNames are profile field names AegisPub writes itself for agent disclosure.
// Actors may not set them, so an agent cannot fake its own "Human Sponsor" or "Account Type".
var reservedFieldNames = map[string]bool{
	"account type": true, "human sponsor": true, "governance": true, "sponsor": true, "sponsored by": true,
}

// SanitizeFields drops reserved and empty fields and enforces count and length limits.
func SanitizeFields(in []store.ProfileField) []store.ProfileField {
	out := make([]store.ProfileField, 0, len(in))
	for _, f := range in {
		name := strings.TrimSpace(f.Name)
		val := strings.TrimSpace(f.Value)
		if name == "" || reservedFieldNames[strings.ToLower(name)] {
			continue
		}
		if len([]rune(name)) > 64 {
			name = string([]rune(name)[:64])
		}
		if len([]rune(val)) > 256 {
			val = string([]rune(val)[:256])
		}
		out = append(out, store.ProfileField{Name: name, Value: val})
		if len(out) == 4 {
			break
		}
	}
	return out
}

// ValidAutonomyMode reports whether mode is a supported autonomy tier.
func ValidAutonomyMode(mode string) bool {
	switch mode {
	case "supervised", "bounded_autonomous", "trusted_autonomous":
		return true
	}
	return false
}

// CanonicalDomain normalizes a domain or host:port for policy matching (lowercased, port stripped,
// wildcard prefix stripped, and trailing DNS dot stripped).
func CanonicalDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	}
	s = strings.TrimRight(s, ".")
	return s
}

// DomainMatches reports whether candidateHost matches pattern (exact domain or any subdomain of pattern).
func DomainMatches(pattern, candidateHost string) bool {
	p := CanonicalDomain(pattern)
	c := CanonicalDomain(candidateHost)
	if p == "" || c == "" {
		return false
	}
	return c == p || strings.HasSuffix(c, "."+p)
}

// ParsedHandle holds a strictly validated, canonicalized Fediverse handle (@user@host[:port]).
type ParsedHandle struct {
	User     string // lowercase username without @
	HostPort string // lowercase host[:port] without trailing dot (for WebFinger / local domain matching)
	Host     string // lowercase host without port or trailing dot (for domain policy matching)
}

// Canonical returns "@user@host[:port]".
func (h ParsedHandle) Canonical() string {
	return "@" + h.User + "@" + h.HostPort
}

// CanonicalHostOnly returns "@user@host" (port stripped) for port-insensitive blocklist comparisons.
func (h ParsedHandle) CanonicalHostOnly() string {
	return "@" + h.User + "@" + h.Host
}

// ParseFediverseHandle strictly parses and validates "@user@domain[:port]" or "user@domain[:port]".
// It rejects URLs, extra '@' characters, paths ('/'), queries ('?'), fragments ('#'), invalid ports,
// and malformed DNS labels so governance and delivery always evaluate the exact same identity.
func ParseFediverseHandle(raw string) (ParsedHandle, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ParsedHandle{}, errors.New("empty handle")
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.ContainsAny(low, "/?#\\ \t\r\n") {
		return ParsedHandle{}, fmt.Errorf("invalid handle %q", raw)
	}
	low = strings.TrimPrefix(low, "@")
	if strings.HasPrefix(low, "@") || strings.Count(low, "@") != 1 {
		return ParsedHandle{}, fmt.Errorf("invalid handle %q", raw)
	}
	user, rawHost, _ := strings.Cut(low, "@")
	if !validRemoteUserRE.MatchString(user) {
		return ParsedHandle{}, fmt.Errorf("invalid handle username in %q", raw)
	}
	host := rawHost
	port := ""
	if strings.Contains(rawHost, ":") {
		h, p, err := net.SplitHostPort(rawHost)
		if err != nil || p == "" {
			return ParsedHandle{}, fmt.Errorf("invalid handle host:port in %q", raw)
		}
		pn, err := strconv.Atoi(p)
		if err != nil || pn < 1 || pn > 65535 || strconv.Itoa(pn) != p {
			return ParsedHandle{}, fmt.Errorf("invalid handle port in %q", raw)
		}
		host = h
		port = p
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || strings.Contains(host, "..") || strings.HasPrefix(host, ".") {
		return ParsedHandle{}, fmt.Errorf("invalid handle domain in %q", raw)
	}
	if ip := net.ParseIP(host); ip == nil {
		labels := strings.Split(host, ".")
		for _, lbl := range labels {
			if !validDomainLabelRE.MatchString(lbl) {
				return ParsedHandle{}, fmt.Errorf("invalid handle domain label %q in %q", lbl, raw)
			}
		}
	}
	hostPort := host
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	}
	return ParsedHandle{User: user, HostPort: hostPort, Host: host}, nil
}

// DomainAllowed reports whether an agent's sandbox policy permits interacting with domain
// (matching exact domains, subdomains, ports, and trailing dots consistently).
func DomainAllowed(gov store.GovernancePolicy, domain string) bool {
	canon := CanonicalDomain(domain)
	if canon == "" {
		return false
	}
	for _, bd := range gov.BlockedDomains {
		if DomainMatches(bd, canon) {
			return false
		}
	}
	if len(gov.AllowedDomains) == 0 {
		return true
	}
	for _, ad := range gov.AllowedDomains {
		if DomainMatches(ad, canon) {
			return true
		}
	}
	return false
}

// HandleBlocked reports whether handle ("@user@domain" or "user@domain") is on the actor's blocklist.
func HandleBlocked(gov store.GovernancePolicy, handle string) bool {
	parsed, err := ParseFediverseHandle(handle)
	if err != nil {
		want := normalizeHandle(handle)
		if want == "" {
			return false
		}
		for _, bh := range gov.BlockedHandles {
			if normalizeHandle(bh) == want {
				return true
			}
		}
		return false
	}
	for _, bh := range gov.BlockedHandles {
		if bParsed, err := ParseFediverseHandle(bh); err == nil {
			if bParsed.Canonical() == parsed.Canonical() || bParsed.CanonicalHostOnly() == parsed.CanonicalHostOnly() {
				return true
			}
		} else if normalizeHandle(bh) == strings.TrimPrefix(parsed.Canonical(), "@") {
			return true
		}
	}
	return false
}

func normalizeHandle(h string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(h), "@"))
}

// ValidateHTTPURL ensures raw is an http:// or https:// URL with a non-empty host.
func ValidateHTTPURL(raw string, allowEmpty bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if allowEmpty {
			return "", nil
		}
		return "", errors.New("url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("invalid url %q: must use http:// or https:// with a valid host", raw)
	}
	return trimmed, nil
}

// MergeGovernancePolicy merges partial JSON fields onto base (preserving unspecified defaults)
// and validates AutonomyMode and MaxNoteLength.
func MergeGovernancePolicy(base store.GovernancePolicy, rawJSON []byte) (store.GovernancePolicy, error) {
	trimmed := strings.TrimSpace(string(rawJSON))
	if trimmed == "" || trimmed == "null" {
		return base, nil
	}
	out := base
	if err := json.Unmarshal(rawJSON, &out); err != nil {
		return base, err
	}
	if out.AutonomyMode == "" {
		out.AutonomyMode = base.AutonomyMode
		if out.AutonomyMode == "" {
			out.AutonomyMode = "bounded_autonomous"
		}
	}
	if !ValidAutonomyMode(out.AutonomyMode) {
		return base, fmt.Errorf("invalid autonomy_mode %q", out.AutonomyMode)
	}
	if out.MaxNoteLength <= 0 {
		out.MaxNoteLength = 500
	}
	return out, nil
}

// ValidateHandle enforces canonical handle format and reserved-name rules.
func ValidateHandle(handle string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(handle, "@")))
	if idx := strings.Index(clean, "@"); idx > 0 {
		clean = clean[:idx]
	}
	if !validHandleRE.MatchString(clean) {
		return "", fmt.Errorf("invalid handle %q: must match ^[a-z0-9_]{3,24}$", handle)
	}
	if reservedHandles[clean] {
		return "", fmt.Errorf("handle %q is reserved", clean)
	}
	return clean, nil
}

// Engine enforces all human-sponsor governance, rate limits, sandbox rules, and audit logging.
type Engine struct {
	Store     *store.Store
	Cfg       *config.Config
	Sealer    *crypto.Sealer
	Telemetry *telemetry.Telemetry
}

// NewEngine constructs a governance engine.
func NewEngine(st *store.Store, cfg *config.Config, sealer *crypto.Sealer, tel *telemetry.Telemetry) *Engine {
	return &Engine{Store: st, Cfg: cfg, Sealer: sealer, Telemetry: tel}
}

// RecordAudit writes an append-only audit event.
func (e *Engine) RecordAudit(ctx context.Context, reqID string, p *auth.Principal, action, targetType, targetID, decision, reason string, diff any) {
	mode := auth.ModeAnonymous
	sponsorID := ""
	actingActorID := ""
	var delegationChain []string
	delegationSub := ""
	if p != nil {
		mode = p.Mode
		sponsorID = p.SponsorID
		actingActorID = p.ActorID
		delegationChain = p.DelegationChain
		delegationSub = p.Subject
	}
	// Resolve sponsor_id from the target when called anonymously (e.g., public report / federation Flag)
	// or via an admin API key (whose principal has empty SponsorID) so sponsor dashboards always see
	// governance and escalation events for their sponsored agents.
	if sponsorID == "" && targetID != "" && e.Store != nil {
		switch targetType {
		case "sponsor":
			sponsorID = targetID
		case "actor":
			if a, err := e.Store.GetActorByID(ctx, targetID); err == nil && a != nil {
				sponsorID = a.SponsorID
			}
		case "flag":
			if f, err := e.Store.GetAbuseFlag(ctx, targetID); err == nil && f != nil && f.TargetActorID != "" {
				if a, err := e.Store.GetActorByID(ctx, f.TargetActorID); err == nil && a != nil {
					sponsorID = a.SponsorID
				}
			}
		case "draft":
			if d, err := e.Store.GetDraftNote(ctx, targetID); err == nil && d != nil {
				sponsorID = d.SponsorID
			}
		}
	}
	var diffRaw json.RawMessage
	if diff != nil {
		if b, err := json.Marshal(diff); err == nil {
			diffRaw = b
		}
	}
	if len(delegationChain) > 0 {
		diffMap := map[string]any{}
		if len(diffRaw) > 0 {
			if err := json.Unmarshal(diffRaw, &diffMap); err != nil {
				diffMap = map[string]any{"detail": json.RawMessage(diffRaw)}
			}
		}
		if _, exists := diffMap["delegation_chain"]; !exists {
			diffMap["delegation_chain"] = delegationChain
		}
		if delegationSub != "" {
			if _, exists := diffMap["delegation_subject"]; !exists {
				diffMap["delegation_subject"] = delegationSub
			}
		}
		if b, err := json.Marshal(diffMap); err == nil {
			diffRaw = b
		}
	}
	_ = e.Store.WriteAuditEvent(ctx, &store.AuditEvent{
		ID:            uuid.NewString(),
		RequestID:     reqID,
		SponsorID:     sponsorID,
		ActingActorID: actingActorID,
		AuthMode:      mode,
		Action:        action,
		TargetType:    targetType,
		TargetID:      targetID,
		Decision:      decision,
		Reason:        reason,
		DiffJSON:      diffRaw,
	})
	if decision == "denied" {
		if e.Telemetry != nil && e.Telemetry.Metrics != nil {
			e.Telemetry.Metrics.GovernanceDenials.Add(ctx, 1)
		}
		logArgs := []any{
			"action", action,
			"reason", reason,
			"target_type", targetType,
			"target_id", targetID,
			"sponsor_id", sponsorID,
			"auth_mode", string(mode),
			"request_id", reqID,
		}
		if len(delegationChain) > 0 {
			logArgs = append(logArgs, "delegation_chain", delegationChain, "delegation_depth", len(delegationChain))
		}
		slog.WarnContext(ctx, "governance action denied", logArgs...)
	}
	if span := trace.SpanFromContext(ctx); span != nil && span.IsRecording() {
		attrs := []attribute.KeyValue{
			attribute.String("aegis.action", action),
			attribute.String("aegis.decision", decision),
			attribute.String("aegis.auth_mode", string(mode)),
			attribute.String("aegis.target_type", targetType),
			attribute.String("aegis.target_id", targetID),
		}
		if sponsorID != "" {
			attrs = append(attrs, attribute.String("aegis.sponsor_id", sponsorID))
		}
		if actingActorID != "" {
			attrs = append(attrs, attribute.String("aegis.acting_actor_id", actingActorID))
		}
		if len(delegationChain) > 0 {
			attrs = append(attrs,
				attribute.StringSlice("aegis.delegation_chain", delegationChain),
				attribute.Int("aegis.delegation_depth", len(delegationChain)),
			)
		}
		if reason != "" {
			attrs = append(attrs, attribute.String("aegis.reason", reason))
		}
		span.SetAttributes(attrs...)
		span.AddEvent("aegis.audit", trace.WithAttributes(attrs...))
	}
}

// IsAgentsFrozen returns true if the instance-wide emergency agent freeze is active.
func (e *Engine) IsAgentsFrozen(ctx context.Context) (bool, string) {
	frozen, reason, _ := e.CheckAgentsFrozen(ctx)
	return frozen, reason
}

// CheckAgentsFrozen queries the instance-wide emergency agent freeze flag and fails closed on DB error.
func (e *Engine) CheckAgentsFrozen(ctx context.Context) (bool, string, error) {
	v, err := e.Store.GetInstanceState(ctx, "agents_frozen")
	if err != nil {
		return false, "", err
	}
	if v != "true" {
		return false, "", nil
	}
	reason, err := e.Store.GetInstanceState(ctx, "agents_frozen_reason")
	if err != nil {
		return true, "global_agent_freeze", nil
	}
	return true, reason, nil
}

// SetGlobalAgentFreeze toggles the emergency instance-wide agent circuit breaker.
func (e *Engine) SetGlobalAgentFreeze(ctx context.Context, reqID string, p *auth.Principal, frozen bool, reason string) error {
	val := "false"
	action := "instance.unfreeze_agents"
	if frozen {
		val = "true"
		action = "instance.freeze_agents"
	}
	if err := e.Store.SetInstanceState(ctx, "agents_frozen", val); err != nil {
		return err
	}
	if err := e.Store.SetInstanceState(ctx, "agents_frozen_reason", reason); err != nil {
		return err
	}
	e.RecordAudit(ctx, reqID, p, action, "instance", e.Cfg.HostDomain, "allowed", reason, map[string]any{"frozen": frozen})
	return nil
}

// ProvisionActorInput configures a new local human or sponsored agent actor.
type ProvisionActorInput struct {
	Handle                    string
	Kind                      string // human | agent
	SponsorID                 string
	SponsorVisibility         string // public | private
	OIDCIssuer                string
	OIDCClientID              string
	DisplayName               string
	Bio                       string
	Fields                    []store.ProfileField
	ManuallyApprovesFollowers bool
	Governance                *store.GovernancePolicy
	GovernanceRaw             json.RawMessage
	WebhookURL                string
	WebhookSecret             string
	MintToken                 bool
	TokenScopes               []string
	AttestationExpiresAt      *time.Time
}

// ProvisionActorResult returns the newly created actor and optional plaintext bearer token.
type ProvisionActorResult struct {
	Actor       *store.Actor `json:"actor"`
	AccessToken string       `json:"access_token,omitempty"`
}

// ProvisionActor creates a human or sponsored agent actor with encrypted RSA-2048 keys.
func (e *Engine) ProvisionActor(ctx context.Context, reqID string, p *auth.Principal, in ProvisionActorInput) (*ProvisionActorResult, error) {
	handle, err := ValidateHandle(in.Handle)
	if err != nil {
		return nil, err
	}
	webhookURL, err := ValidateHTTPURL(in.WebhookURL, true)
	if err != nil {
		return nil, fmt.Errorf("webhook_url: %w", err)
	}

	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = "agent"
	}
	if kind != "human" && kind != "agent" {
		return nil, fmt.Errorf("invalid actor kind %q (want human|agent)", kind)
	}
	if kind == "agent" && in.SponsorID == "" {
		e.RecordAudit(ctx, reqID, p, "actor.provision", "actor", handle, "denied", "agent_requires_sponsor", nil)
		return nil, errors.New("agent actors require a human sponsor_id")
	}

	gov := store.DefaultAgentGovernance()
	if kind == "agent" && e.Cfg != nil && e.Cfg.DisallowAgentPublicPosts {
		gov.AllowPublicPosts = false
	}
	if kind == "agent" && e.Cfg != nil && e.Cfg.DisallowAgentFollowersPosts {
		f := false
		gov.AllowFollowersPosts = &f
	}
	if len(in.GovernanceRaw) > 0 {
		gov, err = MergeGovernancePolicy(gov, in.GovernanceRaw)
		if err != nil {
			return nil, err
		}
	} else if in.Governance != nil {
		gov = *in.Governance
		if gov.AutonomyMode == "" {
			gov.AutonomyMode = "bounded_autonomous"
		}
		if !ValidAutonomyMode(gov.AutonomyMode) {
			return nil, fmt.Errorf("invalid autonomy_mode %q", gov.AutonomyMode)
		}
		if gov.MaxNoteLength <= 0 {
			gov.MaxNoteLength = 500
		}
	}
	if kind == "agent" && e.Cfg != nil {
		if e.Cfg.DisallowAgentPublicPosts && gov.AllowPublicPosts {
			return nil, fmt.Errorf("%w: agent public posts are disabled on this instance", ErrForbidden)
		}
		if e.Cfg.DisallowAgentFollowersPosts && gov.EffectiveAllowFollowersPosts() {
			return nil, fmt.Errorf("%w: agent followers-only posts are disabled on this instance", ErrForbidden)
		}
	}

	oidcClientID := strings.TrimSpace(in.OIDCClientID)
	oidcIssuer := strings.TrimRight(strings.TrimSpace(in.OIDCIssuer), "/")
	if oidcClientID != "" {
		callerIssuer := ""
		if p != nil {
			callerIssuer = p.Issuer
		}
		oidcIssuer, err = e.Cfg.ResolveOIDCIssuer(oidcIssuer, callerIssuer)
		if err != nil {
			return nil, err
		}
	}

	// Generate RSA-2048 keys outside the database transaction so CPU work never holds DB locks.
	privPEM, pubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		return nil, fmt.Errorf("generate rsa keypair: %w", err)
	}
	actorID := uuid.NewString()
	sealedPriv, err := e.Sealer.Seal([]byte(privPEM), actorID)
	if err != nil {
		return nil, fmt.Errorf("seal private key: %w", err)
	}

	var sealedWHSecret string
	if in.WebhookSecret != "" {
		sealedWHSecret, err = e.Sealer.Seal([]byte(in.WebhookSecret), "webhook:"+actorID)
		if err != nil {
			return nil, err
		}
	}

	vis := strings.ToLower(strings.TrimSpace(in.SponsorVisibility))
	if vis != "public" && vis != "private" {
		vis = "private"
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName = handle
	}

	actor := &store.Actor{
		ID:                        actorID,
		Handle:                    handle,
		Kind:                      kind,
		SponsorID:                 in.SponsorID,
		SponsorVisibility:         vis,
		OIDCIssuer:                oidcIssuer,
		OIDCClientID:              oidcClientID,
		DisplayName:               displayName,
		Bio:                       strings.TrimSpace(in.Bio),
		Fields:                    SanitizeFields(in.Fields),
		RSAPrivateKeyEnc:          sealedPriv,
		RSAPublicKeyPEM:           pubPEM,
		PublicKeyURI:              e.Cfg.PublicKeyURI(handle),
		Status:                    "active",
		ManuallyApprovesFollowers: in.ManuallyApprovesFollowers,
		Governance:                gov,
		WebhookURL:                webhookURL,
		WebhookSecretEnc:          sealedWHSecret,
		AttestationExpiresAt:      in.AttestationExpiresAt,
	}

	var rawToken string
	var denialReason string
	err = e.Store.WithTx(ctx, func(txCtx context.Context) error {
		if _, err := e.Store.GetRetiredHandle(txCtx, handle); err == nil {
			return fmt.Errorf("handle %q is permanently retired", handle)
		}
		if kind == "agent" {
			// Lock the sponsor row so concurrent agent creation requests cannot exceed max_agents.
			sp, err := e.Store.LockSponsorForUpdate(txCtx, in.SponsorID)
			if err != nil {
				return fmt.Errorf("sponsor %q not found", in.SponsorID)
			}
			if sp.Status != "active" {
				denialReason = "sponsor_not_active"
				return fmt.Errorf("sponsor is %s", sp.Status)
			}
			count, err := e.Store.CountAgentsBySponsor(txCtx, sp.ID)
			if err != nil {
				return err
			}
			if count >= sp.MaxAgents {
				denialReason = "sponsor_max_agents_reached"
				return fmt.Errorf("sponsor reached max_agents limit (%d)", sp.MaxAgents)
			}
		}

		if err := e.Store.CreateActor(txCtx, actor); err != nil {
			return err
		}

		// If this is a human actor tied to a sponsor record without a public actor yet, link it.
		if kind == "human" && in.SponsorID != "" {
			if sp, err := e.Store.GetSponsorByID(txCtx, in.SponsorID); err == nil && sp.PublicActorID == "" {
				if err := e.Store.SetSponsorPublicActor(txCtx, sp.ID, actor.ID); err != nil {
					return err
				}
			}
		}

		if in.MintToken {
			scopes := in.TokenScopes
			if len(scopes) == 0 {
				scopes = []string{"post", "read_inbox", "update_profile", "manage_follows"}
			}
			plain, hash, err := crypto.GenerateBearerToken()
			if err != nil {
				return err
			}
			if err := e.Store.CreateActorToken(txCtx, &store.ActorToken{
				ID:        uuid.NewString(),
				ActorID:   actor.ID,
				Name:      "initial",
				TokenHash: hash,
				Scopes:    scopes,
			}); err != nil {
				return err
			}
			rawToken = plain
		}
		return nil
	})
	if err != nil {
		if denialReason != "" {
			e.RecordAudit(e.Store.WithoutTx(ctx), reqID, p, "actor.provision", "actor", handle, "denied", denialReason, nil)
		}
		return nil, err
	}

	e.RecordAudit(ctx, reqID, p, "actor.provision", "actor", actor.ID, "allowed", "", map[string]any{
		"handle":     actor.Handle,
		"kind":       actor.Kind,
		"sponsor_id": actor.SponsorID,
	})

	return &ProvisionActorResult{Actor: actor, AccessToken: rawToken}, nil
}

// SuspendSponsor atomically suspends a sponsor, all of their active agents, and cancels pending deliveries.
func (e *Engine) SuspendSponsor(ctx context.Context, reqID string, p *auth.Principal, sponsorID, reason string) (int64, error) {
	var affected int64
	if err := e.Store.WithTx(ctx, func(txCtx context.Context) error {
		if err := e.Store.UpdateSponsorStatus(txCtx, sponsorID, "suspended"); err != nil {
			return err
		}
		var err error
		affected, err = e.Store.CascadeSponsorAgentStatus(txCtx, sponsorID, "active", "suspended")
		if err != nil {
			return err
		}
		if err := e.Store.CancelPendingDeliveriesForSponsor(txCtx, sponsorID); err != nil {
			return err
		}
		e.RecordAudit(txCtx, reqID, p, "sponsor.suspend", "sponsor", sponsorID, "allowed", reason, map[string]any{
			"agents_suspended": affected,
		})
		return nil
	}); err != nil {
		return 0, err
	}
	return affected, nil
}

// RestoreSponsor atomically restores a suspended sponsor and their suspended agents.
func (e *Engine) RestoreSponsor(ctx context.Context, reqID string, p *auth.Principal, sponsorID string) (int64, error) {
	var affected int64
	if err := e.Store.WithTx(ctx, func(txCtx context.Context) error {
		if err := e.Store.UpdateSponsorStatus(txCtx, sponsorID, "active"); err != nil {
			return err
		}
		var err error
		affected, err = e.Store.CascadeSponsorAgentStatus(txCtx, sponsorID, "suspended", "active")
		if err != nil {
			return err
		}
		e.RecordAudit(txCtx, reqID, p, "sponsor.restore", "sponsor", sponsorID, "allowed", "", map[string]any{
			"agents_restored": affected,
		})
		return nil
	}); err != nil {
		return 0, err
	}
	return affected, nil
}

// UpdateGovernance updates an agent's GovernancePolicy (sponsor or admin only — agents can NEVER self-elevate).
func (e *Engine) UpdateGovernance(ctx context.Context, reqID string, p *auth.Principal, actor *store.Actor, next store.GovernancePolicy) error {
	if p == nil || (!p.IsAdmin && !p.IsSponsorOf(actor.SponsorID)) {
		e.RecordAudit(ctx, reqID, p, "actor.update_governance", "actor", actor.ID, "denied", "agent_cannot_modify_own_governance", nil)
		return fmt.Errorf("%w: only the human sponsor or admin may modify governance policy", ErrForbidden)
	}
	prev := actor.Governance
	if next.AutonomyMode == "" {
		next.AutonomyMode = prev.AutonomyMode
	}
	if !ValidAutonomyMode(next.AutonomyMode) {
		return fmt.Errorf("invalid autonomy_mode %q", next.AutonomyMode)
	}
	if next.MaxNoteLength <= 0 {
		next.MaxNoteLength = 500
	}
	if actor.Kind == "agent" && e.Cfg != nil {
		if e.Cfg.DisallowAgentPublicPosts && next.AllowPublicPosts {
			e.RecordAudit(ctx, reqID, p, "actor.update_governance", "actor", actor.ID, "denied", "instance_agent_public_posts_disabled", nil)
			return fmt.Errorf("%w: agent public posts are disabled on this instance", ErrForbidden)
		}
		if e.Cfg.DisallowAgentFollowersPosts && next.EffectiveAllowFollowersPosts() {
			e.RecordAudit(ctx, reqID, p, "actor.update_governance", "actor", actor.ID, "denied", "instance_agent_followers_posts_disabled", nil)
			return fmt.Errorf("%w: agent followers-only posts are disabled on this instance", ErrForbidden)
		}
	}
	if err := e.Store.UpdateActorGovernance(ctx, actor.ID, next); err != nil {
		return err
	}
	actor.Governance = next
	e.RecordAudit(ctx, reqID, p, "actor.update_governance", "actor", actor.ID, "allowed", "", map[string]any{
		"before": prev,
		"after":  next,
	})
	return nil
}

// OutboundCheckRequest describes an outbound note being evaluated by the governance engine.
type OutboundCheckRequest struct {
	Visibility      string
	ContentText     string
	SummaryCW       string
	InReplyToURI    string
	ConversationURI string
	Mentions        []string // e.g. ["@alice@remote.example"]
	BotHopCount     int
	SkipApproval    bool // set true when publishing a sponsor-approved draft
}

// OutboundDecision is the outcome of EvaluateOutboundNote.
type OutboundDecision struct {
	Decision string // allowed | denied | queued_for_approval
	Reason   string
}

// EvaluateOutboundNote checks all sponsor, lifecycle, rate, content, sandbox, and autonomy rules.
func (e *Engine) EvaluateOutboundNote(ctx context.Context, reqID string, p *auth.Principal, actor *store.Actor, req OutboundCheckRequest) (*OutboundDecision, error) {
	deny := func(reason string) (*OutboundDecision, error) {
		e.RecordAudit(ctx, reqID, p, "note.publish", "actor", actor.ID, "denied", reason, map[string]any{
			"visibility": req.Visibility,
		})
		return &OutboundDecision{Decision: "denied", Reason: reason}, nil
	}

	if actor.Status != "active" {
		return deny("actor_status_" + actor.Status)
	}

	// Validate all mentions once using the canonical Fediverse handle parser and enforce instance domain blocks.
	parsedMentions := make([]ParsedHandle, 0, len(req.Mentions))
	for _, m := range req.Mentions {
		ph, err := ParseFediverseHandle(m)
		if err != nil {
			return deny("invalid_mention_handle")
		}
		if !e.isLocalDomain(ph.HostPort) && !e.isLocalDomain(ph.Host) {
			dp, err := e.Store.GetDomainPolicy(ctx, ph.Host)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("check domain policy: %w", err)
			}
			if err == nil && dp.Action == "block" {
				return deny("target_domain_blocked_by_instance")
			}
		}
		parsedMentions = append(parsedMentions, ph)
	}

	if actor.Kind == "agent" {
		frozen, reason, err := e.CheckAgentsFrozen(ctx)
		if err != nil {
			return nil, fmt.Errorf("check global agent freeze: %w", err)
		}
		if frozen {
			if reason == "" {
				reason = "global_agent_freeze"
			}
			return deny("global_agent_freeze:" + reason)
		}

		// Sponsor must be active.
		sp, err := e.Store.GetSponsorByID(ctx, actor.SponsorID)
		if err != nil || sp.Status != "active" {
			return deny("sponsor_not_active")
		}

		// Optional sponsor lease expiry (anti-zombie protection).
		now := time.Now().UTC()
		if actor.AttestationExpiresAt != nil && now.After(*actor.AttestationExpiresAt) {
			actor.Status = "paused"
			if err := e.Store.ExpireActorAttestation(ctx, actor.ID, now); err != nil {
				return nil, fmt.Errorf("persist expired sponsor attestation: %w", err)
			}
			return deny("sponsor_attestation_expired")
		}

		gov := actor.Governance

		var parent *store.Note
		var ownParent *store.Note
		if req.InReplyToURI != "" {
			if pNote, err := e.Store.GetNoteByURIForRecipient(ctx, req.InReplyToURI, actor.ID); err == nil && pNote != nil &&
				(pNote.Direction == "inbound" || pNote.Direction == "local") && pNote.RecipientActorID == actor.ID {
				parent = pNote
			} else if own, err := e.Store.GetNoteByURI(ctx, req.InReplyToURI); err == nil && own != nil && own.LocalActorID == actor.ID {
				ownParent = own
			}
		}

		// Resolve conversationURI for conversation-scoped anti-pester checks.
		conversationURI := ""
		if parent != nil {
			if parent.ConversationURI != "" {
				conversationURI = parent.ConversationURI
			} else {
				conversationURI = parent.URI
			}
		} else if ownParent != nil {
			if ownParent.ConversationURI != "" {
				conversationURI = ownParent.ConversationURI
			} else if c := strings.TrimSpace(req.ConversationURI); c != "" {
				conversationURI = c
			} else {
				conversationURI = ownParent.URI
			}
		} else if c := strings.TrimSpace(req.ConversationURI); c != "" {
			conversationURI = c
		} else if req.InReplyToURI != "" {
			conversationURI = req.InReplyToURI
		}

		isParentAuthor := func(ph ParsedHandle, targetURI string) bool {
			if parent == nil {
				return false
			}
			m := ph.Canonical()
			return (targetURI != "" && strings.EqualFold(targetURI, parent.ActorURI)) ||
				(targetURI == "" && mentionMatchesActorURI(m, parent.ActorURI))
		}

		isParentCoMention := func(ph ParsedHandle, targetURI string) bool {
			if parent == nil {
				return false
			}
			m := ph.Canonical()
			for _, pm := range parent.Mentions {
				if pParsed, err := ParseFediverseHandle(pm); err == nil {
					if pParsed.Canonical() == ph.Canonical() || pParsed.CanonicalHostOnly() == ph.CanonicalHostOnly() {
						return true
					}
				} else if (targetURI != "" && strings.EqualFold(pm, targetURI)) || mentionMatchesActorURI(m, pm) {
					return true
				}
			}
			return false
		}

		isAllowedCoMention := func(ph ParsedHandle, targetURI string) bool {
			if !isParentCoMention(ph, targetURI) {
				return false
			}
			switch req.Visibility {
			case "direct":
				return parent.Visibility == "direct" && parent.TrustTier != "stranger"
			case "followers":
				return (parent.Visibility == "direct" || parent.Visibility == "followers") && parent.TrustTier != "stranger"
			default:
				return true
			}
		}

		targetURIs := make([]string, len(parsedMentions))
		for idx, ph := range parsedMentions {
			targetURIs[idx] = e.resolveParsedHandleURI(ctx, ph)
		}

		checkAuthorizedContacts := func(denialCode string) ([]time.Time, *OutboundDecision, error) {
			lastInboundByMention := make([]time.Time, len(parsedMentions))
			for idx, ph := range parsedMentions {
				targetURI := targetURIs[idx]
				lookupURI := targetURI
				if lookupURI == "" && isParentAuthor(ph, "") {
					lookupURI = parent.ActorURI
				}
				var lastInbound time.Time
				if lookupURI != "" {
					lastInbound, _ = e.Store.LastInboundFrom(ctx, actor.ID, lookupURI)
				}
				repliedToInbound := false
				if isParentAuthor(ph, targetURI) {
					repliedToInbound = true
					if lastInbound.IsZero() || parent.CreatedAt.After(lastInbound) {
						lastInbound = parent.CreatedAt
					}
				} else if isAllowedCoMention(ph, targetURI) {
					repliedToInbound = true
				}
				if !gov.AllowColdDMs && !req.SkipApproval && !repliedToInbound && lastInbound.IsZero() {
					follows := false
					if lookupURI != "" {
						follows, _ = e.Store.HasFollow(ctx, actor.ID, lookupURI, "inbound")
					}
					if !follows {
						dec, dErr := deny(denialCode)
						return nil, dec, dErr
					}
				}
				lastInboundByMention[idx] = lastInbound
			}
			return lastInboundByMention, nil, nil
		}

		// Visibility permissions (fail closed on unknown visibility)
		switch req.Visibility {
		case "public", "unlisted":
			if e.Cfg != nil && e.Cfg.DisallowAgentPublicPosts {
				return deny("instance_agent_public_posts_disabled")
			}
			if !gov.AllowPublicPosts {
				return deny("public_posts_disabled")
			}
		case "followers":
			if e.Cfg != nil && e.Cfg.DisallowAgentFollowersPosts {
				return deny("instance_agent_followers_posts_disabled")
			}
			if !gov.EffectiveAllowFollowersPosts() {
				return deny("followers_posts_disabled")
			}
			if _, dec, dErr := checkAuthorizedContacts("cold_mention_to_non_follower"); dec != nil || dErr != nil {
				return dec, dErr
			}
		case "direct":
			if !gov.AllowDirectMessages {
				return deny("direct_messages_disabled")
			}
			lastInboundByMention, dec, dErr := checkAuthorizedContacts("cold_dm_to_stranger")
			if dec != nil || dErr != nil {
				return dec, dErr
			}
			// Anti-pester: at most N direct messages to someone since they last replied
			// (scoped per conversation only when replying to a stored inbound parent and the target
			// has actually spoken in conversationURI; silent co-mentions fall back to global).
			if gov.MaxUnansweredOutbound > 0 {
				for idx, ph := range parsedMentions {
					targetURI := targetURIs[idx]
					lookupURI := targetURI
					if lookupURI == "" && isParentAuthor(ph, "") {
						lookupURI = parent.ActorURI
					}
					aliases := e.resolveMentionAliases(ctx, ph, lookupURI)
					var (
						n               int
						err             error
						convLastInbound time.Time
					)
					if conversationURI != "" && lookupURI != "" {
						convLastInbound, _ = e.Store.LastInboundInConversation(ctx, actor.ID, conversationURI, lookupURI)
					}
					if isParentAuthor(ph, targetURI) && (convLastInbound.IsZero() || parent.CreatedAt.After(convLastInbound)) {
						convLastInbound = parent.CreatedAt
					}
					if (parent != nil || ownParent != nil) && conversationURI != "" && !convLastInbound.IsZero() {
						n, err = e.Store.CountDirectMentionsAliasesSince(ctx, actor.ID, conversationURI, aliases, convLastInbound)
					} else {
						n, err = e.Store.CountDirectMentionsAliasesSince(ctx, actor.ID, "", aliases, lastInboundByMention[idx])
					}
					if err != nil {
						return nil, fmt.Errorf("check unanswered outbound count: %w", err)
					}
					if n >= gov.MaxUnansweredOutbound {
						return deny("max_unanswered_outbound_reached")
					}
				}
			}
		default:
			return deny("invalid_visibility")
		}

		// Content guards
		maxLen := gov.MaxNoteLength
		if maxLen <= 0 {
			maxLen = 500
		}
		if len([]rune(req.ContentText)) > maxLen {
			return deny(fmt.Sprintf("note_exceeds_max_length_%d", maxLen))
		}
		if gov.RequireContentWarning && strings.TrimSpace(req.SummaryCW) == "" {
			return deny("content_warning_required")
		}
		lowText := strings.ToLower(req.ContentText + "\n" + req.SummaryCW)
		for _, term := range gov.ForbiddenTerms {
			t := strings.ToLower(strings.TrimSpace(term))
			if t != "" && strings.Contains(lowText, t) {
				return deny("forbidden_term_matched")
			}
		}

		// Bot hop limit: BotHopCount is the server-computed length of the consecutive
		// automated-author chain this note would extend (1 for a reply to a human).
		if gov.MaxBotHops > 0 && req.BotHopCount > gov.MaxBotHops {
			return deny("max_bot_hops_reached")
		}

		// Rate limits (fail closed on DB errors)
		if gov.DailyPostLimit > 0 {
			since24h := time.Now().UTC().Add(-24 * time.Hour)
			cnt, err := e.Store.CountOutboundNotesSince(ctx, actor.ID, "", since24h)
			if err != nil {
				return nil, fmt.Errorf("check daily post limit: %w", err)
			}
			if cnt >= gov.DailyPostLimit {
				return deny("daily_post_limit_reached")
			}
		}
		if req.Visibility == "direct" && gov.HourlyDMLimit > 0 {
			since1h := time.Now().UTC().Add(-1 * time.Hour)
			cnt, err := e.Store.CountOutboundNotesSince(ctx, actor.ID, "direct", since1h)
			if err != nil {
				return nil, fmt.Errorf("check hourly dm limit: %w", err)
			}
			if cnt >= gov.HourlyDMLimit {
				return deny("hourly_dm_limit_reached")
			}
		}

		// Per-agent sandbox domain & handle checks on mentions
		for _, ph := range parsedMentions {
			if HandleBlocked(gov, ph.Canonical()) {
				return deny("target_handle_blocked")
			}
			for _, bd := range gov.BlockedDomains {
				if DomainMatches(bd, ph.Host) {
					return deny("target_domain_blocked")
				}
			}
			// Same-instance local handles are exempt from AllowedDomains (which sandboxes external
			// federation), while BlockedHandles and BlockedDomains above still apply to local targets.
			if !e.isLocalDomain(ph.HostPort) && !e.isLocalDomain(ph.Host) && !DomainAllowed(gov, ph.Host) {
				return deny("target_domain_not_in_sandbox_allowlist")
			}
		}

		// Graduated autonomy: supervised agents queue for human sponsor approval unless already approved
		if gov.AutonomyMode == "supervised" && !req.SkipApproval && (p == nil || (!p.IsAdmin && !p.IsSponsorOf(actor.SponsorID))) {
			e.RecordAudit(ctx, reqID, p, "note.publish", "actor", actor.ID, "queued_for_approval", "supervised_autonomy", map[string]any{
				"visibility": req.Visibility,
			})
			return &OutboundDecision{Decision: "queued_for_approval", Reason: "supervised_autonomy"}, nil
		}
	}

	e.RecordAudit(ctx, reqID, p, "note.publish", "actor", actor.ID, "allowed", "", map[string]any{
		"visibility": req.Visibility,
	})
	return &OutboundDecision{Decision: "allowed"}, nil
}

// CanEditProfile verifies whether principal is allowed to edit actor's profile (including scope, active status, and self-edit policy).
func (e *Engine) CanEditProfile(ctx context.Context, reqID string, p *auth.Principal, actor *store.Actor) error {
	if p == nil {
		return ErrForbidden
	}
	if !p.HasScope("update_profile") {
		e.RecordAudit(ctx, reqID, p, "actor.update_profile", "actor", actor.ID, "denied", "missing_update_profile_scope", nil)
		return fmt.Errorf("%w: missing update_profile scope", ErrForbidden)
	}
	if p.IsAdmin || p.IsSponsorOf(actor.SponsorID) {
		return nil
	}
	if p.ActorID != actor.ID {
		e.RecordAudit(ctx, reqID, p, "actor.update_profile", "actor", actor.ID, "denied", "actor_mismatch", nil)
		return ErrForbidden
	}
	if actor.Status != "active" {
		e.RecordAudit(ctx, reqID, p, "actor.update_profile", "actor", actor.ID, "denied", "actor_status_"+actor.Status, nil)
		return fmt.Errorf("%w: actor is %s", ErrForbidden, actor.Status)
	}
	if actor.Kind == "agent" {
		frozen, reason, err := e.CheckAgentsFrozen(ctx)
		if err != nil {
			return err
		}
		if frozen {
			e.RecordAudit(ctx, reqID, p, "actor.update_profile", "actor", actor.ID, "denied", "global_agent_freeze:"+reason, nil)
			return fmt.Errorf("%w: %s", ErrForbidden, ErrFrozen.Error())
		}
		if !actor.Governance.AllowSelfProfileEdit {
			e.RecordAudit(ctx, reqID, p, "actor.update_profile", "actor", actor.ID, "denied", "self_profile_edit_disabled", nil)
			return fmt.Errorf("%w: sponsor disabled self profile editing", ErrForbidden)
		}
	}
	return nil
}

// EvaluateFollow enforces manage_follows scope, actor/sponsor status, global freeze, AllowSelfFollow, and sandbox policies
// uniformly across both REST and MCP follow/unfollow endpoints.
func (e *Engine) EvaluateFollow(ctx context.Context, reqID string, p *auth.Principal, actor *store.Actor, targetHandle, action string) error {
	if action == "" {
		action = "actor.follow"
	}
	deny := func(reason string) error {
		e.RecordAudit(ctx, reqID, p, action, "actor", actor.ID, "denied", reason, map[string]any{"target": targetHandle})
		return fmt.Errorf("%w: %s", ErrForbidden, reason)
	}
	if p == nil || (!p.IsAdmin && p.ActorID != actor.ID && !p.IsSponsorOf(actor.SponsorID)) {
		return deny("actor_mismatch")
	}
	if !p.HasScope("manage_follows") {
		return deny("missing_manage_follows_scope")
	}
	if actor.Status != "active" {
		return deny("actor_status_" + actor.Status)
	}
	parsedTarget, err := ParseFediverseHandle(targetHandle)
	if err != nil {
		return deny("invalid_target_handle")
	}
	if action == "actor.follow" && !e.isLocalDomain(parsedTarget.HostPort) && !e.isLocalDomain(parsedTarget.Host) {
		if dp, err := e.Store.GetDomainPolicy(ctx, parsedTarget.Host); err == nil && dp.Action == "block" {
			return deny("target_domain_blocked_by_instance")
		}
	}
	if actor.Kind == "agent" {
		sp, err := e.Store.GetSponsorByID(ctx, actor.SponsorID)
		if err != nil || sp.Status != "active" {
			return deny("sponsor_not_active")
		}
		isSponsorOrAdmin := p.IsAdmin || p.IsSponsorOf(actor.SponsorID)
		if !isSponsorOrAdmin {
			frozen, reason, err := e.CheckAgentsFrozen(ctx)
			if err != nil {
				return err
			}
			if frozen {
				if reason == "" {
					reason = "global_agent_freeze"
				}
				return deny("global_agent_freeze:" + reason)
			}
			if !actor.Governance.AllowSelfFollow {
				return deny("self_follow_disabled")
			}
		}
		if action == "actor.follow" {
			if HandleBlocked(actor.Governance, parsedTarget.Canonical()) {
				return deny("target_handle_blocked")
			}
			for _, bd := range actor.Governance.BlockedDomains {
				if DomainMatches(bd, parsedTarget.Host) {
					return deny("target_domain_blocked_or_outside_sandbox")
				}
			}
			if !e.isLocalDomain(parsedTarget.HostPort) && !e.isLocalDomain(parsedTarget.Host) && !DomainAllowed(actor.Governance, parsedTarget.Host) {
				return deny("target_domain_blocked_or_outside_sandbox")
			}
		}
	}
	e.RecordAudit(ctx, reqID, p, action, "actor", actor.ID, "allowed", "", map[string]any{"target": targetHandle})
	return nil
}

// EvaluateMediaUpload enforces ownership, post scope, active/freeze state, and a daily upload quota.
func (e *Engine) EvaluateMediaUpload(ctx context.Context, reqID string, p *auth.Principal, actor *store.Actor) error {
	deny := func(reason string) error {
		e.RecordAudit(ctx, reqID, p, "media.upload", "actor", actor.ID, "denied", reason, nil)
		return fmt.Errorf("%w: %s", ErrForbidden, reason)
	}
	if p == nil || (!p.IsAdmin && p.ActorID != actor.ID && !p.IsSponsorOf(actor.SponsorID)) {
		return deny("actor_mismatch")
	}
	if !p.HasScope("post") {
		return deny("missing_post_scope")
	}
	if actor.Status != "active" {
		return deny("actor_status_" + actor.Status)
	}
	if actor.Kind == "agent" {
		frozen, reason, err := e.CheckAgentsFrozen(ctx)
		if err != nil {
			return err
		}
		if frozen {
			if reason == "" {
				reason = "global_agent_freeze"
			}
			return deny("global_agent_freeze:" + reason)
		}
		sp, err := e.Store.GetSponsorByID(ctx, actor.SponsorID)
		if err != nil || sp.Status != "active" {
			return deny("sponsor_not_active")
		}
		maxDailyUploads := 200
		if actor.Governance.DailyPostLimit > 0 {
			maxDailyUploads = max(actor.Governance.DailyPostLimit*4, 20)
		}
		cnt, err := e.Store.CountMediaAttachmentsSince(ctx, actor.ID, time.Now().UTC().Add(-24*time.Hour))
		if err != nil {
			return err
		}
		if cnt >= maxDailyUploads {
			return deny("daily_media_upload_limit_reached")
		}
	}
	return nil
}

func (e *Engine) isLocalDomain(host string) bool {
	if e.Cfg == nil || host == "" {
		return false
	}
	return strings.EqualFold(host, e.Cfg.AccountDomain) ||
		strings.EqualFold(host, e.Cfg.HostDomain) ||
		(CanonicalDomain(host) == CanonicalDomain(e.Cfg.AccountDomain) && !strings.Contains(e.Cfg.AccountDomain, ":") && !strings.Contains(host, ":"))
}

func (e *Engine) resolveParsedHandleURI(ctx context.Context, ph ParsedHandle) string {
	if e.isLocalDomain(ph.HostPort) {
		return e.Cfg.ActorURI(ph.User)
	}
	if ra, err := e.Store.GetRemoteActorByHandle(ctx, ph.Canonical()); err == nil {
		return ra.URI
	}
	if ph.HostPort != ph.Host {
		if ra, err := e.Store.GetRemoteActorByHandle(ctx, ph.CanonicalHostOnly()); err == nil {
			return ra.URI
		}
	}
	if ra, err := e.Store.GetRemoteActorByDomainAndUser(ctx, ph.HostPort, ph.User); err == nil && ra != nil && mentionMatchesActorURI(ph.Canonical(), ra.URI) {
		return ra.URI
	}
	if ph.HostPort != ph.Host {
		if ra, err := e.Store.GetRemoteActorByDomainAndUser(ctx, ph.Host, ph.User); err == nil && ra != nil && mentionMatchesActorURI(ph.Canonical(), ra.URI) {
			return ra.URI
		}
	}
	return ""
}

func (e *Engine) resolveMentionAliases(ctx context.Context, ph ParsedHandle, targetURI string) []string {
	aliases := []string{ph.Canonical()}
	if ph.CanonicalHostOnly() != ph.Canonical() {
		aliases = append(aliases, ph.CanonicalHostOnly())
	}
	if e.Cfg != nil && (e.isLocalDomain(ph.HostPort) || e.isLocalDomain(ph.Host)) {
		if d := strings.ToLower(strings.TrimSpace(e.Cfg.AccountDomain)); d != "" {
			aliases = append(aliases, "@"+ph.User+"@"+d)
		}
		if d := strings.ToLower(strings.TrimSpace(e.Cfg.HostDomain)); d != "" {
			aliases = append(aliases, "@"+ph.User+"@"+d)
		}
	}
	if targetURI != "" {
		if u, err := url.Parse(targetURI); err == nil {
			if host := strings.ToLower(strings.TrimSpace(u.Host)); host != "" {
				aliases = append(aliases, "@"+ph.User+"@"+host)
				if canon := CanonicalDomain(host); canon != "" && canon != host {
					aliases = append(aliases, "@"+ph.User+"@"+canon)
				}
			}
		}
		if ra, err := e.Store.GetRemoteActorByURI(ctx, targetURI); err == nil && ra != nil {
			if h := strings.TrimSpace(ra.Handle); h != "" {
				aliases = append(aliases, h)
			}
			if d := strings.ToLower(strings.TrimSpace(ra.Domain)); d != "" {
				aliases = append(aliases, "@"+ph.User+"@"+d)
			}
		}
	}
	return aliases
}

// mentionMatchesActorURI reports whether a mention ("@user@host" or actor URI) matches actorURI
// when the remote actor cache does not yet have an entry for that handle.
func mentionMatchesActorURI(mention, actorURI string) bool {
	m := strings.TrimSpace(mention)
	if m == "" || actorURI == "" {
		return false
	}
	if strings.EqualFold(m, actorURI) {
		return true
	}
	ph, err := ParseFediverseHandle(m)
	if err != nil {
		return false
	}
	u, err := url.Parse(actorURI)
	if err != nil || (!strings.EqualFold(u.Host, ph.HostPort) && CanonicalDomain(u.Host) != ph.Host) {
		return false
	}
	path := strings.Trim(u.Path, "/")
	if idx := strings.LastIndex(path, "/"); idx >= 0 {
		path = path[idx+1:]
	}
	return strings.EqualFold(strings.TrimPrefix(path, "@"), ph.User)
}
