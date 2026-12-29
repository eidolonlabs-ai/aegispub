package governance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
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

var validHandleRE = regexp.MustCompile(`^[a-z0-9_]{3,24}$`)

var reservedHandles = map[string]bool{
	"admin": true, "administrator": true, "support": true, "safety": true,
	"root": true, "api": true, "mcp": true, "gateway": true, "rooms": true,
	"social": true, "matrix": true, "eidolon": true, "aegis": true, "aegispub": true,
	"postmaster": true, "abuse": true, "system": true, "help": true,
	"conduit": true, "tuwunel": true, "well-known": true, "inbox": true, "outbox": true,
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

// DomainAllowed reports whether an agent's sandbox policy permits interacting with domain.
func DomainAllowed(gov store.GovernancePolicy, domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	for _, bd := range gov.BlockedDomains {
		if strings.EqualFold(strings.TrimSpace(bd), domain) {
			return false
		}
	}
	if len(gov.AllowedDomains) == 0 {
		return true
	}
	for _, ad := range gov.AllowedDomains {
		if strings.EqualFold(strings.TrimSpace(ad), domain) {
			return true
		}
	}
	return false
}

// HandleBlocked reports whether handle ("@user@domain") is on the actor's blocklist.
func HandleBlocked(gov store.GovernancePolicy, handle string) bool {
	for _, bh := range gov.BlockedHandles {
		if strings.EqualFold(strings.TrimSpace(bh), strings.TrimSpace(handle)) {
			return true
		}
	}
	return false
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
	v, _ := e.Store.GetInstanceState(ctx, "agents_frozen")
	if v != "true" {
		return false, ""
	}
	reason, _ := e.Store.GetInstanceState(ctx, "agents_frozen_reason")
	return true, reason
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
	OIDCClientID              string
	DisplayName               string
	Bio                       string
	Fields                    []store.ProfileField
	ManuallyApprovesFollowers bool
	Governance                *store.GovernancePolicy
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
	if _, err := e.Store.GetRetiredHandle(ctx, handle); err == nil {
		return nil, fmt.Errorf("handle %q is permanently retired", handle)
	}

	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = "agent"
	}
	if kind != "human" && kind != "agent" {
		return nil, fmt.Errorf("invalid actor kind %q (want human|agent)", kind)
	}

	if kind == "agent" {
		if in.SponsorID == "" {
			e.RecordAudit(ctx, reqID, p, "actor.provision", "actor", handle, "denied", "agent_requires_sponsor", nil)
			return nil, errors.New("agent actors require a human sponsor_id")
		}
		sp, err := e.Store.GetSponsorByID(ctx, in.SponsorID)
		if err != nil {
			return nil, fmt.Errorf("sponsor %q not found", in.SponsorID)
		}
		if sp.Status != "active" {
			e.RecordAudit(ctx, reqID, p, "actor.provision", "actor", handle, "denied", "sponsor_not_active", nil)
			return nil, fmt.Errorf("sponsor is %s", sp.Status)
		}
		count, err := e.Store.CountAgentsBySponsor(ctx, sp.ID)
		if err != nil {
			return nil, err
		}
		if count >= sp.MaxAgents {
			e.RecordAudit(ctx, reqID, p, "actor.provision", "actor", handle, "denied", "sponsor_max_agents_reached", nil)
			return nil, fmt.Errorf("sponsor reached max_agents limit (%d)", sp.MaxAgents)
		}
	}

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

	gov := store.DefaultAgentGovernance()
	if in.Governance != nil {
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
		OIDCClientID:              strings.TrimSpace(in.OIDCClientID),
		DisplayName:               displayName,
		Bio:                       strings.TrimSpace(in.Bio),
		Fields:                    SanitizeFields(in.Fields),
		RSAPrivateKeyEnc:          sealedPriv,
		RSAPublicKeyPEM:           pubPEM,
		PublicKeyURI:              e.Cfg.PublicKeyURI(handle),
		Status:                    "active",
		ManuallyApprovesFollowers: in.ManuallyApprovesFollowers,
		Governance:                gov,
		WebhookURL:                strings.TrimSpace(in.WebhookURL),
		WebhookSecretEnc:          sealedWHSecret,
		AttestationExpiresAt:      in.AttestationExpiresAt,
	}

	if err := e.Store.CreateActor(ctx, actor); err != nil {
		return nil, err
	}

	// If this is a human actor tied to a sponsor record without a public actor yet, link it.
	if kind == "human" && in.SponsorID != "" {
		if sp, err := e.Store.GetSponsorByID(ctx, in.SponsorID); err == nil && sp.PublicActorID == "" {
			_ = e.Store.SetSponsorPublicActor(ctx, sp.ID, actor.ID)
		}
	}

	var rawToken string
	if in.MintToken {
		scopes := in.TokenScopes
		if len(scopes) == 0 {
			scopes = []string{"post", "read_inbox", "update_profile", "manage_follows"}
		}
		plain, hash, err := crypto.GenerateBearerToken()
		if err != nil {
			return nil, err
		}
		if err := e.Store.CreateActorToken(ctx, &store.ActorToken{
			ID:        uuid.NewString(),
			ActorID:   actor.ID,
			Name:      "initial",
			TokenHash: hash,
			Scopes:    scopes,
		}); err != nil {
			return nil, err
		}
		rawToken = plain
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
	if err := e.Store.UpdateSponsorStatus(ctx, sponsorID, "suspended"); err != nil {
		return 0, err
	}
	affected, err := e.Store.CascadeSponsorAgentStatus(ctx, sponsorID, "active", "suspended")
	if err != nil {
		return 0, err
	}
	_ = e.Store.CancelPendingDeliveriesForSponsor(ctx, sponsorID)
	e.RecordAudit(ctx, reqID, p, "sponsor.suspend", "sponsor", sponsorID, "allowed", reason, map[string]any{
		"agents_suspended": affected,
	})
	return affected, nil
}

// RestoreSponsor restores a suspended sponsor and their suspended agents.
func (e *Engine) RestoreSponsor(ctx context.Context, reqID string, p *auth.Principal, sponsorID string) (int64, error) {
	if err := e.Store.UpdateSponsorStatus(ctx, sponsorID, "active"); err != nil {
		return 0, err
	}
	affected, err := e.Store.CascadeSponsorAgentStatus(ctx, sponsorID, "suspended", "active")
	if err != nil {
		return 0, err
	}
	e.RecordAudit(ctx, reqID, p, "sponsor.restore", "sponsor", sponsorID, "allowed", "", map[string]any{
		"agents_restored": affected,
	})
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
	actor.Governance = next
	if err := e.Store.UpdateActor(ctx, actor); err != nil {
		return err
	}
	e.RecordAudit(ctx, reqID, p, "actor.update_governance", "actor", actor.ID, "allowed", "", map[string]any{
		"before": prev,
		"after":  next,
	})
	return nil
}

// OutboundCheckRequest describes an outbound note being evaluated by the governance engine.
type OutboundCheckRequest struct {
	Visibility   string
	ContentText  string
	SummaryCW    string
	InReplyToURI string
	Mentions     []string // e.g. ["@alice@mastodon.social"]
	BotHopCount  int
	SkipApproval bool // set true when publishing a sponsor-approved draft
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

	if actor.Kind == "agent" {
		if frozen, reason := e.IsAgentsFrozen(ctx); frozen {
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
		if actor.AttestationExpiresAt != nil && time.Now().UTC().After(*actor.AttestationExpiresAt) {
			actor.Status = "paused"
			_ = e.Store.UpdateActor(ctx, actor)
			return deny("sponsor_attestation_expired")
		}

		gov := actor.Governance

		// Visibility permissions
		switch req.Visibility {
		case "public", "unlisted":
			if !gov.AllowPublicPosts {
				return deny("public_posts_disabled")
			}
		case "direct":
			if !gov.AllowDirectMessages {
				return deny("direct_messages_disabled")
			}
			for _, m := range req.Mentions {
				targetURI := e.resolveHandleURI(ctx, m)
				var lastInbound time.Time
				if targetURI != "" {
					lastInbound, _ = e.Store.LastInboundFrom(ctx, actor.ID, targetURI)
				}
				// Replying to a verified inbound note sent to this agent is never a cold DM
				// to THAT sender, even when they do not follow the agent yet. Verify the current
				// mention target actually matches parent.ActorURI so an agent cannot piggyback
				// an unrelated stranger onto an inbound reply.
				repliedToInbound := false
				if req.InReplyToURI != "" {
					if parent, err := e.Store.GetNoteByURI(ctx, req.InReplyToURI); err == nil && parent != nil &&
						parent.Direction == "inbound" && parent.RecipientActorID == actor.ID {
						if (targetURI != "" && strings.EqualFold(targetURI, parent.ActorURI)) ||
							(targetURI == "" && mentionMatchesActorURI(m, parent.ActorURI)) {
							repliedToInbound = true
							if lastInbound.IsZero() || parent.CreatedAt.After(lastInbound) {
								lastInbound = parent.CreatedAt
							}
						}
					}
				}
				// No cold DMs: the target must have written to this agent or follow it.
				// A sponsor-approved draft may contact a stranger deliberately.
				if !gov.AllowColdDMs && !req.SkipApproval && !repliedToInbound && lastInbound.IsZero() {
					follows := false
					if targetURI != "" {
						follows, _ = e.Store.HasFollow(ctx, actor.ID, targetURI, "inbound")
					}
					if !follows {
						return deny("cold_dm_to_stranger")
					}
				}
				// Anti-pester: at most N direct messages to someone since they last replied.
				// This holds even for sponsor-approved drafts.
				if gov.MaxUnansweredOutbound > 0 {
					n, err := e.Store.CountDirectMentionsSince(ctx, actor.ID, m, lastInbound)
					if err == nil && n >= gov.MaxUnansweredOutbound {
						return deny("max_unanswered_outbound_reached")
					}
				}
			}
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
		lowText := strings.ToLower(req.ContentText)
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

		// Rate limits
		if gov.DailyPostLimit > 0 {
			since24h := time.Now().UTC().Add(-24 * time.Hour)
			cnt, err := e.Store.CountOutboundNotesSince(ctx, actor.ID, "", since24h)
			if err == nil && cnt >= gov.DailyPostLimit {
				return deny("daily_post_limit_reached")
			}
		}
		if req.Visibility == "direct" && gov.HourlyDMLimit > 0 {
			since1h := time.Now().UTC().Add(-1 * time.Hour)
			cnt, err := e.Store.CountOutboundNotesSince(ctx, actor.ID, "direct", since1h)
			if err == nil && cnt >= gov.HourlyDMLimit {
				return deny("hourly_dm_limit_reached")
			}
		}

		// Per-agent sandbox domain & handle checks on mentions
		for _, m := range req.Mentions {
			mClean := strings.ToLower(strings.TrimSpace(m))
			for _, bh := range gov.BlockedHandles {
				if strings.EqualFold(strings.TrimSpace(bh), mClean) {
					return deny("target_handle_blocked")
				}
			}
			domain := extractDomainFromHandle(mClean)
			if domain != "" {
				for _, bd := range gov.BlockedDomains {
					if strings.EqualFold(strings.TrimSpace(bd), domain) {
						return deny("target_domain_blocked")
					}
				}
				if len(gov.AllowedDomains) > 0 {
					allowed := false
					for _, ad := range gov.AllowedDomains {
						if strings.EqualFold(strings.TrimSpace(ad), domain) {
							allowed = true
							break
						}
					}
					if !allowed {
						return deny("target_domain_not_in_sandbox_allowlist")
					}
				}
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

// CanEditProfile verifies whether principal is allowed to edit actor's profile.
func (e *Engine) CanEditProfile(ctx context.Context, reqID string, p *auth.Principal, actor *store.Actor) error {
	if p == nil {
		return ErrForbidden
	}
	if p.IsAdmin || p.IsSponsorOf(actor.SponsorID) {
		return nil
	}
	if p.ActorID != actor.ID {
		e.RecordAudit(ctx, reqID, p, "actor.update_profile", "actor", actor.ID, "denied", "actor_mismatch", nil)
		return ErrForbidden
	}
	if actor.Kind == "agent" && !actor.Governance.AllowSelfProfileEdit {
		e.RecordAudit(ctx, reqID, p, "actor.update_profile", "actor", actor.ID, "denied", "self_profile_edit_disabled", nil)
		return fmt.Errorf("%w: sponsor disabled self profile editing", ErrForbidden)
	}
	return nil
}

func extractDomainFromHandle(handle string) string {
	h := strings.TrimPrefix(strings.TrimSpace(handle), "@")
	if idx := strings.LastIndex(h, "@"); idx >= 0 && idx < len(h)-1 {
		return strings.ToLower(h[idx+1:])
	}
	return ""
}

// resolveHandleURI maps "@user@domain" to an actor URI for local actors or cached remote actors.
func (e *Engine) resolveHandleURI(ctx context.Context, handle string) string {
	h := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(handle), "@"))
	user, domain, ok := strings.Cut(h, "@")
	if !ok || user == "" {
		return ""
	}
	if domain == e.Cfg.AccountDomain || domain == e.Cfg.HostDomain {
		return e.Cfg.ActorURI(user)
	}
	if ra, err := e.Store.GetRemoteActorByHandle(ctx, "@"+h); err == nil {
		return ra.URI
	}
	return ""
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
	h := strings.ToLower(strings.TrimPrefix(m, "@"))
	user, domain, ok := strings.Cut(h, "@")
	if !ok || user == "" || domain == "" {
		return false
	}
	u, err := url.Parse(actorURI)
	if err != nil || !strings.EqualFold(u.Host, domain) {
		return false
	}
	path := strings.Trim(u.Path, "/")
	if idx := strings.LastIndex(path, "/"); idx >= 0 {
		path = path[idx+1:]
	}
	return strings.EqualFold(strings.TrimPrefix(path, "@"), user)
}
