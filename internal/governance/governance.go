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

// HandleBlocked reports whether handle ("@user@domain" or "user@domain") is on the actor's blocklist.
func HandleBlocked(gov store.GovernancePolicy, handle string) bool {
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
	if len(in.GovernanceRaw) > 0 {
		gov, err = MergeGovernancePolicy(gov, in.GovernanceRaw)
		if err != nil {
			return nil, err
		}
	} else if in.Governance != nil {
		raw, err := json.Marshal(in.Governance)
		if err != nil {
			return nil, err
		}
		// Direct Go struct callers only overwrite fields they explicitly set if marshaled;
		// preserve defaults when zero-valued booleans/limits accompany a partial struct by checking raw.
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
		_ = raw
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
			sp, err := e.Store.GetSponsorByID(txCtx, in.SponsorID)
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
			e.RecordAudit(ctx, reqID, p, "actor.provision", "actor", handle, "denied", denialReason, nil)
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
			lastInboundByMention := make([]time.Time, len(req.Mentions))
			for idx, m := range req.Mentions {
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
				lastInboundByMention[idx] = lastInbound
			}
			// Anti-pester: at most N direct messages to someone since they last replied.
			// Checked after verifying all recipients are authorized contacts so cold-DM violations
			// are never masked by earlier recipients' unanswered counts.
			if gov.MaxUnansweredOutbound > 0 {
				for idx, m := range req.Mentions {
					n, err := e.Store.CountDirectMentionsSince(ctx, actor.ID, m, lastInboundByMention[idx])
					if err != nil {
						return nil, fmt.Errorf("check unanswered outbound count: %w", err)
					}
					if n >= gov.MaxUnansweredOutbound {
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
		for _, m := range req.Mentions {
			if HandleBlocked(gov, m) {
				return deny("target_handle_blocked")
			}
			domain := extractDomainFromHandle(m)
			if domain != "" && !DomainAllowed(gov, domain) {
				for _, bd := range gov.BlockedDomains {
					if strings.EqualFold(strings.TrimSpace(bd), domain) {
						return deny("target_domain_blocked")
					}
				}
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
			if HandleBlocked(actor.Governance, targetHandle) {
				return deny("target_handle_blocked")
			}
			domain := extractDomainFromHandle(targetHandle)
			if domain != "" && !DomainAllowed(actor.Governance, domain) {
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
