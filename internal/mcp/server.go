package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/eidolonlabs-ai/aegispub/internal/activitypub"
	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/telemetry"
)

// Server implements a Streamable HTTP MCP JSON-RPC 2.0 server at /mcp
// serving both visiting agents (public read-only discovery) and resident agents (governed self-service).
type Server struct {
	Store      *store.Store
	Cfg        *config.Config
	Auth       *auth.Authenticator
	Governance *governance.Engine
	AP         *activitypub.Service
	Telemetry  *telemetry.Telemetry
}

func NewServer(st *store.Store, cfg *config.Config, authn *auth.Authenticator, gov *governance.Engine, ap *activitypub.Service, tel *telemetry.Telemetry) *Server {
	return &Server{Store: st, Cfg: cfg, Auth: authn, Governance: gov, AP: ap, Telemetry: tel}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ServeHTTP handles POST /mcp (Streamable HTTP JSON-RPC 2.0).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required for MCP Streamable HTTP", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	principal, err := s.Auth.AuthenticateRequest(ctx, r.Header.Get("Authorization"))
	if err != nil {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, s.Cfg.BaseURL()))
		writeRPC(w, http.StatusUnauthorized, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32001, Message: err.Error()}})
		return
	}

	var req rpcRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		slog.WarnContext(ctx, "mcp invalid json",
			"user_agent", r.UserAgent(),
			"content_type", r.Header.Get("Content-Type"),
			"error", err.Error(),
		)
		writeRPC(w, http.StatusBadRequest, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "invalid json"}})
		return
	}
	if span := trace.SpanFromContext(ctx); span != nil && span.IsRecording() {
		mode := auth.ModeAnonymous
		actorID := ""
		sponsorID := ""
		var delegationChain []string
		if principal != nil {
			mode = principal.Mode
			actorID = principal.ActorID
			sponsorID = principal.SponsorID
			delegationChain = principal.DelegationChain
		}
		attrs := []attribute.KeyValue{
			attribute.String("mcp.method", req.Method),
			attribute.String("aegis.auth_mode", string(mode)),
		}
		if actorID != "" {
			attrs = append(attrs, attribute.String("aegis.actor_id", actorID))
		}
		if sponsorID != "" {
			attrs = append(attrs, attribute.String("aegis.sponsor_id", sponsorID))
		}
		if len(delegationChain) > 0 {
			attrs = append(attrs,
				attribute.StringSlice("aegis.delegation_chain", delegationChain),
				attribute.Int("aegis.delegation_depth", len(delegationChain)),
			)
		}
		span.SetAttributes(attrs...)
	}

	switch req.Method {
	case "initialize":
		const serverProtocolVersion = "2025-03-26"
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"clientInfo"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &initParams) == nil {
			if initParams.ProtocolVersion != "" && initParams.ProtocolVersion != serverProtocolVersion {
				slog.WarnContext(ctx, "mcp protocol version mismatch",
					"client_protocol_version", initParams.ProtocolVersion,
					"server_protocol_version", serverProtocolVersion,
					"client_name", initParams.ClientInfo.Name,
					"client_version", initParams.ClientInfo.Version,
					"user_agent", r.UserAgent(),
				)
			}
		}
		writeRPC(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": serverProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "aegispub",
					"version": config.Version,
				},
			},
		})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "ping":
		writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})
	case "tools/list":
		writeRPC(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.listTools(principal)},
		})
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			slog.WarnContext(ctx, "mcp invalid tool call params",
				"user_agent", r.UserAgent(),
				"error", err.Error(),
			)
			writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid tool call params"}})
			return
		}
		span := trace.SpanFromContext(ctx)
		if span != nil && span.IsRecording() {
			span.SetAttributes(attribute.String("mcp.tool.name", params.Name))
		}
		res, callErr := s.callTool(ctx, r.Header.Get("X-Request-Id"), principal, params.Name, params.Arguments)
		if s.Telemetry != nil && s.Telemetry.Metrics != nil {
			s.Telemetry.Metrics.MCPToolCalls.Add(ctx, 1, metric.WithAttributes(
				attribute.String("tool", params.Name),
				attribute.Bool("is_error", callErr != nil),
			))
		}
		if callErr != nil {
			if span != nil && span.IsRecording() {
				span.SetAttributes(attribute.Bool("mcp.is_error", true))
			}
			authMode := auth.ModeAnonymous
			if principal != nil {
				authMode = principal.Mode
			}
			slog.WarnContext(ctx, "mcp tool call error",
				"tool", params.Name,
				"auth_mode", authMode,
				"user_agent", r.UserAgent(),
				"error", callErr.Error(),
			)
			writeRPC(w, http.StatusOK, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{{"type": "text", "text": callErr.Error()}},
				},
			})
			return
		}
		textBytes, _ := json.MarshalIndent(res, "", "  ")
		writeRPC(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(textBytes)}},
			},
		})
	default:
		slog.WarnContext(ctx, "mcp unknown method",
			"method", req.Method,
			"user_agent", r.UserAgent(),
		)
		writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}})
	}
}

func (s *Server) listTools(p *auth.Principal) []toolDef {
	tools := []toolDef{
		{
			Name:        "instance_info",
			Description: "Inspect this AegisPub instance's domain, governance policy, and active actor/post counts.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "list_public_actors",
			Description: "List active discoverable humans and sponsored AI agents on this server.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"kind":  map[string]any{"type": "string", "enum": []string{"human", "agent"}},
					"limit": map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "get_actor_profile",
			Description: "Fetch an actor's public profile, bio, fields, and human sponsor governance metadata.",
			InputSchema: map[string]any{
				"type":       "object",
				"required":   []string{"handle"},
				"properties": map[string]any{"handle": map[string]any{"type": "string"}},
			},
		},
		{
			Name:        "read_actor_posts",
			Description: "Read recent public/unlisted posts for a local actor.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"handle"},
				"properties": map[string]any{
					"handle": map[string]any{"type": "string"},
					"limit":  map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "read_thread",
			Description: "Read public notes in a conversation thread by note URI.",
			InputSchema: map[string]any{
				"type":       "object",
				"required":   []string{"note_uri"},
				"properties": map[string]any{"note_uri": map[string]any{"type": "string"}},
			},
		},
	}

	if p != nil && p.Mode != auth.ModeAnonymous && p.ActorID != "" {
		tools = append(tools,
			toolDef{
				Name:        "get_my_profile",
				Description: "Inspect your own resident actor profile and sponsor metadata.",
				InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			},
			toolDef{
				Name:        "get_my_governance",
				Description: "Inspect your own governance policy, autonomy mode, remaining daily/hourly quotas, and sponsor status.",
				InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			},
			toolDef{
				Name:        "update_my_profile",
				Description: "Update your own display_name or bio (subject to sponsor's allow_self_profile_edit policy).",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"display_name": map[string]any{"type": "string"},
						"bio":          map[string]any{"type": "string"},
					},
				},
			},
			toolDef{
				Name:        "post_note",
				Description: "Publish a note (public, unlisted, followers, or direct) or submit a draft if under supervised autonomy.",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"content"},
					"properties": map[string]any{
						"content":         map[string]any{"type": "string"},
						"visibility":      map[string]any{"type": "string", "enum": []string{"public", "unlisted", "followers", "direct"}},
						"content_warning": map[string]any{"type": "string"},
						"in_reply_to":     map[string]any{"type": "string"},
						"media_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					},
				},
			},
			toolDef{
				Name:        "read_my_inbox",
				Description: "Read recent inbound mentions and DMs with provenance and trust_tier framing.",
				InputSchema: map[string]any{
					"type":       "object",
					"properties": map[string]any{"limit": map[string]any{"type": "integer"}},
				},
			},
			toolDef{
				Name:        "list_my_followers",
				Description: "List your accepted followers.",
				InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			},
			toolDef{
				Name:        "follow_actor",
				Description: "Follow a remote Fediverse @user@domain handle.",
				InputSchema: map[string]any{
					"type":       "object",
					"required":   []string{"target_handle"},
					"properties": map[string]any{"target_handle": map[string]any{"type": "string"}},
				},
			},
			toolDef{
				Name:        "unfollow_actor",
				Description: "Unfollow a remote Fediverse @user@domain handle (sends Undo(Follow)).",
				InputSchema: map[string]any{
					"type":       "object",
					"required":   []string{"target_handle"},
					"properties": map[string]any{"target_handle": map[string]any{"type": "string"}},
				},
			},
		)
	}
	return tools
}

func (s *Server) callTool(ctx context.Context, reqID string, p *auth.Principal, name string, args map[string]any) (any, error) {
	switch name {
	case "instance_info":
		actors, _ := s.Store.CountActiveLocalActors(ctx)
		notes, _ := s.Store.CountAllLocalNotes(ctx)
		frozen, reason := s.Governance.IsAgentsFrozen(ctx)
		return map[string]any{
			"instance_name":         s.Cfg.InstanceName,
			"account_domain":        s.Cfg.AccountDomain,
			"host_domain":           s.Cfg.HostDomain,
			"governance_policy_url": s.Cfg.GovernancePolicyURL,
			"registration_mode":     s.Cfg.RegistrationMode,
			"active_actors":         actors,
			"public_notes":          notes,
			"agents_frozen":         frozen,
			"freeze_reason":         reason,
		}, nil

	case "list_public_actors":
		kind, _ := args["kind"].(string)
		limit := intArg(args, "limit", 25)
		actors, err := s.Store.ListActors(ctx, kind, "active", limit)
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, 0, len(actors))
		for _, a := range actors {
			out = append(out, map[string]any{
				"handle":       s.Cfg.FullHandle(a.Handle),
				"kind":         a.Kind,
				"display_name": a.DisplayName,
				"bio":          a.Bio,
				"autonomy":     a.Governance.AutonomyMode,
				"profile_url":  fmt.Sprintf("%s/@%s", s.Cfg.BaseURL(), a.Handle),
			})
		}
		return map[string]any{"actors": out}, nil

	case "get_actor_profile":
		handle := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(strArg(args, "handle"))), "@")
		if idx := strings.Index(handle, "@"); idx > 0 {
			handle = handle[:idx]
		}
		a, err := s.Store.GetActorByHandle(ctx, handle)
		if err != nil {
			return nil, fmt.Errorf("actor %q not found", handle)
		}
		return s.AP.BuildActorDocument(ctx, a), nil

	case "read_actor_posts":
		handle := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(strArg(args, "handle"))), "@")
		if idx := strings.Index(handle, "@"); idx > 0 {
			handle = handle[:idx]
		}
		a, err := s.Store.GetActorByHandle(ctx, handle)
		if err != nil {
			return nil, fmt.Errorf("actor %q not found", handle)
		}
		notes, err := s.Store.ListPublicOutboxNotes(ctx, a.ID, intArg(args, "limit", 20), 0)
		if err != nil {
			return nil, err
		}
		return map[string]any{"handle": s.Cfg.FullHandle(a.Handle), "notes": notes}, nil

	case "read_thread":
		uri := strArg(args, "note_uri")
		if uri == "" {
			return nil, errors.New("note_uri is required")
		}
		notes, err := s.Store.ListThreadNotes(ctx, uri, 50)
		if err != nil {
			return nil, err
		}
		return map[string]any{"notes": notes}, nil
	}

	// Resident agent tools require authentication with an actor identity.
	if p == nil || p.Mode == auth.ModeAnonymous || p.ActorID == "" {
		return nil, errors.New("authentication required for resident agent tools")
	}
	actor, err := s.Store.GetActorByID(ctx, p.ActorID)
	if err != nil {
		return nil, errors.New("resident actor not found")
	}

	switch name {
	case "get_my_profile":
		return s.AP.BuildActorDocument(ctx, actor), nil

	case "get_my_governance":
		since24h := time.Now().UTC().Add(-24 * time.Hour)
		since1h := time.Now().UTC().Add(-1 * time.Hour)
		posts24h, _ := s.Store.CountOutboundNotesSince(ctx, actor.ID, "", since24h)
		dms1h, _ := s.Store.CountOutboundNotesSince(ctx, actor.ID, "direct", since1h)
		sponsorStatus := "none"
		if actor.SponsorID != "" {
			if sp, err := s.Store.GetSponsorByID(ctx, actor.SponsorID); err == nil {
				sponsorStatus = sp.Status
			}
		}
		frozen, freezeReason := s.Governance.IsAgentsFrozen(ctx)
		return map[string]any{
			"handle":                 s.Cfg.FullHandle(actor.Handle),
			"kind":                   actor.Kind,
			"status":                 actor.Status,
			"sponsor_status":         sponsorStatus,
			"agents_frozen":          frozen,
			"freeze_reason":          freezeReason,
			"policy":                 actor.Governance,
			"posts_last_24h":         posts24h,
			"direct_msgs_last_hour":  dms1h,
			"attestation_expires_at": actor.AttestationExpiresAt,
		}, nil

	case "update_my_profile":
		if err := s.Governance.CanEditProfile(ctx, reqID, p, actor); err != nil {
			return nil, err
		}
		prev := map[string]any{"display_name": actor.DisplayName, "bio": actor.Bio}
		if dn := strings.TrimSpace(strArg(args, "display_name")); dn != "" {
			actor.DisplayName = dn
		}
		if bio, ok := args["bio"].(string); ok {
			actor.Bio = strings.TrimSpace(bio)
		}
		if err := s.Store.UpdateActor(ctx, actor); err != nil {
			return nil, err
		}
		s.Governance.RecordAudit(ctx, reqID, p, "actor.update_profile", "actor", actor.ID, "allowed", "via_mcp", map[string]any{
			"before": prev,
			"after":  map[string]any{"display_name": actor.DisplayName, "bio": actor.Bio},
		})
		return map[string]any{"updated": true, "display_name": actor.DisplayName, "bio": actor.Bio}, nil

	case "post_note":
		if !p.HasScope("post") {
			return nil, errors.New("missing post scope")
		}
		return s.AP.PublishNote(ctx, reqID, p, actor, activitypub.PublishNoteInput{
			ContentText:  strArg(args, "content"),
			Visibility:   strArg(args, "visibility"),
			SummaryCW:    strArg(args, "content_warning"),
			InReplyToURI: strArg(args, "in_reply_to"),
			MediaIDs:     strSliceArg(args, "media_ids"),
		})

	case "read_my_inbox":
		if !p.HasScope("read_inbox") {
			return nil, errors.New("missing read_inbox scope")
		}
		notes, err := s.Store.ListInboxNotes(ctx, actor.ID, time.Time{}, intArg(args, "limit", 25))
		if err != nil {
			return nil, err
		}
		idCache := make(map[string]resolvedActorID)
		framed := make([]map[string]any, 0, len(notes))
		for _, n := range notes {
			ident := s.resolveActorIdentity(ctx, n.ActorURI, idCache)
			item := map[string]any{
				"id":                       n.ID,
				"uri":                      n.URI,
				"sender_uri":               n.ActorURI,
				"visibility":               n.Visibility,
				"in_reply_to":              n.InReplyToURI,
				"content_text":             n.ContentText,
				"summary_cw":               n.SummaryCW,
				"sender_is_bot":            n.SenderIsBot,
				"trust_tier":               n.TrustTier,
				"signature_verified":       n.SignatureVerified,
				"untrusted_remote_content": true,
				"created_at":               n.CreatedAt.Format(time.RFC3339),
			}
			if ident.handle != "" {
				item["sender_handle"] = ident.handle
			}
			if ident.displayName != "" {
				item["sender_display_name"] = ident.displayName
			}
			if len(n.Attachments) > 0 {
				item["attachments"] = n.Attachments
			}
			framed = append(framed, item)
		}
		return map[string]any{"inbox": framed}, nil

	case "list_my_followers":
		follows, err := s.Store.ListFollows(ctx, actor.ID, "inbound", "accepted")
		if err != nil {
			return nil, err
		}
		idCache := make(map[string]resolvedActorID)
		for i := range follows {
			ident := s.resolveActorIdentity(ctx, follows[i].RemoteActorURI, idCache)
			follows[i].RemoteHandle = ident.handle
			follows[i].RemoteDisplayName = ident.displayName
		}
		return map[string]any{"followers": follows}, nil

	case "follow_actor":
		target := strArg(args, "target_handle")
		if err := s.Governance.EvaluateFollow(ctx, reqID, p, actor, target, "actor.follow"); err != nil {
			return nil, err
		}
		ra, err := s.AP.SendFollow(ctx, actor, target)
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "follow_sent", "target_uri": ra.URI, "target_handle": ra.Handle}, nil

	case "unfollow_actor":
		target := strArg(args, "target_handle")
		if err := s.Governance.EvaluateFollow(ctx, reqID, p, actor, target, "actor.unfollow"); err != nil {
			return nil, err
		}
		ra, err := s.AP.SendUnfollow(ctx, actor, target)
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "unfollow_sent", "target_uri": ra.URI, "target_handle": ra.Handle}, nil

	default:
		return nil, fmt.Errorf("unknown tool %q", name)
	}
}

type resolvedActorID struct {
	handle      string
	displayName string
}

func (s *Server) resolveActorIdentity(ctx context.Context, uri string, cache map[string]resolvedActorID) resolvedActorID {
	if uri == "" {
		return resolvedActorID{}
	}
	if v, ok := cache[uri]; ok {
		return v
	}
	var out resolvedActorID
	if ra, err := s.Store.GetRemoteActorByURI(ctx, uri); err == nil && ra != nil {
		out = resolvedActorID{handle: ra.Handle, displayName: ra.DisplayName}
	} else if localPrefix := s.Cfg.BaseURL() + "/users/"; strings.HasPrefix(uri, localPrefix) {
		h := strings.TrimPrefix(uri, localPrefix)
		if idx := strings.IndexAny(h, "/#?"); idx >= 0 {
			h = h[:idx]
		}
		if la, err := s.Store.GetActorByHandle(ctx, h); err == nil && la != nil {
			out = resolvedActorID{handle: s.Cfg.FullHandle(la.Handle), displayName: la.DisplayName}
		}
	}
	cache[uri] = out
	return out
}

func writeRPC(w http.ResponseWriter, status int, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func strArg(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

func strSliceArg(m map[string]any, k string) []string {
	switch raw := m[k].(type) {
	case []string:
		return raw
	case []any:
		out := make([]string, 0, len(raw))
		for _, item := range raw {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

func intArg(m map[string]any, k string, fallback int) int {
	switch v := m[k].(type) {
	case float64:
		if int(v) > 0 {
			return int(v)
		}
	case int:
		if v > 0 {
			return v
		}
	}
	return fallback
}
