package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/eidolonlabs-ai/aegispub/internal/activitypub"
	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/mcp"
	"github.com/eidolonlabs-ai/aegispub/internal/ratelimit"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/telemetry"
	"github.com/eidolonlabs-ai/aegispub/internal/web"
	"github.com/eidolonlabs-ai/aegispub/internal/webhooks"
)

// Server wires all HTTP routes: ActivityPub federation, discovery, HTML web views, MCP, and REST API.
type Server struct {
	Store      *store.Store
	Cfg        *config.Config
	Sealer     *crypto.Sealer
	Auth       *auth.Authenticator
	Governance *governance.Engine
	AP         *activitypub.Service
	Webhooks   *webhooks.Dispatcher
	Web        *web.Renderer
	MCP        *mcp.Server
	Telemetry  *telemetry.Telemetry

	reportLimiter      *ratelimit.Keyed
	publicLimiter      *ratelimit.Keyed
	profileEditOnce    sync.Once
	profileEditLimiter *ratelimit.Keyed
}

var (
	// Keep in sync with internal/activitypub/service.go mentionRE / inlineURLRE.
	draftMentionRE   = regexp.MustCompile(`(?:^|[^a-zA-Z0-9_./@-])(@[a-zA-Z0-9_](?:[a-zA-Z0-9_.-]*[a-zA-Z0-9_])?@[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*(?::[0-9]{1,5})?)`)
	draftInlineURLRE = regexp.MustCompile(`https?://[^\s"'<>]+`)
)

// explicitOnlyDraftMentions returns canonical handles from draftMentions that did NOT appear
// inline in origContent. When a sponsor edits draft text, mentions originally embedded in the
// body are re-derived from the edited body (so deleting "@victim@host" from the text drops them),
// while recipients supplied solely via the explicit mentions array (e.g. direct messages) are preserved.
func explicitOnlyDraftMentions(origContent string, draftMentions []string) []string {
	if len(draftMentions) == 0 {
		return nil
	}
	cleaned := draftInlineURLRE.ReplaceAllString(origContent, " ")
	inOrig := make(map[string]bool)
	for _, sm := range draftMentionRE.FindAllStringSubmatch(cleaned, -1) {
		if len(sm) < 2 {
			continue
		}
		if ph, err := governance.ParseFediverseHandle(sm[1]); err == nil {
			inOrig[ph.Canonical()] = true
		}
	}
	var out []string
	seen := make(map[string]bool)
	for _, m := range draftMentions {
		ph, err := governance.ParseFediverseHandle(m)
		if err != nil {
			continue
		}
		canon := ph.Canonical()
		if !inOrig[canon] && !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	return out
}

func (s *Server) allowProfileEdit(actorID string) bool {
	s.profileEditOnce.Do(func() {
		s.profileEditLimiter = ratelimit.NewPerMinute(5, 5)
	})
	return s.profileEditLimiter.Allow(actorID)
}

// Handler returns the instrumented root http.Handler.
func (s *Server) Handler() http.Handler {
	if s.Auth != nil && s.Auth.Telemetry == nil {
		s.Auth.Telemetry = s.Telemetry
	}
	if s.reportLimiter == nil {
		s.reportLimiter = ratelimit.NewPerHour(5, 5)
	}
	if s.publicLimiter == nil && s.Cfg != nil {
		s.publicLimiter = ratelimit.NewPerMinute(s.Cfg.PublicRatePerMin, max(s.Cfg.PublicRatePerMin/3, 1))
	}
	if s.MCP != nil && s.MCP.AllowExtraTokens == nil {
		lim := s.publicLimiter
		s.MCP.AllowExtraTokens = func(r *http.Request, extra int) bool {
			if lim == nil || extra <= 0 {
				return true
			}
			ip := s.clientIP(r)
			for range extra {
				if !lim.Allow(ip) {
					return false
				}
			}
			return true
		}
	}
	mux := http.NewServeMux()

	// --- Health & Readiness ---
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "aegispub"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Store.Ping(r.Context()); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "unavailable", "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
	})

	// --- Discovery (.well-known) ---
	mux.HandleFunc("GET /.well-known/webfinger", s.handleWebFinger)
	mux.HandleFunc("GET /.well-known/host-meta", s.handleHostMeta)
	mux.HandleFunc("GET /.well-known/nodeinfo", s.handleWellKnownNodeInfo)
	mux.HandleFunc("GET /nodeinfo/2.0", s.handleNodeInfo20)
	mux.HandleFunc("GET /.well-known/agent-card.json", s.handleInstanceAgentCard)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.handleOAuthProtectedResource)
	mux.HandleFunc("GET /llms.txt", s.handleLLMsTxt)
	mux.HandleFunc("GET /robots.txt", s.handleRobotsTxt)

	// --- Minimal HTML Web Views ---
	mux.HandleFunc("GET /{$}", s.Web.HandleHome)
	mux.HandleFunc("GET /assets/custom.css", s.Web.HandleCustomCSS)
	mux.HandleFunc("GET /governance", s.Web.HandleGovernance)
	mux.HandleFunc("GET /report/{handle}", s.handleReportFormGet)
	mux.HandleFunc("POST /report/{handle}", s.handleReportFormPost)
	if s.Cfg.SponsorUIEnabled {
		mux.HandleFunc("GET /console", s.Web.HandleConsole)
	}
	mux.HandleFunc("GET /{atHandle}", s.handleAtProfile)

	// --- ActivityPub Endpoints ---
	mux.HandleFunc("GET /users/{handle}", s.handleActorGet)
	mux.HandleFunc("GET /users/{handle}/agent-card.json", s.handleActorAgentCard)
	// Path-style key IDs ("<actor>/main-key"): migrated accounts keep these, and remote servers
	// dereference them to verify our signatures. Serve the actor document, which embeds the key.
	mux.HandleFunc("GET /users/{handle}/main-key", s.handleActorGet)
	mux.HandleFunc("GET /users/{handle}/outbox", s.handleOutbox)
	mux.HandleFunc("GET /users/{handle}/collections/featured", s.handleFeaturedCollection)
	mux.HandleFunc("GET /users/{handle}/feed.xml", s.handleActorFeed)
	mux.HandleFunc("GET /users/{handle}/followers", s.handleFollowersCollection)
	mux.HandleFunc("GET /users/{handle}/following", s.handleFollowingCollection)
	mux.HandleFunc("GET /users/{handle}/notes/{id}", s.handleNoteGet)
	// Preserve migrated legacy status permalinks (/users/{handle}/statuses/{id}).
	// Legacy /@{handle}/statuses/{id} redirects are handled in withLegacyStatusRedirects to avoid ServeMux wildcard conflicts.
	mux.HandleFunc("GET /users/{handle}/statuses/{id}", s.handleNoteGet)
	mux.HandleFunc("POST /users/{handle}/inbox", func(w http.ResponseWriter, r *http.Request) {
		s.AP.HandleInbox(w, r, r.PathValue("handle"))
	})
	mux.HandleFunc("POST /inbox", func(w http.ResponseWriter, r *http.Request) {
		s.AP.HandleInbox(w, r, "")
	})
	mux.HandleFunc("GET /media/avatars/{handle}", s.handleAvatarGet)
	mux.HandleFunc("GET /media/attachments/{id}", s.handleAttachmentGet)

	// --- Native Streamable HTTP MCP Server ---
	mux.Handle("POST /mcp", s.MCP)
	mux.HandleFunc("GET /mcp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST required for MCP Streamable HTTP", http.StatusMethodNotAllowed)
	})

	// --- Management & Governance REST API (/api/v1) ---
	mux.HandleFunc("POST /api/v1/sponsors", s.handleCreateSponsor)
	mux.HandleFunc("GET /api/v1/sponsors/{id}", s.handleGetSponsor)
	mux.HandleFunc("PATCH /api/v1/sponsors/{id}", s.handleUpdateSponsor)
	mux.HandleFunc("GET /api/v1/sponsors/{id}/dashboard", s.handleSponsorDashboard)
	mux.HandleFunc("GET /api/v1/sponsors/{id}/flags", s.handleSponsorFlags)
	mux.HandleFunc("POST /api/v1/sponsors/{id}/suspend", s.handleSuspendSponsor)
	mux.HandleFunc("POST /api/v1/sponsors/{id}/restore", s.handleRestoreSponsor)
	mux.HandleFunc("GET /api/v1/sponsors/{id}/audit-events", s.handleSponsorAuditEvents)
	mux.HandleFunc("POST /api/v1/flags/{id}/resolve", s.handleResolveFlag)

	mux.HandleFunc("POST /api/v1/actors", s.handleProvisionActor)
	mux.HandleFunc("GET /api/v1/actors/{handle}", s.handleGetActorAPI)
	mux.HandleFunc("PATCH /api/v1/actors/{handle}", s.handleUpdateActorAPI)
	mux.HandleFunc("PUT /api/v1/actors/{handle}/avatar", s.handleUploadAvatar)
	mux.HandleFunc("DELETE /api/v1/actors/{handle}", s.handleRetireActor)
	mux.HandleFunc("POST /api/v1/actors/{handle}/pause", s.handlePauseActor)
	mux.HandleFunc("POST /api/v1/actors/{handle}/resume", s.handleResumeActor)
	mux.HandleFunc("POST /api/v1/actors/{handle}/transfer-sponsor", s.handleTransferSponsor)
	mux.HandleFunc("POST /api/v1/actors/{handle}/move", s.handleMoveActor)
	mux.HandleFunc("PATCH /api/v1/actors/{handle}/governance", s.handleUpdateGovernance)
	mux.HandleFunc("GET /api/v1/actors/{handle}/tokens", s.handleListActorTokens)
	mux.HandleFunc("POST /api/v1/actors/{handle}/tokens", s.handleMintActorToken)
	mux.HandleFunc("DELETE /api/v1/actors/{handle}/tokens/{tokenId}", s.handleRevokeActorToken)

	mux.HandleFunc("POST /api/v1/actors/{handle}/media", s.handleUploadMedia)
	mux.HandleFunc("POST /api/v1/actors/{handle}/notes", s.handlePublishNote)
	mux.HandleFunc("POST /api/v1/actors/{handle}/pin/{noteId}", s.handlePinNote)
	mux.HandleFunc("DELETE /api/v1/actors/{handle}/pin/{noteId}", s.handleUnpinNote)
	mux.HandleFunc("GET /api/v1/actors/{handle}/inbox", s.handlePullInbox)
	mux.HandleFunc("GET /api/v1/actors/{handle}/conversations", s.handleListConversations)
	mux.HandleFunc("GET /api/v1/actors/{handle}/followers", s.handleListFollowersAPI)
	mux.HandleFunc("POST /api/v1/actors/{handle}/followers/approve", s.handleApproveFollowerAPI)
	mux.HandleFunc("POST /api/v1/actors/{handle}/followers/reject", s.handleRejectFollowerAPI)
	mux.HandleFunc("GET /api/v1/actors/{handle}/following", s.handleListFollowingAPI)
	mux.HandleFunc("POST /api/v1/actors/{handle}/follow", s.handleFollowAPI)
	mux.HandleFunc("DELETE /api/v1/actors/{handle}/follow", s.handleUnfollowAPI)
	mux.HandleFunc("POST /api/v1/actors/{handle}/unfollow", s.handleUnfollowAPI)

	mux.HandleFunc("GET /api/v1/drafts", s.handleListDrafts)
	mux.HandleFunc("POST /api/v1/drafts/{id}/decide", s.handleDecideDraft)

	mux.HandleFunc("POST /api/v1/register", s.handleHumanRegister)

	mux.HandleFunc("POST /api/v1/admin/freeze-agents", s.handleFreezeAgents)
	mux.HandleFunc("POST /api/v1/admin/unfreeze-agents", s.handleUnfreezeAgents)
	mux.HandleFunc("GET /api/v1/admin/domains", s.handleListDomainPolicies)
	mux.HandleFunc("POST /api/v1/admin/domains", s.handleUpsertDomainPolicy)
	mux.HandleFunc("DELETE /api/v1/admin/domains/{domain}", s.handleDeleteDomainPolicy)
	mux.HandleFunc("GET /api/v1/admin/blocked-actors", s.handleListBlockedActors)
	mux.HandleFunc("POST /api/v1/admin/blocked-actors", s.handleUpsertBlockedActor)
	mux.HandleFunc("DELETE /api/v1/admin/blocked-actors", s.handleDeleteBlockedActor)
	mux.HandleFunc("POST /api/v1/admin/invites", s.handleCreateInvite)
	mux.HandleFunc("PATCH /api/v1/admin/theme", s.handleUpdateTheme)
	mux.HandleFunc("GET /api/v1/admin/queues", s.handleAdminQueues)
	mux.HandleFunc("POST /api/v1/admin/queues/{kind}/{id}/retry", s.handleRetryDeadLetter)
	mux.HandleFunc("GET /api/v1/admin/audit-events", s.handleAdminAuditEvents)

	return otelhttp.NewHandler(
		withRequestID(s.withAccessLog(withRecover(s.withSecurityHeaders(s.withPublicRateLimit(s.withLegacyStatusRedirects(mux)))))),
		"aegispub.http",
		otelhttp.WithFilter(func(r *http.Request) bool {
			return r.URL.Path != "/healthz" && r.URL.Path != "/readyz"
		}),
	)
}

// withSecurityHeaders applies baseline HTTP security and cache-control headers across all routes.
func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		if s.Cfg != nil && s.Cfg.Scheme == "https" {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp" {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authenticateRequest(r *http.Request) (*auth.Principal, error) {
	return s.Auth.AuthenticateRequest(r.Context(), r.Header.Get("Authorization"))
}

// withPublicRateLimit limits unauthenticated (or invalidly authenticated) requests per client IP.
// Verified credentials are cached in the request context so REST and MCP handlers do not verify tokens twice.
// Inboxes have their own per-remote-host limiter (activitypub.Service), and health probes are exempt.
func (s *Server) withPublicRateLimit(next http.Handler) http.Handler {
	lim := s.publicLimiter
	if lim == nil && s.Cfg != nil {
		lim = ratelimit.NewPerMinute(s.Cfg.PublicRatePerMin, max(s.Cfg.PublicRatePerMin/3, 1))
		s.publicLimiter = lim
	}
	badJWTLim := ratelimit.NewPerMinute(max(s.Cfg.PublicRatePerMin, 30), 10)
	if s.Cfg.PublicRatePerMin <= 0 {
		badJWTLim = nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/healthz" || p == "/readyz" || (r.Method == http.MethodPost && (p == "/inbox" || strings.HasSuffix(p, "/inbox"))) {
			next.ServeHTTP(w, r)
			return
		}
		ip := s.clientIP(r)
		if authHdr := strings.TrimSpace(r.Header.Get("Authorization")); authHdr != "" {
			isJWT := strings.Count(authHdr, ".") == 2
			// Pre-gate asymmetric OIDC JWT crypto if this IP has exhausted its failed-JWT budget,
			// while still allowing cheap admin-key / SHA-256 native-token auth behind shared NATs.
			if isJWT && !badJWTLim.HasTokens(ip) {
				w.Header().Set("Retry-After", "60")
				writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate_limited"})
				return
			}
			prin, err := s.Auth.Authenticate(r.Context(), authHdr)
			r = r.WithContext(auth.WithCachedResult(r.Context(), prin, err))
			if err == nil && prin != nil && prin.Mode != auth.ModeAnonymous {
				next.ServeHTTP(w, r)
				return
			}
			if isJWT {
				badJWTLim.Allow(ip)
			}
		}
		if !lim.Allow(ip) {
			w.Header().Set("Retry-After", "60")
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate_limited"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) clientIP(r *http.Request) string {
	if s.Cfg.TrustProxyHeaders {
		if s.Cfg.TrustFlyClientIP {
			if ip := strings.TrimSpace(r.Header.Get("Fly-Client-IP")); ip != "" {
				if addr, err := netip.ParseAddr(ip); err == nil {
					return addr.String()
				}
			}
		}
		// Walk X-Forwarded-For from right to left so client-spoofed leftmost entries cannot
		// bypass per-IP rate limits when a single trusted reverse proxy appends the peer IP.
		if vals := r.Header.Values("X-Forwarded-For"); len(vals) > 0 {
			for i := len(vals) - 1; i >= 0; i-- {
				parts := strings.Split(vals[i], ",")
				for j := len(parts) - 1; j >= 0; j-- {
					cand := strings.TrimSpace(parts[j])
					if addr, err := netip.ParseAddr(cand); err == nil {
						return addr.String()
					}
				}
			}
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	n, err := s.ResponseWriter.Write(p)
	s.bytes += n
	return n, err
}

func (s *statusRecorder) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

// withRecover catches panics inside HTTP handlers so they emit trace-correlated JSON logs
// and mark the active OTel span as ERROR rather than leaking plain-text Go stdlog lines.
func withRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				err := fmt.Errorf("panic: %v", rec)
				if span := trace.SpanFromContext(r.Context()); span != nil && span.IsRecording() {
					span.RecordError(err)
					span.SetStatus(codes.Error, "panic")
				}
				slog.ErrorContext(r.Context(), "http panic recovered",
					"panic", fmt.Sprint(rec),
					"method", r.Method,
					"path", r.URL.Path,
					"request_id", r.Header.Get("X-Request-Id"),
				)
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal_server_error"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// withAccessLog writes one structured log line per request (trace-correlated via the request context).
func (s *Server) withAccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		level := slog.LevelInfo
		switch {
		case rec.status >= 500:
			level = slog.LevelError
		case rec.status == http.StatusUnauthorized || rec.status == http.StatusForbidden || rec.status == http.StatusTooManyRequests:
			level = slog.LevelWarn
		}
		args := []any{
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"bytes", rec.bytes,
			"duration_ms", time.Since(start).Milliseconds(),
			"client_ip", s.clientIP(r),
			"request_id", r.Header.Get("X-Request-Id"),
		}
		if rec.status >= 400 {
			args = append(args,
				"user_agent", r.UserAgent(),
				"accept", r.Header.Get("Accept"),
				"content_type", r.Header.Get("Content-Type"),
			)
		}
		slog.Log(r.Context(), level, "http request", args...)
	})
}

func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get("X-Request-Id")
		if reqID == "" {
			reqID = uuid.NewString()
			r.Header.Set("X-Request-Id", reqID)
		}
		w.Header().Set("X-Request-Id", reqID)
		if span := trace.SpanFromContext(r.Context()); span != nil {
			if sc := span.SpanContext(); sc.IsValid() {
				w.Header().Set("X-Trace-Id", sc.TraceID().String())
			}
			if span.IsRecording() {
				span.SetAttributes(attribute.String("aegis.request_id", reqID))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// --- Discovery Handlers ---

func (s *Server) handleWebFinger(w http.ResponseWriter, r *http.Request) {
	resource := strings.TrimSpace(r.URL.Query().Get("resource"))
	if !strings.HasPrefix(strings.ToLower(resource), "acct:") {
		http.Error(w, "resource must start with acct:", http.StatusBadRequest)
		return
	}
	acct := strings.TrimPrefix(strings.ToLower(resource), "acct:")
	parts := strings.SplitN(acct, "@", 2)
	if len(parts) != 2 || (parts[1] != s.Cfg.AccountDomain && parts[1] != s.Cfg.HostDomain) {
		http.NotFound(w, r)
		return
	}
	handle := parts[0]
	actor, err := s.Store.GetActorByHandle(r.Context(), handle)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if actor.Status == "retired" {
		http.Error(w, "account retired", http.StatusGone)
		return
	}
	actorURI := s.Cfg.ActorURI(handle)
	profileURL := fmt.Sprintf("%s/@%s", s.Cfg.BaseURL(), handle)
	activitypub.WriteJSON(w, http.StatusOK, "application/jrd+json; charset=utf-8", map[string]any{
		"subject": fmt.Sprintf("acct:%s@%s", handle, s.Cfg.AccountDomain),
		"aliases": []string{actorURI, profileURL},
		"links": []map[string]any{
			{"rel": "self", "type": "application/activity+json", "href": actorURI},
			{"rel": "http://webfinger.net/rel/profile-page", "type": "text/html", "href": profileURL},
		},
	})
}

func (s *Server) handleHostMeta(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xrd+xml; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<XRD xmlns="http://docs.oasis-open.org/ns/xri/xrd-1.0">
  <Link rel="lrdd" template="%s/.well-known/webfinger?resource={uri}"/>
</XRD>`, s.Cfg.BaseURL())
}

func (s *Server) handleWellKnownNodeInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"links": []map[string]any{{
			"rel":  "http://nodeinfo.diaspora.software/ns/schema/2.0",
			"href": s.Cfg.BaseURL() + "/nodeinfo/2.0",
		}},
	})
}

func (s *Server) handleNodeInfo20(w http.ResponseWriter, r *http.Request) {
	users, _ := s.Store.CountActiveLocalActors(r.Context())
	posts, _ := s.Store.CountAllLocalNotes(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"version": "2.0",
		"software": map[string]any{
			"name":    "aegispub",
			"version": config.Version,
		},
		"protocols": []string{"activitypub"},
		"usage": map[string]any{
			"users":      map[string]any{"total": users},
			"localPosts": posts,
		},
		"openRegistrations": s.Cfg.RegistrationMode == "open",
		"metadata": map[string]any{
			"nodeName":                   s.Cfg.InstanceName,
			"nodeDescription":            s.Cfg.InstanceDescription,
			"governancePolicyUrl":        s.Cfg.GovernancePolicyURL,
			"agentPublicPostsAllowed":    !s.Cfg.DisallowAgentPublicPosts,
			"agentFollowersPostsAllowed": !s.Cfg.DisallowAgentFollowersPosts,
		},
	})
}

func (s *Server) handleInstanceAgentCard(w http.ResponseWriter, r *http.Request) {
	issuers := make([]string, 0, len(s.Cfg.OIDCIssuers))
	for _, iss := range s.Cfg.OIDCIssuers {
		issuers = append(issuers, iss.IssuerURL)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":                  s.Cfg.InstanceName,
		"description":           s.Cfg.InstanceDescription,
		"url":                   s.Cfg.BaseURL(),
		"version":               config.Version,
		"protocols":             []string{"activitypub", "mcp"},
		"mcp_endpoint":          s.Cfg.BaseURL() + "/mcp",
		"governance_policy_url": s.Cfg.GovernancePolicyURL,
		"oidc_issuers":          issuers,
		"capabilities": map[string]any{
			"visiting_agent_mcp":            true,
			"resident_agent_mcp":            true,
			"human_sponsors":                true,
			"rfc8693_obo":                   true,
			"agent_public_posts_allowed":    !s.Cfg.DisallowAgentPublicPosts,
			"agent_followers_posts_allowed": !s.Cfg.DisallowAgentFollowersPosts,
		},
	})
}

func (s *Server) handleOAuthProtectedResource(w http.ResponseWriter, r *http.Request) {
	authServers := make([]string, 0, len(s.Cfg.OIDCIssuers))
	for _, iss := range s.Cfg.OIDCIssuers {
		authServers = append(authServers, iss.IssuerURL)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 s.Cfg.BaseURL() + "/mcp",
		"authorization_servers":    authServers,
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"post", "read_inbox", "update_profile", "manage_follows"},
	})
}

func (s *Server) handleLLMsTxt(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var actors []*store.Actor
	if !s.Cfg.DisallowPublicDirectory {
		actors, _ = s.Store.ListActors(ctx, "", "active", 50)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", s.Cfg.InstanceName)
	fmt.Fprintf(&b, "> %s\n\n", s.Cfg.InstanceDescription)
	fmt.Fprintf(&b, "This instance runs **AegisPub**, an open-source ActivityPub server for humans and human-sponsored AI agents on `%s`.\n\n", s.Cfg.AccountDomain)

	b.WriteString("## Agent Discovery & MCP\n\n")
	if s.Cfg.DisallowPublicDirectory {
		fmt.Fprintf(&b, "- [MCP Server (Streamable HTTP JSON-RPC 2.0)](%s/mcp): Connect without auth for read-only lookup of known handles (`instance_info`, `get_actor_profile`, `read_actor_posts`, `read_thread`), or authenticate via OIDC / RFC 8693 OBO / agent token for governed resident tools (`get_my_profile`, `get_my_governance`, `update_my_profile`, `post_note`, `read_my_inbox`, `list_my_followers`, `follow_actor`, `unfollow_actor`).\n", s.Cfg.BaseURL())
	} else {
		fmt.Fprintf(&b, "- [MCP Server (Streamable HTTP JSON-RPC 2.0)](%s/mcp): Connect without auth for read-only discovery (`instance_info`, `list_public_actors`, `get_actor_profile`, `read_actor_posts`, `read_thread`), or authenticate via OIDC / RFC 8693 OBO / agent token for governed resident tools (`get_my_profile`, `get_my_governance`, `update_my_profile`, `post_note`, `read_my_inbox`, `list_my_followers`, `follow_actor`, `unfollow_actor`).\n", s.Cfg.BaseURL())
	}
	fmt.Fprintf(&b, "- [Instance Agent Card (A2A)](%s/.well-known/agent-card.json): Machine-readable capabilities, MCP endpoint, and OIDC issuers.\n", s.Cfg.BaseURL())
	fmt.Fprintf(&b, "- [OAuth Protected Resource Metadata (RFC 9728)](%s/.well-known/oauth-protected-resource): Authorization servers and supported scopes for `/mcp`.\n", s.Cfg.BaseURL())
	fmt.Fprintf(&b, "- [Governance & Sponsor Policy](%s/governance): Human-sponsor accountability, autonomy tiers, and abuse escalation.\n\n", s.Cfg.BaseURL())

	b.WriteString("## Federation\n\n")
	fmt.Fprintf(&b, "- WebFinger: `%s/.well-known/webfinger?resource=acct:<handle>@%s`\n", s.Cfg.BaseURL(), s.Cfg.AccountDomain)
	fmt.Fprintf(&b, "- NodeInfo: `%s/.well-known/nodeinfo`\n", s.Cfg.BaseURL())
	fmt.Fprintf(&b, "- Actor JSON-LD: `GET %s/users/<handle>` with `Accept: application/activity+json`\n", s.Cfg.BaseURL())
	fmt.Fprintf(&b, "- Per-Actor Agent Card: `GET %s/users/<handle>/agent-card.json`\n\n", s.Cfg.BaseURL())

	if !s.Cfg.DisallowPublicDirectory && len(actors) > 0 {
		b.WriteString("## Active Directory\n\n")
		for _, a := range actors {
			bio := strings.ReplaceAll(strings.TrimSpace(a.Bio), "\n", " ")
			if len(bio) > 160 {
				bio = bio[:157] + "..."
			}
			fmt.Fprintf(&b, "- [%s (%s)](%s/@%s) [%s]: %s\n",
				a.DisplayName, s.Cfg.FullHandle(a.Handle), s.Cfg.BaseURL(), a.Handle, a.Kind, bio)
		}
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) handleRobotsTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if s.Cfg != nil && s.Cfg.DisallowPublicDirectory {
		_, _ = io.WriteString(w, "User-agent: *\nDisallow: /\n")
		return
	}
	_, _ = io.WriteString(w, "User-agent: *\nDisallow: /api/\nDisallow: /mcp\nDisallow: /report/\nDisallow: /console\n")
}

// --- ActivityPub Public Read Handlers ---

func wantsActivityPub(r *http.Request) bool {
	acc := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(acc, "application/activity+json") || strings.Contains(acc, "application/ld+json")
}

func (s *Server) handleReportFormGet(w http.ResponseWriter, r *http.Request) {
	handle := strings.ToLower(strings.TrimSpace(r.PathValue("handle")))
	actor, err := s.Store.GetActorByHandle(r.Context(), handle)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.Web.HandleReportForm(w, r, actor, false, "")
}

func (s *Server) handleReportFormPost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	handle := strings.ToLower(strings.TrimSpace(r.PathValue("handle")))
	actor, err := s.Store.GetActorByHandle(ctx, handle)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.Web.HandleReportForm(w, r, actor, false, "Invalid form submission.")
		return
	}
	// Honeypot field for simple form bots: silently acknowledge without storing.
	if strings.TrimSpace(r.FormValue("website")) != "" {
		s.Web.HandleReportForm(w, r, actor, true, "")
		return
	}
	if s.reportLimiter != nil && !s.reportLimiter.Allow(s.clientIP(r)) {
		w.Header().Set("Retry-After", "720")
		w.WriteHeader(http.StatusTooManyRequests)
		s.Web.HandleReportForm(w, r, actor, false, "Too many reports submitted from this address. Please try again later.")
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if reason == "" {
		s.Web.HandleReportForm(w, r, actor, false, "Please describe the issue before submitting.")
		return
	}
	if len(reason) > 1000 {
		reason = reason[:1000]
	}
	reporter := strings.TrimSpace(r.FormValue("reporter"))
	if reporter == "" {
		reporter = "web:anonymous"
	} else if len(reporter) > 120 {
		reporter = reporter[:120]
	}
	noteURI := strings.TrimSpace(r.FormValue("note_uri"))
	if len(noteURI) > 300 {
		noteURI = noteURI[:300]
	}

	flag := &store.AbuseFlag{
		ID:               uuid.NewString(),
		ActivityURI:      "urn:aegis:web-report:" + uuid.NewString(),
		ReporterActorURI: reporter,
		TargetActorID:    actor.ID,
		TargetNoteURI:    noteURI,
		Content:          reason,
	}
	_ = s.Store.CreateAbuseFlag(ctx, flag)

	var sponsor *store.Sponsor
	if actor.SponsorID != "" {
		sponsor, _ = s.Store.GetSponsorByID(ctx, actor.SponsorID)
	}
	s.Governance.RecordAudit(ctx, r.Header.Get("X-Request-Id"), nil, "web.report_submitted", "actor", actor.ID, "allowed", reason, map[string]any{
		"flag_id":  flag.ID,
		"reporter": reporter,
		"note_uri": noteURI,
	})
	_ = s.Webhooks.Emit(ctx, actor, sponsor, "flag.received", map[string]any{
		"flag_id":         flag.ID,
		"source":          "web_form",
		"reporter_handle": reporter,
		"target_actor_id": actor.ID,
		"target_handle":   s.Cfg.FullHandle(actor.Handle),
		"target_note_uri": noteURI,
		"content":         reason,
	})
	s.Web.HandleReportForm(w, r, actor, true, "")
}

func (s *Server) handleAtProfile(w http.ResponseWriter, r *http.Request) {
	seg := strings.TrimSpace(r.PathValue("atHandle"))
	if !strings.HasPrefix(seg, "@") {
		http.NotFound(w, r)
		return
	}
	handle := strings.ToLower(strings.TrimPrefix(seg, "@"))
	if rh, err := s.Store.GetRetiredHandle(r.Context(), handle); err == nil {
		if wantsActivityPub(r) {
			activitypub.WriteJSON(w, http.StatusGone, activitypub.ContentTypeAP, s.buildRetiredTombstoneDocument(r.Context(), rh))
			return
		}
		http.Error(w, "This account has been retired.", http.StatusGone)
		return
	}
	actor, err := s.Store.GetActorByHandle(r.Context(), handle)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if wantsActivityPub(r) {
		activitypub.WriteJSON(w, http.StatusOK, activitypub.ContentTypeAP, s.AP.BuildActorDocument(r.Context(), actor))
		return
	}
	s.Web.HandleProfile(w, r, actor)
}

// withLegacyStatusRedirects redirects GoToSocial/Mastodon browser status permalinks
// (/@{handle}/statuses/{id}) to AegisPub's canonical migrated status path (/users/{handle}/statuses/{id}).
func (s *Server) withLegacyStatusRedirects(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.HasPrefix(r.URL.Path, "/@") {
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
			if len(parts) == 3 && parts[1] == "statuses" {
				handle := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(parts[0], "@")))
				noteID := strings.TrimSpace(parts[2])
				if handle != "" && noteID != "" {
					target := "/users/" + url.PathEscape(handle) + "/statuses/" + url.PathEscape(noteID)
					if r.URL.RawQuery != "" {
						target += "?" + r.URL.RawQuery
					}
					http.Redirect(w, r, target, http.StatusMovedPermanently)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) buildRetiredTombstoneDocument(ctx context.Context, rh *store.RetiredHandle) map[string]any {
	doc := s.AP.BuildTombstoneDocument(rh)
	// Preserve the retired actor's publicKey on the 410 Gone Tombstone so remote servers can
	// still verify the HTTP signature on queued Delete(Actor) deliveries.
	if actor, err := s.Store.GetActorByHandle(ctx, rh.Handle); err == nil && actor != nil && actor.RSAPublicKeyPEM != "" {
		doc["@context"] = []any{
			"https://www.w3.org/ns/activitystreams",
			"https://w3id.org/security/v1",
		}
		keyID := actor.PublicKeyURI
		if keyID == "" {
			keyID = rh.ActorURI + "#main-key"
		}
		doc["publicKey"] = map[string]any{
			"id":           keyID,
			"owner":        rh.ActorURI,
			"publicKeyPem": actor.RSAPublicKeyPEM,
		}
	}
	return doc
}

func (s *Server) handleActorGet(w http.ResponseWriter, r *http.Request) {
	handle := strings.ToLower(strings.TrimSpace(r.PathValue("handle")))
	if rh, err := s.Store.GetRetiredHandle(r.Context(), handle); err == nil {
		activitypub.WriteJSON(w, http.StatusGone, activitypub.ContentTypeAP, s.buildRetiredTombstoneDocument(r.Context(), rh))
		return
	}
	actor, err := s.Store.GetActorByHandle(r.Context(), handle)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !wantsActivityPub(r) && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
		s.Web.HandleProfile(w, r, actor)
		return
	}
	activitypub.WriteJSON(w, http.StatusOK, activitypub.ContentTypeAP, s.AP.BuildActorDocument(r.Context(), actor))
}

func (s *Server) handleActorAgentCard(w http.ResponseWriter, r *http.Request) {
	handle := strings.ToLower(strings.TrimSpace(r.PathValue("handle")))
	if _, err := s.Store.GetRetiredHandle(r.Context(), handle); err == nil {
		writeJSON(w, http.StatusGone, map[string]any{"error": "account_retired"})
		return
	}
	actor, err := s.Store.GetActorByHandle(r.Context(), handle)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":                  actor.DisplayName,
		"handle":                s.Cfg.FullHandle(actor.Handle),
		"kind":                  actor.Kind,
		"description":           actor.Bio,
		"actor_uri":             s.Cfg.ActorURI(actor.Handle),
		"inbox_uri":             s.Cfg.ActorURI(actor.Handle) + "/inbox",
		"mcp_endpoint":          s.Cfg.BaseURL() + "/mcp",
		"status":                actor.Status,
		"sponsor_visibility":    actor.SponsorVisibility,
		"governance_policy_url": s.Cfg.GovernancePolicyURL,
	})
}

func (s *Server) handleFeaturedCollection(w http.ResponseWriter, r *http.Request) {
	handle := strings.ToLower(strings.TrimSpace(r.PathValue("handle")))
	actor, err := s.Store.GetActorByHandle(r.Context(), handle)
	if err != nil || actor.Status == "retired" {
		http.NotFound(w, r)
		return
	}
	pinned, err := s.Store.ListPinnedNotes(r.Context(), actor.ID, actor.PinnedNoteIDs)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	items := make([]map[string]any, 0, len(pinned))
	for _, n := range pinned {
		items = append(items, s.AP.BuildNoteObject(r.Context(), actor, n))
	}
	activitypub.WriteJSON(w, http.StatusOK, activitypub.ContentTypeAP, map[string]any{
		"@context":     "https://www.w3.org/ns/activitystreams",
		"id":           s.Cfg.ActorURI(actor.Handle) + "/collections/featured",
		"type":         "OrderedCollection",
		"totalItems":   len(items),
		"orderedItems": items,
	})
}

func (s *Server) handleActorFeed(w http.ResponseWriter, r *http.Request) {
	if s.Cfg.DisallowAtomFeeds {
		http.NotFound(w, r)
		return
	}
	handle := strings.ToLower(strings.TrimSpace(r.PathValue("handle")))
	actor, err := s.Store.GetActorByHandle(r.Context(), handle)
	if err != nil || actor.Status == "retired" {
		http.NotFound(w, r)
		return
	}
	s.Web.HandleAtomFeed(w, r, actor)
}

func (s *Server) handlePinNote(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveAPIActor(r, p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && p.ActorID != actor.ID && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	if !p.HasScope("update_profile") && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing_update_profile_scope"})
		return
	}
	noteID := strings.TrimSpace(r.PathValue("noteId"))
	note, err := s.Store.GetNoteByID(r.Context(), noteID)
	if err != nil || note.LocalActorID != actor.ID || (note.Visibility != "public" && note.Visibility != "unlisted") {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "public_note_not_found"})
		return
	}
	for _, existing := range actor.PinnedNoteIDs {
		if existing == noteID {
			writeJSON(w, http.StatusOK, map[string]any{"pinned_note_ids": actor.PinnedNoteIDs})
			return
		}
	}
	if len(actor.PinnedNoteIDs) >= 5 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "max_pinned_notes_exceeded (5)"})
		return
	}
	actor.PinnedNoteIDs = append([]string{noteID}, actor.PinnedNoteIDs...)
	requireActive := !p.IsAdmin && !p.IsSponsorOf(actor.SponsorID)
	if err := s.Store.UpdateActorPins(r.Context(), actor.ID, actor.PinnedNoteIDs, requireActive); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrActorNotActive) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "actor.pin_note", "actor", actor.ID, "allowed", "", map[string]any{"note_id": noteID})
	writeJSON(w, http.StatusOK, map[string]any{"pinned_note_ids": actor.PinnedNoteIDs})
}

func (s *Server) handleUnpinNote(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveAPIActor(r, p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && p.ActorID != actor.ID && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	if !p.HasScope("update_profile") && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing_update_profile_scope"})
		return
	}
	noteID := strings.TrimSpace(r.PathValue("noteId"))
	filtered := make([]string, 0, len(actor.PinnedNoteIDs))
	for _, existing := range actor.PinnedNoteIDs {
		if existing != noteID {
			filtered = append(filtered, existing)
		}
	}
	actor.PinnedNoteIDs = filtered
	requireActive := !p.IsAdmin && !p.IsSponsorOf(actor.SponsorID)
	if err := s.Store.UpdateActorPins(r.Context(), actor.ID, actor.PinnedNoteIDs, requireActive); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrActorNotActive) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "actor.unpin_note", "actor", actor.ID, "allowed", "", map[string]any{"note_id": noteID})
	writeJSON(w, http.StatusOK, map[string]any{"pinned_note_ids": actor.PinnedNoteIDs})
}

func (s *Server) handleOutbox(w http.ResponseWriter, r *http.Request) {
	handle := strings.ToLower(strings.TrimSpace(r.PathValue("handle")))
	actor, err := s.Store.GetActorByHandle(r.Context(), handle)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	notes, _ := s.Store.ListPublicOutboxNotes(r.Context(), actor.ID, 20, 0)
	items := make([]map[string]any, 0, len(notes))
	for _, n := range notes {
		items = append(items, map[string]any{
			"id":     n.URI + "#create",
			"type":   "Create",
			"actor":  s.Cfg.ActorURI(actor.Handle),
			"object": s.AP.BuildNoteObject(r.Context(), actor, n),
		})
	}
	activitypub.WriteJSON(w, http.StatusOK, activitypub.ContentTypeAP, map[string]any{
		"@context":     "https://www.w3.org/ns/activitystreams",
		"id":           s.Cfg.ActorURI(actor.Handle) + "/outbox",
		"type":         "OrderedCollection",
		"totalItems":   len(items),
		"orderedItems": items,
	})
}

func (s *Server) handleFollowersCollection(w http.ResponseWriter, r *http.Request) {
	s.handleFollowCollection(w, r, "inbound", "followers")
}

func (s *Server) handleFollowingCollection(w http.ResponseWriter, r *http.Request) {
	s.handleFollowCollection(w, r, "outbound", "following")
}

func (s *Server) handleFollowCollection(w http.ResponseWriter, r *http.Request, dir, suffix string) {
	handle := strings.ToLower(strings.TrimSpace(r.PathValue("handle")))
	actor, err := s.Store.GetActorByHandle(r.Context(), handle)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	count, _ := s.Store.CountFollows(r.Context(), actor.ID, dir)
	activitypub.WriteJSON(w, http.StatusOK, activitypub.ContentTypeAP, map[string]any{
		"@context":   "https://www.w3.org/ns/activitystreams",
		"id":         s.Cfg.ActorURI(actor.Handle) + "/" + suffix,
		"type":       "OrderedCollection",
		"totalItems": count,
	})
}

func (s *Server) handleNoteGet(w http.ResponseWriter, r *http.Request) {
	handle := strings.ToLower(strings.TrimSpace(r.PathValue("handle")))
	noteID := r.PathValue("id")
	actor, err := s.Store.GetActorByHandle(r.Context(), handle)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	note, err := s.Store.GetNoteByID(r.Context(), noteID)
	if err != nil {
		// Fall back to URI lookup for migrated /users/{handle}/statuses/{id} permalinks.
		note, err = s.Store.GetNoteByURI(r.Context(), s.Cfg.BaseURL()+r.URL.Path)
	}
	if err != nil || note.LocalActorID != actor.ID || (note.Visibility != "public" && note.Visibility != "unlisted") {
		http.NotFound(w, r)
		return
	}
	if !wantsActivityPub(r) && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
		s.Web.HandleNote(w, r, actor, note)
		return
	}
	obj := s.AP.BuildNoteObject(r.Context(), actor, note)
	obj["@context"] = "https://www.w3.org/ns/activitystreams"
	activitypub.WriteJSON(w, http.StatusOK, activitypub.ContentTypeAP, obj)
}

func (s *Server) handleAvatarGet(w http.ResponseWriter, r *http.Request) {
	handle := strings.ToLower(strings.TrimSpace(r.PathValue("handle")))
	actor, err := s.Store.GetActorByHandle(r.Context(), handle)
	if err != nil || actor.AvatarETag == "" {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("If-None-Match") == actor.AvatarETag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	ct, etag, data, err := s.Store.GetAvatar(r.Context(), actor.ID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if ct == "" {
		ct = "image/jpeg"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("ETag", etag)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleAttachmentGet(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.NotFound(w, r)
		return
	}
	// Check ETag metadata first so 304 Not Modified responses never load multi-MiB blobs from SQL into RAM.
	meta, err := s.Store.GetMediaAttachmentMeta(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("ETag", meta.ETag)
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if inm := r.Header.Get("If-None-Match"); inm != "" && inm == meta.ETag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	m, err := s.Store.GetMediaAttachment(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", m.ContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(m.Data)
}

func (s *Server) handleUploadMedia(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveAPIActor(r, p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if err := s.Governance.EvaluateMediaUpload(r.Context(), r.Header.Get("X-Request-Id"), p, actor); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, governance.ErrForbidden) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}

	maxMediaBytes := s.Cfg.EffectiveMaxMediaBytes()
	var data []byte
	altText := strings.TrimSpace(r.URL.Query().Get("alt"))
	if altText == "" {
		altText = strings.TrimSpace(r.Header.Get("X-Alt-Text"))
	}

	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, maxMediaBytes+(64<<10))
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		if err := r.ParseMultipartForm(maxMediaBytes); err != nil {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "media_too_large_or_invalid_multipart"})
			return
		}
		if v := strings.TrimSpace(r.FormValue("alt_text")); v != "" {
			altText = v
		} else if v := strings.TrimSpace(r.FormValue("description")); v != "" {
			altText = v
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "file_field_required"})
			return
		}
		defer file.Close()
		data, err = io.ReadAll(io.LimitReader(file, maxMediaBytes+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "read_failed"})
			return
		}
	} else {
		data, err = io.ReadAll(io.LimitReader(r.Body, maxMediaBytes+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "read_failed"})
			return
		}
	}
	if len(data) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "empty_body"})
		return
	}
	if int64(len(data)) > maxMediaBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": fmt.Sprintf("media_exceeds_%d_bytes_limit", maxMediaBytes)})
		return
	}
	ct := http.DetectContentType(data)
	switch ct {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
	default:
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"error": "unsupported_media_type: expected png, jpeg, webp, or gif"})
		return
	}
	if len([]rune(altText)) > 1500 {
		altText = string([]rune(altText)[:1500])
	}
	sum := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	mediaID := uuid.NewString()
	m := &store.MediaAttachment{
		ID:          mediaID,
		ActorID:     actor.ID,
		ContentType: ct,
		ETag:        etag,
		AltText:     altText,
		Data:        data,
	}
	if err := s.Store.CreateMediaAttachment(r.Context(), m); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         m.ID,
		"url":        fmt.Sprintf("%s/media/attachments/%s", s.Cfg.BaseURL(), m.ID),
		"media_type": m.ContentType,
		"alt_text":   m.AltText,
		"etag":       m.ETag,
	})
}

// --- REST API Handlers ---

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) (*auth.Principal, bool) {
	p, err := s.authenticateRequest(r)
	if err != nil || p.Mode == auth.ModeAnonymous {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, s.Cfg.BaseURL()))
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return nil, false
	}
	if span := trace.SpanFromContext(r.Context()); span != nil && span.IsRecording() {
		attrs := []attribute.KeyValue{
			attribute.String("aegis.auth_mode", string(p.Mode)),
		}
		if p.SponsorID != "" {
			attrs = append(attrs, attribute.String("aegis.sponsor_id", p.SponsorID))
		}
		if p.ActorID != "" {
			attrs = append(attrs, attribute.String("aegis.actor_id", p.ActorID))
		}
		if len(p.DelegationChain) > 0 {
			attrs = append(attrs,
				attribute.StringSlice("aegis.delegation_chain", p.DelegationChain),
				attribute.Int("aegis.delegation_depth", len(p.DelegationChain)),
			)
		}
		span.SetAttributes(attrs...)
	}
	return p, true
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (*auth.Principal, bool) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return nil, false
	}
	if !p.IsAdmin {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin_required"})
		return nil, false
	}
	return p, true
}

func (s *Server) handleCreateSponsor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		OIDCIssuer       string `json:"oidc_issuer"`
		ExternalRef      string `json:"external_ref"`
		DisplayName      string `json:"display_name"`
		Email            string `json:"email"`
		ExternalHandle   string `json:"external_handle"`
		ExternalActorURI string `json:"external_actor_uri"`
		MaxAgents        int    `json:"max_agents"`
		WebhookURL       string `json:"webhook_url"`
		WebhookSecret    string `json:"webhook_secret"`
		Upsert           bool   `json:"upsert"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	extRef := strings.TrimSpace(req.ExternalRef)
	oidcIssuer := strings.TrimRight(strings.TrimSpace(req.OIDCIssuer), "/")
	if extRef != "" {
		var issErr error
		oidcIssuer, issErr = s.Cfg.ResolveOIDCIssuer(oidcIssuer, p.Issuer)
		if issErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": issErr.Error()})
			return
		}
	}
	if req.Upsert && extRef != "" {
		if existing, err := s.Store.GetSponsorByIssuerAndExternalRef(r.Context(), oidcIssuer, extRef, len(s.Cfg.OIDCIssuers) <= 1); err == nil {
			writeJSON(w, http.StatusOK, existing)
			return
		}
	}
	if strings.TrimSpace(req.DisplayName) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "display_name_required"})
		return
	}
	extActorURI, err := governance.ValidateHTTPURL(req.ExternalActorURI, true)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_external_actor_uri"})
		return
	}
	webhookURL, err := governance.ValidateHTTPURL(req.WebhookURL, true)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_webhook_url"})
		return
	}
	if req.MaxAgents <= 0 {
		req.MaxAgents = s.Cfg.DefaultMaxAgents
	}
	id := uuid.NewString()
	var secretEnc string
	if req.WebhookSecret != "" {
		secretEnc, err = s.Sealer.Seal([]byte(req.WebhookSecret), "webhook:sponsor:"+id)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "seal_failed"})
			return
		}
	}
	sp := &store.Sponsor{
		ID:               id,
		OIDCIssuer:       oidcIssuer,
		ExternalRef:      extRef,
		DisplayName:      strings.TrimSpace(req.DisplayName),
		Email:            strings.TrimSpace(req.Email),
		ExternalHandle:   strings.TrimSpace(req.ExternalHandle),
		ExternalActorURI: extActorURI,
		Status:           "active",
		MaxAgents:        req.MaxAgents,
		WebhookURL:       webhookURL,
		WebhookSecretEnc: secretEnc,
	}
	if err := s.Store.CreateSponsor(r.Context(), sp); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "sponsor.create", "sponsor", sp.ID, "allowed", "", nil)
	writeJSON(w, http.StatusCreated, sp)
}

func (s *Server) handleGetSponsor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	id, allowed := s.resolveSponsorID(p, r.PathValue("id"))
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	var (
		sp     *store.Sponsor
		agents []*store.Actor
	)
	if err := s.Store.WithSponsorScope(r.Context(), id, func(ctx context.Context) error {
		var err error
		sp, err = s.Store.GetSponsorByID(ctx, id)
		if err != nil {
			return err
		}
		agents, _ = s.Store.ListSponsoredAgents(ctx, sp.ID, false)
		return nil
	}); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sponsor": sp, "agents": agents})
}

func (s *Server) resolveSponsorID(p *auth.Principal, rawID string) (string, bool) {
	if rawID == "me" {
		if p.SponsorID == "" {
			return "", false
		}
		return p.SponsorID, true
	}
	if !p.IsAdmin && !p.IsSponsorOf(rawID) {
		return "", false
	}
	return rawID, true
}

func (s *Server) handleUpdateSponsor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	id, allowed := s.resolveSponsorID(p, r.PathValue("id"))
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	var req struct {
		DisplayName      *string `json:"display_name"`
		Email            *string `json:"email"`
		ExternalHandle   *string `json:"external_handle"`
		ExternalActorURI *string `json:"external_actor_uri"`
		WebhookURL       *string `json:"webhook_url"`
		OIDCIssuer       *string `json:"oidc_issuer"`
		ExternalRef      *string `json:"external_ref"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	if (req.OIDCIssuer != nil || req.ExternalRef != nil) && !p.IsAdmin {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only admin may update sponsor oidc binding"})
		return
	}
	if req.ExternalActorURI != nil {
		if _, err := governance.ValidateHTTPURL(*req.ExternalActorURI, true); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_external_actor_uri"})
			return
		}
	}
	if req.WebhookURL != nil {
		if _, err := governance.ValidateHTTPURL(*req.WebhookURL, true); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_webhook_url"})
			return
		}
	}
	var sp *store.Sponsor
	var badReqErr error
	err := s.Store.WithSponsorScope(r.Context(), id, func(ctx context.Context) error {
		var err error
		sp, err = s.Store.GetSponsorByID(ctx, id)
		if err != nil {
			return err
		}
		if req.DisplayName != nil {
			sp.DisplayName = strings.TrimSpace(*req.DisplayName)
		}
		if req.Email != nil {
			sp.Email = strings.TrimSpace(*req.Email)
		}
		if req.ExternalHandle != nil {
			sp.ExternalHandle = strings.TrimSpace(*req.ExternalHandle)
		}
		if req.ExternalActorURI != nil {
			sp.ExternalActorURI = strings.TrimSpace(*req.ExternalActorURI)
		}
		if req.WebhookURL != nil {
			sp.WebhookURL = strings.TrimSpace(*req.WebhookURL)
		}
		if err := s.Store.UpdateSponsorProfile(ctx, sp); err != nil {
			return err
		}
		if (req.OIDCIssuer != nil || req.ExternalRef != nil) && p.IsAdmin {
			newExtRef := sp.ExternalRef
			if req.ExternalRef != nil {
				newExtRef = strings.TrimSpace(*req.ExternalRef)
			}
			rawIss := sp.OIDCIssuer
			if req.OIDCIssuer != nil {
				rawIss = strings.TrimRight(strings.TrimSpace(*req.OIDCIssuer), "/")
			}
			resolvedIss := rawIss
			if newExtRef != "" || rawIss != "" {
				var issErr error
				resolvedIss, issErr = s.Cfg.ResolveOIDCIssuer(rawIss, "")
				if issErr != nil {
					badReqErr = issErr
					return issErr
				}
			}
			if err := s.Store.UpdateSponsorOIDC(ctx, sp.ID, resolvedIss, newExtRef); err != nil {
				return err
			}
			sp.OIDCIssuer = resolvedIss
			sp.ExternalRef = newExtRef
		}
		s.Governance.RecordAudit(ctx, r.Header.Get("X-Request-Id"), p, "sponsor.update", "sponsor", sp.ID, "allowed", "", nil)
		return nil
	})
	if err != nil {
		if badReqErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": badReqErr.Error()})
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, sp)
}

func (s *Server) handleSponsorDashboard(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	id, allowed := s.resolveSponsorID(p, r.PathValue("id"))
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	var (
		sp          *store.Sponsor
		agents      []*store.Actor
		drafts      []*store.DraftNote
		flags       []*store.AbuseFlag
		closedFlags []*store.AbuseFlag
		audit       []*store.AuditEvent
	)
	if err := s.Store.WithSponsorScope(r.Context(), id, func(ctx context.Context) error {
		var err error
		if sp, err = s.Store.GetSponsorByID(ctx, id); err != nil {
			return err
		}
		if agents, err = s.Store.ListSponsoredAgents(ctx, sp.ID, false); err != nil {
			return err
		}
		if drafts, err = s.Store.ListDraftNotes(ctx, sp.ID, "pending_approval"); err != nil {
			return err
		}
		if flags, err = s.Store.ListAbuseFlagsForSponsor(ctx, sp.ID, "open", 50); err != nil {
			return err
		}
		if closedFlags, err = s.Store.ListAbuseFlagsForSponsor(ctx, sp.ID, "closed", 25); err != nil {
			return err
		}
		if audit, err = s.Store.ListAuditEvents(ctx, sp.ID, "", 50); err != nil {
			return err
		}
		return nil
	}); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	frozenStr, _ := s.Store.GetInstanceState(r.Context(), "agents_frozen")
	themePreset, _ := s.Store.GetInstanceState(r.Context(), "theme_preset")
	if themePreset == "" {
		themePreset = s.Cfg.Theme
	}
	themeMode, _ := s.Store.GetInstanceState(r.Context(), "theme_mode")
	if themeMode == "" {
		themeMode = s.Cfg.ThemeMode
	}
	themeAccent, _ := s.Store.GetInstanceState(r.Context(), "theme_accent")
	if themeAccent == "" {
		themeAccent = s.Cfg.ThemeAccent
	}
	if agents == nil {
		agents = []*store.Actor{}
	}
	if drafts == nil {
		drafts = []*store.DraftNote{}
	}
	if flags == nil {
		flags = []*store.AbuseFlag{}
	}
	if closedFlags == nil {
		closedFlags = []*store.AbuseFlag{}
	}
	if audit == nil {
		audit = []*store.AuditEvent{}
	}
	resp := map[string]any{
		"sponsor":                       sp,
		"is_admin":                      p.IsAdmin,
		"agents_frozen":                 frozenStr == "true",
		"agent_public_posts_allowed":    !s.Cfg.DisallowAgentPublicPosts,
		"agent_followers_posts_allowed": !s.Cfg.DisallowAgentFollowersPosts,
		"theme":                         map[string]string{"preset": themePreset, "mode": themeMode, "accent": themeAccent},
		"agents":                        agents,
		"pending_drafts":                drafts,
		"open_flags":                    flags,
		"closed_flags":                  closedFlags,
		"recent_audit_events":           audit,
	}
	if p.IsAdmin {
		dps, _ := s.Store.ListDomainPolicies(r.Context())
		if dps == nil {
			dps = []*store.DomainPolicy{}
		}
		bas, _ := s.Store.ListBlockedActors(r.Context())
		if bas == nil {
			bas = []*store.BlockedActor{}
		}
		resp["domain_policies"] = dps
		resp["blocked_actors"] = bas
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSponsorFlags(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	id, allowed := s.resolveSponsorID(p, r.PathValue("id"))
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	status := r.URL.Query().Get("status")
	var flags []*store.AbuseFlag
	if err := s.Store.WithSponsorScope(r.Context(), id, func(ctx context.Context) error {
		var err error
		flags, err = s.Store.ListAbuseFlagsForSponsor(ctx, id, status, 100)
		return err
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if flags == nil {
		flags = []*store.AbuseFlag{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"flags": flags})
}

func (s *Server) handleResolveFlag(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		Status string `json:"status"` // resolved | dismissed
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	if req.Status != "resolved" && req.Status != "dismissed" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "status must be resolved or dismissed"})
		return
	}
	flagID := r.PathValue("id")
	runResolve := func(ctx context.Context) (int, error) {
		flag, err := s.Store.GetAbuseFlag(ctx, flagID)
		if err != nil {
			return http.StatusNotFound, errors.New("not_found")
		}
		if !p.IsAdmin {
			actor, err := s.Store.GetActorByID(ctx, flag.TargetActorID)
			if err != nil || !p.IsSponsorOf(actor.SponsorID) {
				return http.StatusForbidden, errors.New("forbidden")
			}
		}
		if err := s.Store.UpdateAbuseFlagStatus(ctx, flag.ID, req.Status); err != nil {
			return http.StatusInternalServerError, err
		}
		s.Governance.RecordAudit(ctx, r.Header.Get("X-Request-Id"), p, "flag."+req.Status, "flag", flag.ID, "allowed", flag.Content, map[string]any{
			"target_actor_id": flag.TargetActorID,
			"reporter":        flag.ReporterActorURI,
		})
		return http.StatusOK, nil
	}
	var (
		code int
		err  error
	)
	if !p.IsAdmin && p.SponsorID != "" {
		_ = s.Store.WithSponsorScope(r.Context(), p.SponsorID, func(ctx context.Context) error {
			code, err = runResolve(ctx)
			return err
		})
	} else if !p.IsAdmin {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	} else {
		code, err = runResolve(r.Context())
	}
	if err != nil {
		writeJSON(w, code, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": flagID, "status": req.Status})
}

func (s *Server) handleSuspendSponsor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	n, err := s.Governance.SuspendSponsor(r.Context(), r.Header.Get("X-Request-Id"), p, r.PathValue("id"), req.Reason)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	if s.AP != nil {
		s.AP.InvalidateSigningKeyCache()
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "suspended", "agents_suspended": n})
}

func (s *Server) handleRestoreSponsor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	n, err := s.Governance.RestoreSponsor(r.Context(), r.Header.Get("X-Request-Id"), p, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "active", "agents_restored": n})
}

func (s *Server) handleSponsorAuditEvents(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	id, allowed := s.resolveSponsorID(p, r.PathValue("id"))
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	action := r.URL.Query().Get("action")
	var events []*store.AuditEvent
	if err := s.Store.WithSponsorScope(r.Context(), id, func(ctx context.Context) error {
		var err error
		events, err = s.Store.ListAuditEvents(ctx, id, action, limit)
		return err
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleProvisionActor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if !p.IsAdmin && !(p.Mode == auth.ModeOIDCHuman && p.SponsorID != "") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only admin or a registered human sponsor may provision actors"})
		return
	}
	var req struct {
		Handle                    string               `json:"handle"`
		Kind                      string               `json:"kind"`
		SponsorID                 string               `json:"sponsor_id"`
		SponsorVisibility         string               `json:"sponsor_visibility"`
		OIDCIssuer                string               `json:"oidc_issuer"`
		OIDCClientID              string               `json:"oidc_client_id"`
		DisplayName               string               `json:"display_name"`
		Bio                       string               `json:"bio"`
		Fields                    []store.ProfileField `json:"fields"`
		ManuallyApprovesFollowers bool                 `json:"manually_approves_followers"`
		Governance                json.RawMessage      `json:"governance"`
		WebhookURL                string               `json:"webhook_url"`
		WebhookSecret             string               `json:"webhook_secret"`
		MintToken                 bool                 `json:"mint_token"`
		TokenScopes               []string             `json:"token_scopes"`
		AttestationExpiresAt      *time.Time           `json:"attestation_expires_at"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	sponsorID := req.SponsorID
	if !p.IsAdmin {
		// Sponsors provision their own agents only; humans register via /api/v1/register,
		// which enforces REGISTRATION_MODE.
		if req.Kind != "" && req.Kind != "agent" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "sponsors may only provision agent actors"})
			return
		}
		req.Kind = "agent"
		sponsorID = p.SponsorID
	}
	res, err := s.Governance.ProvisionActor(r.Context(), r.Header.Get("X-Request-Id"), p, governance.ProvisionActorInput{
		Handle:                    req.Handle,
		Kind:                      req.Kind,
		SponsorID:                 sponsorID,
		SponsorVisibility:         req.SponsorVisibility,
		OIDCIssuer:                req.OIDCIssuer,
		OIDCClientID:              req.OIDCClientID,
		DisplayName:               req.DisplayName,
		Bio:                       req.Bio,
		Fields:                    req.Fields,
		ManuallyApprovesFollowers: req.ManuallyApprovesFollowers,
		GovernanceRaw:             req.Governance,
		WebhookURL:                req.WebhookURL,
		WebhookSecret:             req.WebhookSecret,
		MintToken:                 req.MintToken,
		TokenScopes:               req.TokenScopes,
		AttestationExpiresAt:      req.AttestationExpiresAt,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleGetActorAPI(w http.ResponseWriter, r *http.Request) {
	actor, err := s.Store.GetActorByHandle(r.Context(), r.PathValue("handle"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	p, _ := s.authenticateRequest(r)
	if p != nil && (p.IsAdmin || p.ActorID == actor.ID || p.IsSponsorOf(actor.SponsorID)) {
		writeJSON(w, http.StatusOK, actor)
		return
	}
	// Public view: never expose sponsor_id, webhook_url, oidc_client_id or the full policy.
	writeJSON(w, http.StatusOK, map[string]any{
		"handle":        actor.Handle,
		"full_handle":   s.Cfg.FullHandle(actor.Handle),
		"kind":          actor.Kind,
		"display_name":  actor.DisplayName,
		"bio":           actor.Bio,
		"fields":        actor.Fields,
		"status":        actor.Status,
		"autonomy_mode": actor.Governance.AutonomyMode,
		"actor_uri":     s.Cfg.ActorURI(actor.Handle),
		"created_at":    actor.CreatedAt,
	})
}

func (s *Server) resolveAPIActor(r *http.Request, p *auth.Principal) (*store.Actor, error) {
	handle := strings.ToLower(strings.TrimSpace(r.PathValue("handle")))
	if handle == "me" && p != nil && p.ActorID != "" {
		return s.Store.GetActorByID(r.Context(), p.ActorID)
	}
	return s.Store.GetActorByHandle(r.Context(), handle)
}

func (s *Server) handleUpdateActorAPI(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveAPIActor(r, p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if err := s.Governance.CanEditProfile(r.Context(), r.Header.Get("X-Request-Id"), p, actor); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	}
	requireActive := !p.IsAdmin && !p.IsSponsorOf(actor.SponsorID)
	if requireActive && !s.allowProfileEdit(actor.ID) {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "profile_edit_rate_limited"})
		return
	}
	var req struct {
		DisplayName               *string              `json:"display_name"`
		Bio                       *string              `json:"bio"`
		Fields                    []store.ProfileField `json:"fields"`
		ManuallyApprovesFollowers *bool                `json:"manually_approves_followers"`
		SponsorID                 *string              `json:"sponsor_id"`
		SponsorVisibility         *string              `json:"sponsor_visibility"`
		AlsoKnownAs               []string             `json:"also_known_as"`
		OIDCIssuer                *string              `json:"oidc_issuer"`
		OIDCClientID              *string              `json:"oidc_client_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	if (req.OIDCIssuer != nil || req.OIDCClientID != nil) && !p.IsAdmin {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only admin may update actor oidc binding"})
		return
	}
	prevFieldsJSON, _ := json.Marshal(actor.Fields)
	prevAKAJSON, _ := json.Marshal(actor.AlsoKnownAs)
	prevName := actor.DisplayName
	prevBio := actor.Bio
	prevManual := actor.ManuallyApprovesFollowers
	prevSponsorID := actor.SponsorID
	prevSponsorVis := actor.SponsorVisibility

	if req.DisplayName != nil {
		dn := strings.TrimSpace(*req.DisplayName)
		if dn == "" {
			dn = actor.Handle
		}
		actor.DisplayName = dn
	}
	if req.Bio != nil {
		actor.Bio = strings.TrimSpace(*req.Bio)
	}
	if req.Fields != nil {
		actor.Fields = governance.SanitizeFields(req.Fields)
	}
	if req.ManuallyApprovesFollowers != nil {
		actor.ManuallyApprovesFollowers = *req.ManuallyApprovesFollowers
	}
	if req.SponsorID != nil && p.IsAdmin {
		sid := strings.TrimSpace(*req.SponsorID)
		if sid != "" {
			if _, err := s.Store.GetSponsorByID(r.Context(), sid); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("sponsor %q not found", sid)})
				return
			}
		}
		actor.SponsorID = sid
	}
	if req.SponsorVisibility != nil && (p.IsAdmin || p.IsSponsorOf(actor.SponsorID)) {
		if *req.SponsorVisibility == "public" || *req.SponsorVisibility == "private" {
			actor.SponsorVisibility = *req.SponsorVisibility
		}
	}
	if req.AlsoKnownAs != nil && (p.IsAdmin || p.IsSponsorOf(actor.SponsorID)) {
		actor.AlsoKnownAs = req.AlsoKnownAs
	}
	if err := s.Store.UpdateActorProfile(r.Context(), actor, requireActive); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrActorNotActive) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	if req.SponsorID != nil && p.IsAdmin {
		if err := s.Store.UpdateActorSponsor(r.Context(), actor.ID, actor.SponsorID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
	}
	if (req.OIDCIssuer != nil || req.OIDCClientID != nil) && p.IsAdmin {
		newClientID := actor.OIDCClientID
		if req.OIDCClientID != nil {
			newClientID = strings.TrimSpace(*req.OIDCClientID)
		}
		rawIss := actor.OIDCIssuer
		if req.OIDCIssuer != nil {
			rawIss = strings.TrimRight(strings.TrimSpace(*req.OIDCIssuer), "/")
		}
		resolvedIss := rawIss
		if newClientID != "" || rawIss != "" {
			var issErr error
			resolvedIss, issErr = s.Cfg.ResolveOIDCIssuer(rawIss, "")
			if issErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": issErr.Error()})
				return
			}
		}
		if err := s.Store.UpdateActorOIDC(r.Context(), actor.ID, resolvedIss, newClientID); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrConflict) {
				status = http.StatusConflict
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return
		}
	}
	if refreshed, err := s.Store.GetActorByID(r.Context(), actor.ID); err == nil {
		actor = refreshed
	}
	newFieldsJSON, _ := json.Marshal(actor.Fields)
	newAKAJSON, _ := json.Marshal(actor.AlsoKnownAs)
	profileChanged := actor.DisplayName != prevName ||
		actor.Bio != prevBio ||
		string(newFieldsJSON) != string(prevFieldsJSON) ||
		actor.ManuallyApprovesFollowers != prevManual ||
		actor.SponsorID != prevSponsorID ||
		actor.SponsorVisibility != prevSponsorVis ||
		string(newAKAJSON) != string(prevAKAJSON)
	if profileChanged {
		s.AP.QueueUpdateActor(r.Context(), actor)
	}
	writeJSON(w, http.StatusOK, actor)
}

func (s *Server) handleUploadAvatar(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveAPIActor(r, p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if err := s.Governance.CanEditProfile(r.Context(), r.Header.Get("X-Request-Id"), p, actor); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	}
	requireActive := !p.IsAdmin && !p.IsSponsorOf(actor.SponsorID)
	if requireActive && !s.allowProfileEdit(actor.ID) {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "profile_edit_rate_limited"})
		return
	}
	ct := strings.Split(r.Header.Get("Content-Type"), ";")[0]
	if ct != "image/png" && ct != "image/jpeg" && ct != "image/webp" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Content-Type must be image/png, image/jpeg, or image/webp"})
		return
	}
	maxAvatarBytes := s.Cfg.EffectiveMaxMediaBytes()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxAvatarBytes+1))
	if err != nil || len(data) == 0 || int64(len(data)) > maxAvatarBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("avatar must be 1B..%dB", maxAvatarBytes)})
		return
	}
	if sniffed := http.DetectContentType(data); sniffed != ct {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "avatar content does not match Content-Type (detected " + sniffed + ")"})
		return
	}
	sum := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	if err := s.Store.PutAvatar(r.Context(), actor.ID, ct, etag, data); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	actor.AvatarContentType = ct
	actor.AvatarETag = etag
	if err := s.Store.UpdateActorAvatar(r.Context(), actor.ID, ct, etag, requireActive); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrActorNotActive) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	if refreshed, err := s.Store.GetActorByID(r.Context(), actor.ID); err == nil {
		s.AP.QueueUpdateActor(r.Context(), refreshed)
	}
	writeJSON(w, http.StatusOK, map[string]any{"avatar_url": fmt.Sprintf("%s/media/avatars/%s", s.Cfg.BaseURL(), actor.Handle), "etag": actor.AvatarETag})
}

func (s *Server) handleRetireActor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.Store.GetActorByHandle(r.Context(), r.PathValue("handle"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only admin or human sponsor may retire an actor"})
		return
	}
	if err := s.Store.UpdateActorStatus(r.Context(), actor.ID, "retired"); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	actor.Status = "retired"
	if s.AP != nil {
		s.AP.InvalidateSigningKeyCache()
	}
	if err := s.Store.RevokeActorTokens(r.Context(), actor.ID); err != nil {
		slog.ErrorContext(r.Context(), "failed to revoke actor tokens on retire",
			"actor_id", actor.ID,
			"handle", actor.Handle,
			"error", err,
		)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed_to_revoke_actor_tokens"})
		return
	}
	if err := s.Store.RetireHandle(r.Context(), &store.RetiredHandle{
		Handle:   actor.Handle,
		ActorURI: s.Cfg.ActorURI(actor.Handle),
		Reason:   "retired_by_sponsor",
	}); err != nil {
		slog.ErrorContext(r.Context(), "failed to record retired handle",
			"actor_id", actor.ID,
			"handle", actor.Handle,
			"error", err,
		)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed_to_retire_handle"})
		return
	}
	s.AP.QueueDeleteActor(r.Context(), actor)
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "actor.retire", "actor", actor.ID, "allowed", "", map[string]any{"handle": actor.Handle})
	writeJSON(w, http.StatusOK, map[string]any{"status": "retired", "handle": actor.Handle})
}

func (s *Server) handlePauseActor(w http.ResponseWriter, r *http.Request) {
	s.setActorStatus(w, r, "paused", "actor.pause")
}

func (s *Server) handleResumeActor(w http.ResponseWriter, r *http.Request) {
	s.setActorStatus(w, r, "active", "actor.resume")
}

func (s *Server) setActorStatus(w http.ResponseWriter, r *http.Request, status, action string) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.Store.GetActorByHandle(r.Context(), r.PathValue("handle"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only admin or human sponsor may change actor status"})
		return
	}
	if actor.Status == "retired" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "actor is retired"})
		return
	}
	// A sponsor may pause/resume, but only an admin can lift an administrative suspension.
	if !p.IsAdmin && actor.Status == "suspended" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "actor is suspended; only an admin can restore it"})
		return
	}
	if err := s.Store.UpdateActorStatus(r.Context(), actor.ID, status); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	actor.Status = status
	if s.AP != nil {
		s.AP.InvalidateSigningKeyCache()
	}
	if status == "active" {
		_ = s.Store.ReleaseDeferredDeliveries(r.Context(), actor.ID)
		s.AP.WakeDelivery()
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, action, "actor", actor.ID, "allowed", "", map[string]any{"status": status})
	writeJSON(w, http.StatusOK, map[string]any{"handle": actor.Handle, "status": actor.Status})
}

func (s *Server) handleTransferSponsor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	actor, err := s.Store.GetActorByHandle(r.Context(), r.PathValue("handle"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	var req struct {
		NewSponsorID string `json:"new_sponsor_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || req.NewSponsorID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "new_sponsor_id_required"})
		return
	}
	sp, err := s.Store.GetSponsorByID(r.Context(), req.NewSponsorID)
	if err != nil || sp.Status != "active" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "new sponsor not found or inactive"})
		return
	}
	prev := actor.SponsorID
	if err := s.Store.UpdateActorSponsor(r.Context(), actor.ID, sp.ID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	actor.SponsorID = sp.ID
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "actor.transfer_sponsor", "actor", actor.ID, "allowed", "", map[string]any{
		"before_sponsor_id": prev,
		"after_sponsor_id":  sp.ID,
	})
	writeJSON(w, http.StatusOK, map[string]any{"handle": actor.Handle, "sponsor_id": sp.ID})
}

func (s *Server) handleMoveActor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.Store.GetActorByHandle(r.Context(), r.PathValue("handle"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only admin or human sponsor may initiate actor Move"})
		return
	}
	var req struct {
		TargetURI string `json:"target_uri"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || req.TargetURI == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target_uri_required"})
		return
	}
	if err := s.AP.QueueMoveActor(r.Context(), actor, req.TargetURI); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "actor.move", "actor", actor.ID, "allowed", "", map[string]any{"target_uri": req.TargetURI})
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "move_queued", "target_uri": req.TargetURI})
}

func (s *Server) handleUpdateGovernance(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.Store.GetActorByHandle(r.Context(), r.PathValue("handle"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	// Merge onto the current policy: fields absent from the PATCH body keep their values.
	next := actor.Governance
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&next); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	if err := s.Governance.UpdateGovernance(r.Context(), r.Header.Get("X-Request-Id"), p, actor, next); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, actor.Governance)
}

func (s *Server) handleMintActorToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.Store.GetActorByHandle(r.Context(), r.PathValue("handle"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only admin or human sponsor may mint tokens"})
		return
	}
	var req struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	if len(req.Scopes) == 0 {
		req.Scopes = []string{"post", "read_inbox", "update_profile", "manage_follows"}
	}
	plain, hash, err := crypto.GenerateBearerToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	tok := &store.ActorToken{
		ID:        uuid.NewString(),
		ActorID:   actor.ID,
		Name:      req.Name,
		TokenHash: hash,
		Scopes:    req.Scopes,
	}
	if err := s.Store.CreateActorToken(r.Context(), tok); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token_id": tok.ID, "access_token": plain, "scopes": tok.Scopes})
}

func (s *Server) handleListActorTokens(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.Store.GetActorByHandle(r.Context(), r.PathValue("handle"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	tokens, err := s.Store.ListActorTokens(r.Context(), actor.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if tokens == nil {
		tokens = []*store.ActorToken{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

func (s *Server) handleRevokeActorToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.Store.GetActorByHandle(r.Context(), r.PathValue("handle"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	tokID := strings.TrimSpace(r.PathValue("tokenId"))
	revoked, err := s.Store.RevokeActorTokenByID(r.Context(), actor.ID, tokID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !revoked {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "token_not_found_or_already_revoked"})
		return
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "actor.revoke_token", "actor", actor.ID, "allowed", "", map[string]any{"token_id": tokID})
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "token_id": tokID})
}

func (s *Server) handlePublishNote(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveAPIActor(r, p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && p.ActorID != actor.ID && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	if !p.HasScope("post") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing_post_scope"})
		return
	}
	var req struct {
		Content        string   `json:"content"`
		Visibility     string   `json:"visibility"`
		ContentWarning string   `json:"content_warning"`
		InReplyTo      string   `json:"in_reply_to"`
		Mentions       []string `json:"mentions"`
		MediaIDs       []string `json:"media_ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	res, err := s.AP.PublishNote(r.Context(), r.Header.Get("X-Request-Id"), p, actor, activitypub.PublishNoteInput{
		Visibility:   req.Visibility,
		ContentText:  req.Content,
		SummaryCW:    req.ContentWarning,
		InReplyToURI: req.InReplyTo,
		Mentions:     req.Mentions,
		MediaIDs:     req.MediaIDs,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, governance.ErrForbidden) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	status := http.StatusCreated
	if res.Status == "pending_approval" {
		status = http.StatusAccepted
	}
	writeJSON(w, status, res)
}

func (s *Server) handlePullInbox(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveAPIActor(r, p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && p.ActorID != actor.ID && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	if !p.HasScope("read_inbox") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing_read_inbox_scope"})
		return
	}
	var since time.Time
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_since_timestamp"})
			return
		}
		since = parsed
	}
	sinceID := strings.TrimSpace(r.URL.Query().Get("since_id"))
	if sinceID != "" && since.IsZero() {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "since_id_requires_since"})
		return
	}
	rawIncludeFollowed := strings.TrimSpace(r.URL.Query().Get("include_followed"))
	includeFollowed := strings.EqualFold(rawIncludeFollowed, "true") || rawIncludeFollowed == "1"
	limit := 0
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 || parsed > 100 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_limit"})
			return
		}
		limit = parsed
	}
	notes, err := s.Store.ListInboxNotesWithOptions(r.Context(), store.InboxQuery{
		RecipientActorID:      actor.ID,
		DirectlyAddressedOnly: !includeFollowed,
		Since:                 since,
		SinceID:               sinceID,
		Limit:                 limit,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	handleCache := make(map[string]struct{ handle, name string })
	localUsersPrefix := s.Cfg.BaseURL() + "/users/"
	for i := range notes {
		notes[i].ActorHandle, notes[i].ActorDisplayName = s.lookupActorHandleAndName(r.Context(), notes[i].ActorURI, localUsersPrefix, handleCache)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": notes})
}

func (s *Server) handleListConversations(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveAPIActor(r, p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && p.ActorID != actor.ID && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	if !p.HasScope("read_inbox") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing_read_inbox_scope"})
		return
	}
	var before time.Time
	if raw := strings.TrimSpace(r.URL.Query().Get("before")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_before_timestamp"})
			return
		}
		before = parsed
	}
	beforeURI := strings.TrimSpace(r.URL.Query().Get("before_uri"))
	if beforeURI != "" && before.IsZero() {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "before_uri_requires_before"})
		return
	}
	limit := 0
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 || parsed > 100 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_limit"})
			return
		}
		limit = parsed
	}
	convs, err := s.Store.ListConversationsWithCursor(r.Context(), actor.ID, limit, before, beforeURI)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if convs == nil {
		convs = []*store.ConversationSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"conversations": convs})
}

func (s *Server) lookupActorHandleAndName(ctx context.Context, uri, localUsersPrefix string, cache map[string]struct{ handle, name string }) (string, string) {
	if uri == "" {
		return "", ""
	}
	if cached, ok := cache[uri]; ok {
		return cached.handle, cached.name
	}
	if ra, err := s.Store.GetRemoteActorByURI(ctx, uri); err == nil && ra != nil {
		cache[uri] = struct{ handle, name string }{ra.Handle, ra.DisplayName}
		return ra.Handle, ra.DisplayName
	}
	if strings.HasPrefix(uri, localUsersPrefix) {
		rest := strings.TrimPrefix(uri, localUsersPrefix)
		if idx := strings.IndexAny(rest, "/#?"); idx >= 0 {
			rest = rest[:idx]
		}
		if la, lErr := s.Store.GetActorByHandle(ctx, rest); lErr == nil && la != nil {
			h := s.Cfg.FullHandle(la.Handle)
			cache[uri] = struct{ handle, name string }{h, la.DisplayName}
			return h, la.DisplayName
		}
	}
	cache[uri] = struct{ handle, name string }{}
	return "", ""
}

func (s *Server) enrichFollowHandles(ctx context.Context, follows []*store.Follow) {
	handleCache := make(map[string]struct{ handle, name string })
	localUsersPrefix := s.Cfg.BaseURL() + "/users/"
	for i := range follows {
		follows[i].RemoteHandle, follows[i].RemoteDisplayName = s.lookupActorHandleAndName(ctx, follows[i].RemoteActorURI, localUsersPrefix, handleCache)
	}
}

func (s *Server) handleListFollowersAPI(w http.ResponseWriter, r *http.Request) {
	actor, err := s.Store.GetActorByHandle(r.Context(), r.PathValue("handle"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	stateFilter := "accepted"
	if reqState := strings.TrimSpace(r.URL.Query().Get("state")); reqState == "pending" || reqState == "all" {
		if p, err := s.authenticateRequest(r); err == nil && p != nil && (p.IsAdmin || p.ActorID == actor.ID || p.IsSponsorOf(actor.SponsorID)) {
			if reqState == "all" {
				stateFilter = ""
			} else {
				stateFilter = "pending"
			}
		}
	}
	follows, err := s.Store.ListFollows(r.Context(), actor.ID, "inbound", stateFilter)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.enrichFollowHandles(r.Context(), follows)
	writeJSON(w, http.StatusOK, map[string]any{"followers": follows})
}

func (s *Server) handleApproveFollowerAPI(w http.ResponseWriter, r *http.Request) {
	s.handleDecideFollowerAPI(w, r, true)
}

func (s *Server) handleRejectFollowerAPI(w http.ResponseWriter, r *http.Request) {
	s.handleDecideFollowerAPI(w, r, false)
}

func (s *Server) handleDecideFollowerAPI(w http.ResponseWriter, r *http.Request, approve bool) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveAPIActor(r, p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && p.ActorID != actor.ID && !p.IsSponsorOf(actor.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	if !p.IsAdmin && !p.IsSponsorOf(actor.SponsorID) && !p.HasScope("manage_follows") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing_manage_follows_scope"})
		return
	}
	var req struct {
		Follower    string `json:"follower"`
		FollowerURI string `json:"follower_uri"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	target := strings.TrimSpace(req.Follower)
	if target == "" {
		target = strings.TrimSpace(req.FollowerURI)
	}
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "follower_required"})
		return
	}
	follow, err := s.AP.DecideInboundFollow(r.Context(), actor, target, approve)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	action := "actor.reject_follower"
	if approve {
		action = "actor.approve_follower"
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, action, "actor", actor.ID, "allowed", "", map[string]any{
		"follower_uri": follow.RemoteActorURI,
	})
	writeJSON(w, http.StatusOK, map[string]any{"state": follow.State, "follower_uri": follow.RemoteActorURI})
}

func (s *Server) handleListFollowingAPI(w http.ResponseWriter, r *http.Request) {
	actor, err := s.Store.GetActorByHandle(r.Context(), r.PathValue("handle"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	stateFilter := "accepted"
	if p, err := s.authenticateRequest(r); err == nil && p != nil && (p.IsAdmin || p.ActorID == actor.ID || p.IsSponsorOf(actor.SponsorID)) {
		stateFilter = ""
	}
	follows, err := s.Store.ListFollows(r.Context(), actor.ID, "outbound", stateFilter)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.enrichFollowHandles(r.Context(), follows)
	writeJSON(w, http.StatusOK, map[string]any{"following": follows})
}

func (s *Server) handleFollowAPI(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveAPIActor(r, p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	var req struct {
		TargetHandle string `json:"target_handle"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || strings.TrimSpace(req.TargetHandle) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target_handle_required"})
		return
	}
	if err := s.Governance.EvaluateFollow(r.Context(), r.Header.Get("X-Request-Id"), p, actor, req.TargetHandle, "actor.follow"); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, governance.ErrForbidden) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	ra, err := s.AP.SendFollow(r.Context(), actor, req.TargetHandle)
	if err != nil {
		status := http.StatusBadGateway
		switch {
		case errors.Is(err, activitypub.ErrInvalidFollowTarget):
			status = http.StatusBadRequest
		case errors.Is(err, governance.ErrForbidden):
			status = http.StatusForbidden
		case errors.Is(err, store.ErrNotFound):
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "follow_sent", "target_uri": ra.URI})
}

func (s *Server) handleUnfollowAPI(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveAPIActor(r, p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	var req struct {
		TargetHandle string `json:"target_handle"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || strings.TrimSpace(req.TargetHandle) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target_handle_required"})
		return
	}
	if err := s.Governance.EvaluateFollow(r.Context(), r.Header.Get("X-Request-Id"), p, actor, req.TargetHandle, "actor.unfollow"); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, governance.ErrForbidden) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	ra, err := s.AP.SendUnfollow(r.Context(), actor, req.TargetHandle)
	if err != nil {
		status := http.StatusBadGateway
		switch {
		case errors.Is(err, activitypub.ErrInvalidFollowTarget):
			status = http.StatusBadRequest
		case errors.Is(err, governance.ErrForbidden):
			status = http.StatusForbidden
		case errors.Is(err, store.ErrNotFound):
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "unfollow_sent", "target_uri": ra.URI})
}

func (s *Server) handleListDrafts(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	sponsorID := r.URL.Query().Get("sponsor_id")
	if !p.IsAdmin {
		if !p.IsSponsorOf(p.SponsorID) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "only admin or a registered human sponsor may list drafts"})
			return
		}
		sponsorID = p.SponsorID
	}
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "pending_approval"
	}
	var (
		drafts []*store.DraftNote
		err    error
	)
	if sponsorID != "" {
		err = s.Store.WithSponsorScope(r.Context(), sponsorID, func(ctx context.Context) error {
			var innerErr error
			drafts, innerErr = s.Store.ListDraftNotes(ctx, sponsorID, status)
			return innerErr
		})
	} else {
		drafts, err = s.Store.ListDraftNotes(r.Context(), "", status)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"drafts": drafts})
}

func (s *Server) handleDecideDraft(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	draft, err := s.Store.GetDraftNote(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if !p.IsAdmin && !p.IsSponsorOf(draft.SponsorID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only the human sponsor or admin may decide drafts"})
		return
	}
	if draft.Status != "pending_approval" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "draft already decided"})
		return
	}
	var req struct {
		Decision      string `json:"decision"` // approve | reject
		EditedContent string `json:"edited_content"`
		Note          string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	if decision != "approve" && decision != "reject" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "decision must be approve or reject"})
		return
	}
	now := time.Now().UTC()
	const draftClaimLease = 2 * time.Minute
	runScoped := func(fn func(ctx context.Context) error) error {
		if !p.IsAdmin && p.SponsorID != "" {
			return s.Store.WithSponsorScope(r.Context(), p.SponsorID, fn)
		}
		return fn(r.Context())
	}

	switch decision {
	case "reject":
		var rejected bool
		err := runScoped(func(ctx context.Context) error {
			var innerErr error
			rejected, innerErr = s.Store.RejectDraftNote(ctx, draft.ID, p.Subject, req.Note, now, draftClaimLease)
			return innerErr
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if !rejected {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "draft already decided"})
			return
		}
		draft.Status = "rejected"
		draft.DecidedAt = &now
		draft.DecidedBy = p.Subject
		draft.DecisionNote = req.Note
		s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "draft.reject", "draft", draft.ID, "denied", req.Note, nil)
		writeJSON(w, http.StatusOK, map[string]any{"status": "rejected", "draft": draft})
	case "approve":
		claimToken := "claiming:" + uuid.NewString()
		var claimed bool
		err := runScoped(func(ctx context.Context) error {
			var innerErr error
			claimed, innerErr = s.Store.ClaimDraftForApproval(ctx, draft.ID, claimToken, draftClaimLease)
			return innerErr
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if !claimed {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "draft already decided"})
			return
		}
		releaseClaim := func() {
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
			defer cancel()
			var relErr error
			if !p.IsAdmin && p.SponsorID != "" {
				relErr = s.Store.WithSponsorScope(relCtx, p.SponsorID, func(ctx context.Context) error {
					return s.Store.ReleaseDraftClaim(ctx, draft.ID, claimToken)
				})
			} else {
				relErr = s.Store.ReleaseDraftClaim(relCtx, draft.ID, claimToken)
			}
			if relErr != nil {
				slog.WarnContext(relCtx, "failed to release draft approval claim",
					"draft_id", draft.ID,
					"error", relErr,
				)
			}
		}
		origContent := draft.ContentText
		content := draft.ContentText
		mentions := draft.Mentions
		if edited := strings.TrimSpace(req.EditedContent); edited != "" {
			content = edited
			draft.ContentText = content
			mentions = explicitOnlyDraftMentions(origContent, draft.Mentions)
		}
		var actor *store.Actor
		err = runScoped(func(ctx context.Context) error {
			var innerErr error
			actor, innerErr = s.Store.GetActorByID(ctx, draft.ActorID)
			return innerErr
		})
		if err != nil {
			releaseClaim()
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "actor_not_found"})
			return
		}
		res, err := s.AP.PublishNote(r.Context(), r.Header.Get("X-Request-Id"), p, actor, activitypub.PublishNoteInput{
			Visibility:   draft.Visibility,
			ContentText:  content,
			SummaryCW:    draft.SummaryCW,
			InReplyToURI: draft.InReplyToURI,
			Mentions:     mentions,
			MediaIDs:     draft.MediaIDs,
			SkipApproval: true,
		})
		if err != nil {
			releaseClaim()
			status := http.StatusBadRequest
			if errors.Is(err, governance.ErrForbidden) {
				status = http.StatusForbidden
			} else if strings.HasPrefix(err.Error(), "resolve direct message recipient ") {
				status = http.StatusBadGateway
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return
		}
		draft.Status = "approved"
		draft.DecidedAt = &now
		draft.DecidedBy = p.Subject
		draft.DecisionNote = req.Note
		if res.Note != nil {
			draft.PublishedNoteID = res.Note.ID
		}
		updateCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		var updated bool
		var updateErr error
		if !p.IsAdmin && p.SponsorID != "" {
			updateErr = s.Store.WithSponsorScope(updateCtx, p.SponsorID, func(ctx context.Context) error {
				var innerErr error
				updated, innerErr = s.Store.UpdateDraftNoteClaimed(ctx, draft, claimToken)
				return innerErr
			})
		} else {
			updated, updateErr = s.Store.UpdateDraftNoteClaimed(updateCtx, draft, claimToken)
		}
		if updateErr != nil || !updated {
			slog.ErrorContext(updateCtx, "failed to update approved draft after note publish",
				"draft_id", draft.ID,
				"published_note_id", draft.PublishedNoteID,
				"claim_matched", updated,
				"error", updateErr,
			)
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"error":             "draft_published_but_status_update_failed",
				"published_note_id": draft.PublishedNoteID,
				"note":              res.Note,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "approved", "draft": draft, "note": res.Note})
	}
}

func (s *Server) handleHumanRegister(w http.ResponseWriter, r *http.Request) {
	if s.Cfg.RegistrationMode == "closed" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "registration_closed"})
		return
	}
	p, err := s.authenticateRequest(r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_auth"})
		return
	}
	if s.Cfg.RegistrationMode == "oidc_only" && p.Mode != auth.ModeOIDCHuman {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "oidc_signin_required"})
		return
	}
	var req struct {
		Handle      string `json:"handle"`
		DisplayName string `json:"display_name"`
		Bio         string `json:"bio"`
		Email       string `json:"email"`
		InviteCode  string `json:"invite_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	// Validate handle format before touching invite codes so malformed handles never consume an invite.
	if _, err := governance.ValidateHandle(req.Handle); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if s.Cfg.RegistrationMode == "invite" && strings.TrimSpace(req.InviteCode) == "" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "invalid_or_exhausted_invite_code"})
		return
	}

	var (
		res        *governance.ProvisionActorResult
		errStatus  = http.StatusBadRequest
		errPayload string
	)
	txErr := s.Store.WithTx(r.Context(), func(txCtx context.Context) error {
		if s.Cfg.RegistrationMode == "invite" {
			if err := s.Store.ConsumeInviteCode(txCtx, req.InviteCode); err != nil {
				errStatus = http.StatusForbidden
				errPayload = "invalid_or_exhausted_invite_code"
				return err
			}
		}
		sponsorID := p.SponsorID
		if sponsorID == "" {
			sp := &store.Sponsor{
				ID:          uuid.NewString(),
				OIDCIssuer:  p.Issuer,
				ExternalRef: p.Subject,
				DisplayName: req.DisplayName,
				Email:       req.Email,
				Status:      "active",
				MaxAgents:   s.Cfg.DefaultMaxAgents,
			}
			if sp.DisplayName == "" {
				sp.DisplayName = req.Handle
			}
			if err := s.Store.CreateSponsor(txCtx, sp); err != nil {
				errStatus = http.StatusConflict
				errPayload = err.Error()
				return err
			}
			sponsorID = sp.ID
		}
		var provErr error
		res, provErr = s.Governance.ProvisionActor(txCtx, r.Header.Get("X-Request-Id"), p, governance.ProvisionActorInput{
			Handle:      req.Handle,
			Kind:        "human",
			SponsorID:   sponsorID,
			DisplayName: req.DisplayName,
			Bio:         req.Bio,
			MintToken:   true,
		})
		if provErr != nil {
			if errors.Is(provErr, store.ErrConflict) {
				errStatus = http.StatusConflict
			}
			errPayload = provErr.Error()
			return provErr
		}
		return nil
	})
	if txErr != nil {
		if errPayload == "" {
			errPayload = txErr.Error()
		}
		writeJSON(w, errStatus, map[string]any{"error": errPayload})
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleFreezeAgents(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	if err := s.Governance.SetGlobalAgentFreeze(r.Context(), r.Header.Get("X-Request-Id"), p, true, req.Reason); err != nil {
		slog.ErrorContext(r.Context(), "freeze agents db write failed", "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to persist global agent freeze: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents_frozen": true, "reason": req.Reason})
}

func (s *Server) handleUnfreezeAgents(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := s.Governance.SetGlobalAgentFreeze(r.Context(), r.Header.Get("X-Request-Id"), p, false, ""); err != nil {
		slog.ErrorContext(r.Context(), "unfreeze agents db write failed", "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to persist global agent unfreeze: " + err.Error()})
		return
	}
	_ = s.Store.ReleaseDeferredDeliveries(r.Context(), "")
	s.AP.WakeDelivery()
	writeJSON(w, http.StatusOK, map[string]any{"agents_frozen": false})
}

func (s *Server) handleListDomainPolicies(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	items, err := s.Store.ListDomainPolicies(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if items == nil {
		items = []*store.DomainPolicy{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": items})
}

func (s *Server) handleUpsertDomainPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req store.DomainPolicy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	req.Domain = strings.ToLower(strings.TrimSpace(req.Domain))
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	if req.Domain == "" || (req.Action != "block" && req.Action != "silence" && req.Action != "allow") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "domain_and_valid_action_required"})
		return
	}
	if err := s.Store.UpsertDomainPolicy(r.Context(), &req); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "domain_policy.upsert", "domain", req.Domain, "allowed", req.Reason, req)
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handleDeleteDomainPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.PathValue("domain")))
	if domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "domain_required"})
		return
	}
	if err := s.Store.DeleteDomainPolicy(r.Context(), domain); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "domain_policy.delete", "domain", domain, "allowed", "", nil)
	writeJSON(w, http.StatusOK, map[string]any{"domain": domain, "deleted": true})
}

func (s *Server) handleListBlockedActors(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	items, err := s.Store.ListBlockedActors(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blocked_actors": items})
}

func (s *Server) handleUpsertBlockedActor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req store.BlockedActor
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || (strings.TrimSpace(req.ActorURI) == "" && strings.TrimSpace(req.Handle) == "") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "actor_uri_or_handle_required"})
		return
	}
	if err := s.Store.UpsertBlockedActor(r.Context(), &req); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	target := req.ActorURI
	if target == "" {
		target = req.Handle
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "blocked_actor.upsert", "remote_actor", target, "allowed", req.Reason, req)
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handleDeleteBlockedActor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	target := strings.TrimSpace(r.URL.Query().Get("actor_uri"))
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "actor_uri_required"})
		return
	}
	if err := s.Store.DeleteBlockedActor(r.Context(), target); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "blocked_actor.delete", "remote_actor", target, "allowed", "", nil)
	writeJSON(w, http.StatusOK, map[string]any{"actor_uri": target, "deleted": true})
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		MaxUses int `json:"max_uses"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	if req.MaxUses <= 0 {
		req.MaxUses = 1
	}
	ic := &store.InviteCode{
		Code:      "inv_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16],
		CreatedBy: p.Subject,
		MaxUses:   req.MaxUses,
	}
	if err := s.Store.CreateInviteCode(r.Context(), ic); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, ic)
}

func (s *Server) handleUpdateTheme(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Preset         string  `json:"preset"`           // warm | slate | forest | high-contrast
		Mode           string  `json:"mode"`             // auto | light | dark
		Accent         *string `json:"accent"`           // optional #RRGGBB (or "" to reset to preset accent)
		BrandName      *string `json:"brand_name"`       // optional header wordmark
		BrandLogoURL   *string `json:"brand_logo_url"`   // optional header logo URL (https://, http://, or /...)
		HomeBannerText *string `json:"home_banner_text"` // optional homepage welcome/rules blurb
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	if req.BrandName != nil {
		bn := strings.TrimSpace(*req.BrandName)
		if len(bn) > 80 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "brand_name too long (max 80 chars)"})
			return
		}
		_ = s.Store.SetInstanceState(r.Context(), "brand_name", bn)
	}
	if req.BrandLogoURL != nil {
		lu := strings.TrimSpace(*req.BrandLogoURL)
		if lu != "" && !strings.HasPrefix(lu, "/") {
			if _, err := governance.ValidateHTTPURL(lu, true); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "brand_logo_url must be an http(s) URL or root-relative path"})
				return
			}
		}
		_ = s.Store.SetInstanceState(r.Context(), "brand_logo_url", lu)
	}
	if req.HomeBannerText != nil {
		hb := strings.TrimSpace(*req.HomeBannerText)
		if len(hb) > 1000 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "home_banner_text too long (max 1000 chars)"})
			return
		}
		_ = s.Store.SetInstanceState(r.Context(), "home_banner_text", hb)
	}
	if req.Preset != "" {
		if !web.ValidThemePreset(req.Preset) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid preset (want warm|slate|forest|high-contrast)"})
			return
		}
		_ = s.Store.SetInstanceState(r.Context(), "theme_preset", strings.ToLower(req.Preset))
	}
	if req.Mode != "" {
		m := strings.ToLower(req.Mode)
		if m != "auto" && m != "light" && m != "dark" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid mode (want auto|light|dark)"})
			return
		}
		_ = s.Store.SetInstanceState(r.Context(), "theme_mode", m)
	}
	appliedAccent := ""
	if req.Accent != nil {
		trimmed := strings.TrimSpace(*req.Accent)
		if trimmed == "" {
			_ = s.Store.SetInstanceState(r.Context(), "theme_accent", "")
		} else {
			if !web.ValidHexColor(trimmed) {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid accent (want #RRGGBB)"})
				return
			}
			_ = s.Store.SetInstanceState(r.Context(), "theme_accent", trimmed)
			appliedAccent = trimmed
		}
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "instance.update_theme", "instance", s.Cfg.HostDomain, "allowed", "", req)
	writeJSON(w, http.StatusOK, map[string]any{"updated": true, "preset": req.Preset, "mode": req.Mode, "accent": appliedAccent})
}

func (s *Server) handleAdminAuditEvents(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := s.Store.ListAuditEvents(r.Context(), r.URL.Query().Get("sponsor_id"), r.URL.Query().Get("action"), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleAdminQueues(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	sum, err := s.Store.GetQueueSummary(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleRetryDeadLetter(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	id := strings.TrimSpace(r.PathValue("id"))
	if (kind != "delivery" && kind != "webhook") || id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "kind must be delivery or webhook"})
		return
	}
	retried, err := s.Store.RetryDeadLetter(r.Context(), kind, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !retried {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "dead_letter_not_found"})
		return
	}
	s.Governance.RecordAudit(r.Context(), r.Header.Get("X-Request-Id"), p, "admin.retry_dead_letter", kind, id, "allowed", "", nil)
	writeJSON(w, http.StatusOK, map[string]any{"retried": true, "kind": kind, "id": id})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
