package activitypub

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/microcosm-cc/bluemonday"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/net/idna"

	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/httpclient"
	"github.com/eidolonlabs-ai/aegispub/internal/jobs"
	"github.com/eidolonlabs-ai/aegispub/internal/ratelimit"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/telemetry"
	"github.com/eidolonlabs-ai/aegispub/internal/webhooks"
)

const (
	PublicCollection     = "https://www.w3.org/ns/activitystreams#Public"
	ContentTypeAP        = `application/activity+json; charset=utf-8`
	maxFailedKeysEntries = 10000
)

// ErrInvalidFollowTarget indicates an invalid follow/unfollow target (e.g. self-follow).
var ErrInvalidFollowTarget = errors.New("invalid follow target")

var (
	// mentionRE captures @user@domain[:port] in prose without swallowing trailing sentence punctuation (e.g. ".").
	mentionRE      = regexp.MustCompile(`(?:^|[^a-zA-Z0-9_./@-])(@[a-zA-Z0-9_](?:[a-zA-Z0-9_.-]*[a-zA-Z0-9_])?@[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*(?::[0-9]{1,5})?)`)
	inlineURLRE    = regexp.MustCompile(`https?://[^\s"'<>]+`)
	blockHTMLTagRE = regexp.MustCompile(`(?i)</?(?:p|div|br|li|ul|ol|blockquote|pre|h[1-6]|tr|td|th|hr|section|article|header|footer)\b[^>]*>`)
	htmlTagRE      = regexp.MustCompile(`<[^>]+>`)
	whitespace     = regexp.MustCompile(`\s+`)
)

// Service implements ActivityPub federation, discovery, inbox verification, and governed publishing.
type Service struct {
	Store            *store.Store
	Cfg              *config.Config
	Sealer           *crypto.Sealer
	Governance       *governance.Engine
	Webhooks         *webhooks.Dispatcher
	Telemetry        *telemetry.Telemetry
	Client           *http.Client
	noRedirectClient *http.Client
	Sanitizer        *bluemonday.Policy

	inboxLimiter       *ratelimit.Keyed
	senderLimiter      *ratelimit.Keyed
	updateActorLimiter *ratelimit.Keyed
	inboxPool          *jobs.Pool[*store.InboxItem]
	failedKeys         sync.Map // keyID -> failedKeyEntry
	failedKeysCount    atomic.Int64
	deliveryWaker      func()

	outboundSignMu  sync.RWMutex
	outboundActorID string
	outboundKeyID   string
	outboundPubPEM  string
	outboundKey     *rsa.PrivateKey
	outboundKeyExp  time.Time
}

type failedKeyEntry struct {
	until      time.Time
	tombstoned bool
}

type httpStatusError struct {
	URL        string
	StatusCode int
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("fetch %s returned HTTP %d", e.URL, e.StatusCode)
}

// crossHostRetryError marks a transient failure while fetching a third-party URL (whose host
// differs from the inbound sender's host). Wrapped in jobs.Deferred so jobs.Pool does not blame
// the sender's circuit breaker, while doneInboxJob still increments attempt up to MaxAttempts.
type crossHostRetryError struct {
	err error
}

func (e crossHostRetryError) Error() string { return e.err.Error() }
func (e crossHostRetryError) Unwrap() error { return e.err }

func isCrossHostRetry(err error) bool {
	var ch crossHostRetryError
	return errors.As(err, &ch)
}

func isCrossHostTargetError(targetURI, sourceURI string, err error) bool {
	if sameHost(targetURI, sourceURI) != nil {
		return true
	}
	var se *httpStatusError
	if errors.As(err, &se) && se.URL != "" && sameHost(se.URL, sourceURI) != nil {
		return true
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.URL != "" && sameHost(ue.URL, sourceURI) != nil {
		return true
	}
	return false
}

func isGoneStatus(err error) bool {
	var se *httpStatusError
	return errors.As(err, &se) && (se.StatusCode == http.StatusGone || se.StatusCode == http.StatusNotFound)
}

func isTombstonedStatus(err error) bool {
	var se *httpStatusError
	return errors.As(err, &se) && se.StatusCode == http.StatusGone
}

func isTransientResolveError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var se *httpStatusError
	if errors.As(err, &se) {
		return se.StatusCode == http.StatusTooManyRequests ||
			se.StatusCode == http.StatusRequestTimeout ||
			se.StatusCode >= http.StatusInternalServerError
	}
	if strings.Contains(err.Error(), "ssrf:") {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var urlErr *url.Error
	return errors.As(err, &urlErr)
}

// NewService constructs an ActivityPub Service.
func NewService(
	st *store.Store,
	cfg *config.Config,
	sealer *crypto.Sealer,
	gov *governance.Engine,
	wh *webhooks.Dispatcher,
	tel *telemetry.Telemetry,
) *Service {
	client := httpclient.NewSafeClient(httpclient.Options{
		Timeout:      15 * time.Second,
		AllowPrivate: cfg.AllowPrivateFederation,
		RequireHTTPS: !cfg.AllowPrivateFederation && cfg.Scheme == "https",
	})
	noRedirectClient := httpclient.NewSafeClient(httpclient.Options{
		Timeout:      15 * time.Second,
		AllowPrivate: cfg.AllowPrivateFederation,
		RequireHTTPS: !cfg.AllowPrivateFederation && cfg.Scheme == "https",
		NoRedirects:  true,
	})
	var senderLim *ratelimit.Keyed
	if cfg.InboxRatePerMin > 0 {
		senderLim = ratelimit.NewPerMinute(12, 6)
	}
	s := &Service{
		Store:              st,
		Cfg:                cfg,
		Sealer:             sealer,
		Governance:         gov,
		Webhooks:           wh,
		Telemetry:          tel,
		Client:             client,
		noRedirectClient:   noRedirectClient,
		Sanitizer:          bluemonday.UGCPolicy(),
		inboxLimiter:       ratelimit.NewPerMinute(cfg.InboxRatePerMin, max(cfg.InboxRatePerMin/3, 1)),
		senderLimiter:      senderLim,
		updateActorLimiter: ratelimit.NewPerMinute(5, 5),
	}
	s.inboxPool = &jobs.Pool[*store.InboxItem]{
		Concurrency: cfg.InboxConcurrency,
		PerHost:     2,
		Claim: func(ctx context.Context, n int) ([]*store.InboxItem, error) {
			return st.ClaimDueInboxItems(ctx, n, time.Minute)
		},
		Host: func(it *store.InboxItem) string {
			if u, err := url.Parse(it.RemoteActorURI); err == nil {
				return u.Host
			}
			return ""
		},
		Handle: s.handleInboxJob,
		Done:   s.doneInboxJob,
		Deferred: func(ctx context.Context, it *store.InboxItem, until time.Time) {
			dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			if dErr := st.DeferInboxItem(dbCtx, it.ID, until); dErr != nil {
				slog.ErrorContext(dbCtx, "defer inbox item failed", "item_id", it.ID, "error", dErr.Error())
			}
		},
	}
	return s
}

// SetDeliveryWaker registers a callback to nudge the outbound delivery worker immediately when jobs are enqueued.
func (s *Service) SetDeliveryWaker(fn func()) {
	s.deliveryWaker = fn
}

// WakeDelivery nudges the outbound delivery worker immediately (e.g. after resuming a paused actor or unfreezing agents).
func (s *Service) WakeDelivery() {
	s.wakeDelivery()
}

func (s *Service) wakeDelivery() {
	if s.deliveryWaker != nil {
		s.deliveryWaker()
	}
}

func canonicalizeKeyIDHost(keyURL *url.URL) (string, bool) {
	if keyURL == nil || (keyURL.Scheme != "http" && keyURL.Scheme != "https") || keyURL.Host == "" || strings.Contains(keyURL.Host, "%") {
		return "", false
	}
	rawHost := strings.TrimRight(keyURL.Hostname(), ".")
	if rawHost == "" {
		return "", false
	}
	if ip, err := netip.ParseAddr(rawHost); err == nil {
		if ip.Zone() != "" {
			return "", false
		}
		return strings.ToLower(ip.String()), true
	}
	asciiHost, err := idna.Lookup.ToASCII(rawHost)
	asciiHost = strings.TrimRight(strings.ToLower(asciiHost), ".")
	if err != nil || asciiHost == "" {
		return "", false
	}
	return asciiHost, true
}

func canonicalKeyID(keyURL *url.URL, canonicalHost string) string {
	if keyURL == nil {
		return ""
	}
	u := *keyURL
	u.Scheme = strings.ToLower(u.Scheme)
	if port := keyURL.Port(); port != "" {
		u.Host = normalizeHostPort(u.Scheme, net.JoinHostPort(canonicalHost, port))
	} else if strings.Contains(canonicalHost, ":") {
		u.Host = "[" + canonicalHost + "]"
	} else {
		u.Host = canonicalHost
	}
	return u.String()
}

func normalizeFailedKeyID(keyID string) string {
	u, err := url.Parse(keyID)
	if err != nil {
		return keyID
	}
	host, ok := canonicalizeKeyIDHost(u)
	if !ok {
		return keyID
	}
	return canonicalKeyID(u, host)
}

func (s *Service) loadFailedKey(keyID string) (failedKeyEntry, bool) {
	v, ok := s.failedKeys.Load(normalizeFailedKeyID(keyID))
	if !ok {
		return failedKeyEntry{}, false
	}
	entry, ok := v.(failedKeyEntry)
	return entry, ok
}

func (s *Service) storeFailedKey(keyID string, entry failedKeyEntry) {
	keyID = normalizeFailedKeyID(keyID)
	if _, loaded := s.failedKeys.Load(keyID); loaded {
		s.failedKeys.Store(keyID, entry)
		return
	}
	if s.failedKeysCount.Load() >= maxFailedKeysEntries {
		s.sweepFailedKeys()
		if s.failedKeysCount.Load() >= maxFailedKeysEntries {
			return
		}
	}
	if _, loaded := s.failedKeys.LoadOrStore(keyID, entry); !loaded {
		s.failedKeysCount.Add(1)
	} else {
		s.failedKeys.Store(keyID, entry)
	}
}

func (s *Service) sweepFailedKeys() {
	now := time.Now()
	s.failedKeys.Range(func(k, v any) bool {
		if entry, ok := v.(failedKeyEntry); ok && now.After(entry.until) {
			if _, loaded := s.failedKeys.LoadAndDelete(k); loaded {
				s.failedKeysCount.Add(-1)
			}
		}
		return true
	})
}

// RunInboxLoop processes queued inbound activities until ctx is cancelled.
func (s *Service) RunInboxLoop(ctx context.Context) {
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.sweepFailedKeys()
			}
		}
	}()
	s.inboxPool.Run(ctx)
}

// ProcessInboxBatch synchronously processes every queued inbound activity (tests and one-shot tools).
func (s *Service) ProcessInboxBatch(ctx context.Context) (int, error) { return s.inboxPool.Drain(ctx) }

func (s *Service) tracer() trace.Tracer {
	if s.Telemetry != nil && s.Telemetry.Tracer != nil {
		return s.Telemetry.Tracer
	}
	return otel.Tracer("aegispub")
}

func (s *Service) handleInboxJob(ctx context.Context, it *store.InboxItem) error {
	ctx, span := s.tracer().Start(ctx, "aegispub.inbox.process", trace.WithAttributes(
		attribute.String("aegis.item_id", it.ID),
		attribute.String("aegis.remote_actor_uri", it.RemoteActorURI),
		attribute.String("aegis.target_handle", it.TargetHandle),
	))
	defer span.End()

	err := s.processInboxItem(ctx, it)
	if err != nil && !(ctx.Err() != nil && errors.Is(err, context.Canceled)) {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	return err
}

func (s *Service) doneInboxJob(ctx context.Context, it *store.InboxItem, err error) {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()

	if err != nil && ctx.Err() != nil && errors.Is(err, context.Canceled) {
		if dErr := s.Store.DeferInboxItem(dbCtx, it.ID, time.Now().UTC()); dErr != nil {
			slog.ErrorContext(dbCtx, "defer inbox item on cancel failed", "item_id", it.ID, "error", dErr.Error())
		}
		return
	}
	if err == nil {
		if cErr := s.Store.CompleteInboxItem(dbCtx, it.ID); cErr != nil {
			slog.ErrorContext(dbCtx, "complete inbox item failed", "item_id", it.ID, "error", cErr.Error())
		}
		return
	}
	if jobs.IsDeferred(err) && !isCrossHostRetry(err) {
		if dErr := s.Store.DeferInboxItem(dbCtx, it.ID, time.Now().UTC().Add(30*time.Second)); dErr != nil {
			slog.ErrorContext(dbCtx, "defer inbox item failed", "item_id", it.ID, "error", dErr.Error())
		}
		return
	}
	next := it.Attempt + 1
	if jobs.IsPermanent(err) || next >= it.MaxAttempts {
		slog.ErrorContext(dbCtx, "inbox item dead-lettered", "item_id", it.ID, "remote", it.RemoteActorURI, "error", err.Error())
		if fErr := s.Store.FailInboxItem(dbCtx, it.ID, next, time.Now().UTC(), "dead_letter", err.Error()); fErr != nil {
			slog.ErrorContext(dbCtx, "fail inbox item (dead_letter) update failed", "item_id", it.ID, "error", fErr.Error())
		}
		return
	}
	if fErr := s.Store.FailInboxItem(dbCtx, it.ID, next, time.Now().UTC().Add(inboxRetryBackoff(next)), "pending", err.Error()); fErr != nil {
		slog.ErrorContext(dbCtx, "fail inbox item (retry) update failed", "item_id", it.ID, "error", fErr.Error())
	}
}

func inboxRetryBackoff(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 12 {
		attempt = 12
	}
	d := time.Duration(30<<attempt) * time.Second
	const maxBackoff = 24 * time.Hour
	if d > maxBackoff {
		return maxBackoff
	}
	return d
}

func (s *Service) processInboxItem(ctx context.Context, it *store.InboxItem) error {
	var activity map[string]any
	if err := json.Unmarshal([]byte(it.ActivityJSON), &activity); err != nil {
		return jobs.Permanent(err)
	}
	remote, err := s.Store.GetRemoteActorByURI(ctx, it.RemoteActorURI)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) && slices.Contains(objectTypes(activity["type"]), "Delete") {
			if dErr := s.handleInboundDelete(ctx, &store.RemoteActor{URI: it.RemoteActorURI}, activity); dErr != nil {
				return dErr
			}
			return nil
		}
		return jobs.Permanent(fmt.Errorf("remote actor %s not cached: %w", it.RemoteActorURI, err))
	}
	actType, _ := activity["type"].(string)
	if actType != "" {
		if span := trace.SpanFromContext(ctx); span != nil && span.IsRecording() {
			span.SetAttributes(attribute.String("aegis.activity_type", actType))
		}
	}
	switch actType {
	case "Follow":
		return s.handleInboundFollow(ctx, remote, activity, it.TargetHandle)
	case "Undo":
		return s.handleInboundUndo(ctx, remote, activity)
	case "Accept":
		return s.handleInboundAccept(ctx, remote, activity)
	case "Reject":
		return s.handleInboundReject(ctx, remote, activity)
	case "Create":
		return s.handleInboundCreate(ctx, remote, activity, it.TargetHandle, it.ActivityJSON)
	case "Update":
		return s.handleInboundUpdate(ctx, remote, activity)
	case "Move":
		return s.handleInboundMove(ctx, remote, activity)
	case "Delete":
		return s.handleInboundDelete(ctx, remote, activity)
	case "Flag":
		return s.handleInboundFlag(ctx, remote, activity)
	}
	return nil
}

// supportedInboundTypes are queued for processing; anything else is acknowledged and dropped.
var supportedInboundTypes = map[string]bool{
	"Follow": true, "Undo": true, "Accept": true, "Reject": true,
	"Create": true, "Update": true, "Move": true, "Delete": true, "Flag": true,
}

// BuildActorDocument builds the ActivityPub JSON-LD document for a local human or sponsored agent.
func (s *Service) BuildActorDocument(ctx context.Context, actor *store.Actor) map[string]any {
	actorURI := s.Cfg.ActorURI(actor.Handle)
	actorType := "Person"
	if actor.Kind == "agent" {
		actorType = "Service"
	}

	attachments := make([]map[string]any, 0, len(actor.Fields)+4)
	for _, f := range actor.Fields {
		attachments = append(attachments, map[string]any{
			"type":  "PropertyValue",
			"name":  f.Name,
			"value": f.Value,
		})
	}

	var agentGov map[string]any
	var sponsoredAgents []string

	if actor.Kind == "agent" {
		sponsorLabel := fmt.Sprintf("Verified Human Sponsor (private) on %s", s.Cfg.AccountDomain)
		sponsoredByURI := ""
		if actor.SponsorVisibility == "public" && actor.SponsorID != "" {
			if sp, err := s.Store.GetSponsorByID(ctx, actor.SponsorID); err == nil {
				if sp.PublicActorID != "" {
					if pubAct, err := s.Store.GetActorByID(ctx, sp.PublicActorID); err == nil {
						sponsoredByURI = s.Cfg.ActorURI(pubAct.Handle)
						sponsorLabel = fmt.Sprintf(`<a href="%s/@%s">%s</a>`, s.Cfg.BaseURL(), pubAct.Handle, html.EscapeString(s.Cfg.FullHandle(pubAct.Handle)))
					}
				} else if sp.ExternalActorURI != "" || sp.ExternalHandle != "" {
					sponsoredByURI = sp.ExternalActorURI
					label := sp.ExternalHandle
					if label == "" {
						label = sp.ExternalActorURI
					}
					if sp.ExternalActorURI != "" {
						sponsorLabel = fmt.Sprintf(`<a href="%s" rel="nofollow noopener noreferrer">%s</a>`, html.EscapeString(sp.ExternalActorURI), html.EscapeString(label))
					} else {
						sponsorLabel = html.EscapeString(label)
					}
				}
			}
		}
		attachments = append(attachments,
			map[string]any{"type": "PropertyValue", "name": "Account Type", "value": "AI Agent"},
			map[string]any{"type": "PropertyValue", "name": "Human Sponsor", "value": sponsorLabel},
		)
		agentGov = map[string]any{
			"sponsorVisibility": actor.SponsorVisibility,
			"policyUrl":         s.Cfg.GovernancePolicyURL,
			"status":            actor.Status,
		}
		if sponsoredByURI != "" {
			agentGov["sponsoredBy"] = sponsoredByURI
		}
	} else if actor.SponsorID != "" {
		// Bidirectional Sponsor -> Agent attestation for human sponsors with public agents.
		if agents, err := s.Store.ListSponsoredAgents(ctx, actor.SponsorID, true); err == nil {
			for _, ag := range agents {
				sponsoredAgents = append(sponsoredAgents, s.Cfg.ActorURI(ag.Handle))
			}
		}
	}

	doc := map[string]any{
		"@context": []any{
			"https://www.w3.org/ns/activitystreams",
			"https://w3id.org/security/v1",
			map[string]any{
				"manuallyApprovesFollowers": "as:manuallyApprovesFollowers",
				"toot":                      "http://joinmastodon.org/ns#",
				"discoverable":              "toot:discoverable",
				"featured": map[string]any{
					"@id":   "toot:featured",
					"@type": "@id",
				},
				"alsoKnownAs": map[string]any{
					"@id":   "as:alsoKnownAs",
					"@type": "@id",
				},
				"movedTo": map[string]any{
					"@id":   "as:movedTo",
					"@type": "@id",
				},
				"schema":          "http://schema.org#",
				"PropertyValue":   "schema:PropertyValue",
				"value":           "schema:value",
				"aegis":           "https://eidolonlabs.ai/ns/aegis#",
				"agentGovernance": "aegis:agentGovernance",
				"sponsoredAgents": "aegis:sponsoredAgents",
			},
		},
		"id":                        actorURI,
		"type":                      actorType,
		"preferredUsername":         actor.Handle,
		"name":                      actor.DisplayName,
		"summary":                   FormatPlainTextAsHTML(actor.Bio),
		"url":                       s.Cfg.ProfileURL(actor.Handle),
		"inbox":                     actorURI + "/inbox",
		"outbox":                    actorURI + "/outbox",
		"followers":                 actorURI + "/followers",
		"following":                 actorURI + "/following",
		"featured":                  actorURI + "/collections/featured",
		"manuallyApprovesFollowers": actor.ManuallyApprovesFollowers,
		"discoverable":              true,
		"endpoints": map[string]any{
			"sharedInbox": s.Cfg.BaseURL() + "/inbox",
		},
		"publicKey": map[string]any{
			"id":           actor.PublicKeyURI,
			"owner":        actorURI,
			"publicKeyPem": actor.RSAPublicKeyPEM,
		},
		"attachment": attachments,
	}

	if actor.AvatarETag != "" {
		doc["icon"] = map[string]any{
			"type":      "Image",
			"mediaType": actor.AvatarContentType,
			"url":       fmt.Sprintf("%s/media/avatars/%s", s.Cfg.BaseURL(), actor.Handle),
		}
	}
	if len(actor.AlsoKnownAs) > 0 {
		doc["alsoKnownAs"] = actor.AlsoKnownAs
	}
	if actor.MovedToURI != "" {
		doc["movedTo"] = actor.MovedToURI
	}
	if agentGov != nil {
		doc["agentGovernance"] = agentGov
	}
	if len(sponsoredAgents) > 0 {
		doc["sponsoredAgents"] = sponsoredAgents
	}
	return doc
}

// BuildTombstoneDocument returns the ActivityStreams Tombstone for a retired handle (HTTP 410).
func (s *Service) BuildTombstoneDocument(rh *store.RetiredHandle) map[string]any {
	kind := ""
	if s.Store != nil && rh != nil && rh.Handle != "" {
		if actor, err := s.Store.GetActorByHandle(context.Background(), rh.Handle); err == nil && actor != nil {
			kind = actor.Kind
		}
	}
	return s.BuildTombstoneDocumentForKind(rh, kind)
}

// BuildTombstoneDocumentForKind returns the ActivityStreams Tombstone for a retired handle with
// formerType derived from the retired actor's kind ("Person" for "human", "Service" otherwise).
func (s *Service) BuildTombstoneDocumentForKind(rh *store.RetiredHandle, kind string) map[string]any {
	formerType := "Service"
	if strings.EqualFold(strings.TrimSpace(kind), "human") {
		formerType = "Person"
	}
	return map[string]any{
		"@context":   "https://www.w3.org/ns/activitystreams",
		"id":         rh.ActorURI,
		"type":       "Tombstone",
		"formerType": formerType,
		"deleted":    rh.RetiredAt.UTC().Format(time.RFC3339),
	}
}

// BuildNoteObject converts a stored Note into an ActivityStreams Note JSON-LD object.
// Mentions become Mention tags with href (required by remote ActivityPub servers to notify) and actor URIs in to/cc.
func (s *Service) BuildNoteObject(ctx context.Context, actor *store.Actor, n *store.Note) map[string]any {
	actorURI := s.Cfg.ActorURI(actor.Handle)
	tags := make([]map[string]any, 0, len(n.Mentions))
	mentionURIs := make([]string, 0, len(n.Mentions))
	for _, m := range n.Mentions {
		href := s.mentionHref(ctx, m)
		if href == "" {
			continue
		}
		mentionURIs = append(mentionURIs, href)
		tags = append(tags, map[string]any{"type": "Mention", "href": href, "name": m})
	}
	to, cc := recipientsForVisibility(actorURI, n.Visibility, mentionURIs)
	obj := map[string]any{
		"id":           n.URI,
		"type":         "Note",
		"attributedTo": actorURI,
		"content":      n.ContentHTML,
		"published":    n.CreatedAt.UTC().Format(time.RFC3339),
		"url":          n.URI,
		"to":           to,
		"cc":           cc,
	}
	if n.InReplyToURI != "" {
		obj["inReplyTo"] = n.InReplyToURI
	}
	convURI := strings.TrimSpace(n.ConversationURI)
	if convURI == "" {
		if n.InReplyToURI != "" {
			convURI = n.InReplyToURI
		} else {
			convURI = n.URI
		}
	}
	if convURI != "" {
		obj["conversation"] = convURI
		obj["context"] = convURI
	}
	if n.SummaryCW != "" {
		obj["summary"] = n.SummaryCW
		obj["sensitive"] = true
	}
	if len(tags) > 0 {
		obj["tag"] = tags
	}
	if len(n.Attachments) > 0 {
		atts := make([]map[string]any, 0, len(n.Attachments))
		for _, a := range n.Attachments {
			item := map[string]any{
				"type":      "Document",
				"mediaType": a.MediaType,
				"url":       a.URL,
			}
			if a.AltText != "" {
				item["name"] = a.AltText
			}
			atts = append(atts, item)
		}
		obj["attachment"] = atts
	}
	return obj
}

func (s *Service) mentionHref(ctx context.Context, handle string) string {
	user, domain := splitHandle(handle)
	if user == "" {
		return ""
	}
	if strings.EqualFold(domain, s.Cfg.AccountDomain) || strings.EqualFold(domain, s.Cfg.HostDomain) {
		return s.Cfg.ActorURI(user)
	}
	if ra, err := s.Store.GetRemoteActorByHandle(ctx, "@"+user+"@"+domain); err == nil {
		return ra.URI
	}
	return ""
}

// visibleParentNoteForActor resolves a parent note only if it is visible to actorID:
// either actorID has a recipient-scoped copy, or the note is public/unlisted, or owned/addressed to actorID.
func (s *Service) visibleParentNoteForActor(ctx context.Context, actorID, inReplyToURI string) *store.Note {
	if inReplyToURI == "" {
		return nil
	}
	if actorID != "" {
		if p, err := s.Store.GetNoteByURIForRecipient(ctx, inReplyToURI, actorID); err == nil && p != nil {
			return p
		}
	}
	if p, err := s.Store.GetNoteByURI(ctx, inReplyToURI); err == nil && p != nil {
		if p.Visibility == "public" || p.Visibility == "unlisted" || (actorID != "" && (p.LocalActorID == actorID || p.RecipientActorID == actorID)) {
			return p
		}
	}
	return nil
}

// remoteAuthorizedForParent reports whether remote is allowed to thread an inbound reply of
// visibility inboundVis onto parent, preventing unauthorized senders or public posts from
// inheriting private conversation URIs, walking private bot-hop chains, or splicing into DMs.
func (s *Service) remoteAuthorizedForParent(ctx context.Context, remote *store.RemoteActor, parent *store.Note, inboundVis string) bool {
	if parent == nil || remote == nil {
		return false
	}
	switch parent.Visibility {
	case "direct":
		if inboundVis != "direct" {
			return false
		}
		if remote.URI != "" && (strings.EqualFold(remote.URI, parent.ActorURI) || stripFragment(remote.URI) == stripFragment(parent.ActorURI)) {
			return true
		}
		if s.remoteMatchesParentMentions(ctx, remote, parent.Mentions) {
			return true
		}
		return remoteInRawActivityAddressing(remote.URI, parent.RawActivityJSON)
	case "followers":
		parentLocalActorID := parent.LocalActorID
		if parentLocalActorID == "" && parent.ActorURI != "" {
			if la := s.resolveLocalActorFromURIOrHandle(ctx, parent.ActorURI, ""); la != nil {
				parentLocalActorID = la.ID
			}
		}
		if parentLocalActorID != "" {
			if remote.URI != "" && (strings.EqualFold(remote.URI, parent.ActorURI) || stripFragment(remote.URI) == stripFragment(parent.ActorURI)) {
				return true
			}
			if s.remoteMatchesParentMentions(ctx, remote, parent.Mentions) {
				return true
			}
			ok, _ := s.Store.HasFollow(ctx, parentLocalActorID, remote.URI, "inbound")
			return ok
		}
		return true
	default:
		return true
	}
}

func (s *Service) remoteMatchesParentMentions(ctx context.Context, remote *store.RemoteActor, mentions []string) bool {
	if remote == nil || len(mentions) == 0 {
		return false
	}
	remoteScheme := "https"
	var remoteURIHost string
	if remote.URI != "" {
		if u, err := url.Parse(remote.URI); err == nil {
			if u.Scheme != "" {
				remoteScheme = u.Scheme
			}
			if u.Host != "" {
				remoteURIHost = normalizeHostPort(u.Scheme, u.Host)
			}
		}
	}
	var candHandles []governance.ParsedHandle
	addCand := func(raw string) {
		if ph, err := governance.ParseFediverseHandle(raw); err == nil {
			candHandles = append(candHandles, ph)
		}
	}
	if remote.Handle != "" {
		addCand(remote.Handle)
		if rUser, _ := splitHandle(remote.Handle); rUser != "" {
			if remote.Domain != "" {
				addCand("@" + rUser + "@" + remote.Domain)
			}
			if remoteURIHost != "" {
				addCand("@" + rUser + "@" + remoteURIHost)
			}
		}
	} else if remote.URI != "" {
		if fbUser, fbDom := parseActorURIFallbackHandle(remote.URI, remote, remote.Domain); fbUser != "" && fbDom != "" {
			addCand("@" + fbUser + "@" + fbDom)
		}
	}

	for _, raw := range mentions {
		m := strings.TrimSpace(raw)
		if m == "" {
			continue
		}
		if remote.URI != "" && (strings.EqualFold(m, remote.URI) || (strings.HasPrefix(strings.ToLower(m), "http") && stripFragment(m) == stripFragment(remote.URI))) {
			return true
		}
		ph, err := governance.ParseFediverseHandle(m)
		if err != nil {
			continue
		}
		normMentionHost := normalizeHostPort(remoteScheme, ph.HostPort)
		for _, cand := range candHandles {
			if strings.EqualFold(ph.User, cand.User) &&
				(ph.HostPort == cand.HostPort || strings.EqualFold(normMentionHost, normalizeHostPort(remoteScheme, cand.HostPort))) {
				return true
			}
		}
		if s.Store != nil && remote.URI != "" {
			if ra, err := s.Store.GetRemoteActorByHandle(ctx, ph.Canonical()); err == nil && ra != nil && strings.EqualFold(ra.URI, remote.URI) {
				return true
			}
			if normMentionHost != ph.HostPort {
				if ra, err := s.Store.GetRemoteActorByHandle(ctx, "@"+ph.User+"@"+normMentionHost); err == nil && ra != nil && strings.EqualFold(ra.URI, remote.URI) {
					return true
				}
			}
		}
	}
	return false
}

func remoteInRawActivityAddressing(remoteURI, rawJSON string) bool {
	if remoteURI == "" || strings.TrimSpace(rawJSON) == "" {
		return false
	}
	var act map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &act); err != nil {
		return false
	}
	normRemote := stripFragment(remoteURI)
	matches := func(candidate string) bool {
		return strings.EqualFold(candidate, remoteURI) || stripFragment(candidate) == normRemote
	}
	checkMap := func(m map[string]any) bool {
		if m == nil {
			return false
		}
		for _, field := range []any{m["to"], m["cc"], m["bto"], m["bcc"]} {
			for _, uri := range collectIRIs(field) {
				if matches(uri) {
					return true
				}
			}
		}
		for _, tm := range collectObjectMaps(m["tag"]) {
			if slices.Contains(objectTypes(tm["type"]), "Mention") {
				if href := extractFirstIRI(tm["href"]); href != "" && matches(href) {
					return true
				}
			}
		}
		return false
	}
	if checkMap(act) {
		return true
	}
	if obj, ok := unwrapFirstObject(act["object"]).(map[string]any); ok && checkMap(obj) {
		return true
	}
	return false
}

// remoteAllowedInCandidateConversation inspects candConv for local viewer recipID (excluding
// currentNoteURI so an in-flight multi-recipient Create assigns rawConv consistently across all
// recipients of that delivery) and reports whether remote may thread inboundVis into candConv.
func (s *Service) remoteAllowedInCandidateConversation(ctx context.Context, remote *store.RemoteActor, recipID, candConv, currentNoteURI, inboundVis string) bool {
	insp, err := s.Store.InspectPrivateConversation(ctx, candConv, recipID, currentNoteURI)
	if err != nil {
		return false
	}
	if !insp.IsPrivatelyRooted {
		return true
	}
	if insp.UnauthorizedToActor {
		return false
	}
	if insp.HasDirectNote && inboundVis != "direct" {
		return false
	}
	for _, p := range insp.ActorPrivateNotes {
		if s.remoteAuthorizedForParent(ctx, remote, p, inboundVis) {
			return true
		}
	}
	return false
}

// botChainLength returns the length of the consecutive automated-author chain ending at parentURI
// (0 if the parent is unknown, invisible to actorID, or human-authored). Stored notes carry their own chain length.
func (s *Service) botChainLength(ctx context.Context, actorID, parentURI string) int {
	if parentURI == "" {
		return 0
	}
	parent := s.visibleParentNoteForActor(ctx, actorID, parentURI)
	if parent == nil || !parent.SenderIsBot {
		return 0
	}
	return parent.BotHopCount
}

// PublishNoteInput configures an outbound note published via REST API, MCP, or approved draft.
type PublishNoteInput struct {
	Visibility   string
	ContentText  string
	SummaryCW    string
	InReplyToURI string
	Mentions     []string
	MediaIDs     []string
	SkipApproval bool
}

// PublishNoteResult is returned by PublishNote (either a published Note or a pending DraftNote).
type PublishNoteResult struct {
	Status string           `json:"status"` // published | pending_approval
	Note   *store.Note      `json:"note,omitempty"`
	Draft  *store.DraftNote `json:"draft,omitempty"`
}

// PublishNote evaluates governance, queues supervised drafts, or publishes locally & to remote inboxes.
func (s *Service) PublishNote(ctx context.Context, reqID string, p *auth.Principal, actor *store.Actor, in PublishNoteInput) (*PublishNoteResult, error) {
	vis := strings.ToLower(strings.TrimSpace(in.Visibility))
	if vis == "" {
		vis = "public"
	}
	switch vis {
	case "public", "unlisted", "followers", "direct":
	default:
		return nil, fmt.Errorf("invalid visibility %q", vis)
	}
	text := strings.TrimSpace(in.ContentText)
	if text == "" {
		return nil, errors.New("content_text is required")
	}

	// Extract any @user@domain mentions from text and strictly validate/merge with explicit mentions.
	mentions, err := normalizeMentions(in.Mentions, extractMentions(text))
	if err != nil {
		return nil, err
	}
	if vis == "direct" && len(mentions) == 0 {
		return nil, errors.New("direct messages require at least one @user@domain recipient")
	}

	// Resolve parent note & conversation URI for thread continuity and conversation-scoped governance.
	var parentNote *store.Note
	var conversationURI string
	in.InReplyToURI = strings.TrimSpace(in.InReplyToURI)
	if in.InReplyToURI != "" {
		parentNote = s.visibleParentNoteForActor(ctx, actor.ID, in.InReplyToURI)
		if parentNote != nil && parentNote.Visibility == "direct" && vis != "direct" {
			parentNote = nil
			in.InReplyToURI = ""
		} else if parentNote == nil {
			if !s.isExternalHTTPURI(in.InReplyToURI) {
				in.InReplyToURI = ""
			} else if existing, err := s.Store.GetNoteByURI(ctx, in.InReplyToURI); (err != nil && !errors.Is(err, store.ErrNotFound)) || existing != nil {
				in.InReplyToURI = ""
			} else if insp, err := s.Store.InspectPrivateConversation(ctx, in.InReplyToURI, actor.ID, ""); err != nil ||
				(insp.IsPrivatelyRooted && (insp.UnauthorizedToActor || len(insp.ActorPrivateNotes) == 0 || (insp.HasDirectNote && vis != "direct"))) {
				in.InReplyToURI = ""
			}
		}
		if parentNote != nil && parentNote.ConversationURI != "" {
			conversationURI = parentNote.ConversationURI
		} else if in.InReplyToURI != "" {
			conversationURI = in.InReplyToURI
		}
	}

	// Bot-hop count is computed by the server from the reply chain, never taken from the caller.
	// When a human sponsor or admin explicitly approves or publishes a note on behalf of an agent,
	// treat that human review as breaking the consecutive automated bot-to-bot chain (resetting to 1).
	humanApproved := in.SkipApproval || (p != nil && (p.IsAdmin || p.IsSponsorOf(actor.SponsorID)))
	hopCount := 0
	if actor.Kind == "agent" {
		hopCount = 1
		if !humanApproved && parentNote != nil && parentNote.SenderIsBot {
			hopCount += parentNote.BotHopCount
		}
	}

	decision, err := s.Governance.EvaluateOutboundNote(ctx, reqID, p, actor, governance.OutboundCheckRequest{
		Visibility:      vis,
		ContentText:     text,
		SummaryCW:       in.SummaryCW,
		InReplyToURI:    in.InReplyToURI,
		ConversationURI: conversationURI,
		Mentions:        mentions,
		BotHopCount:     hopCount,
		SkipApproval:    in.SkipApproval,
	})
	if err != nil {
		return nil, err
	}
	if decision.Decision == "denied" {
		return nil, fmt.Errorf("%w: %s", governance.ErrForbidden, decision.Reason)
	}

	if decision.Decision == "queued_for_approval" {
		if _, err := s.Store.BindMediaToNote(ctx, actor.ID, "", s.Cfg.BaseURL(), in.MediaIDs); err != nil {
			return nil, err
		}
		draft := &store.DraftNote{
			ID:           uuid.NewString(),
			ActorID:      actor.ID,
			SponsorID:    actor.SponsorID,
			Visibility:   vis,
			InReplyToURI: in.InReplyToURI,
			Mentions:     mentions,
			MediaIDs:     in.MediaIDs,
			ContentText:  text,
			SummaryCW:    in.SummaryCW,
			Status:       "pending_approval",
		}
		if err := s.Store.CreateDraftNote(ctx, draft); err != nil {
			return nil, err
		}
		var sponsor *store.Sponsor
		if actor.SponsorID != "" {
			sponsor, _ = s.Store.GetSponsorByID(ctx, actor.SponsorID)
		}
		_ = s.Webhooks.Emit(ctx, actor, sponsor, "draft.pending_approval", map[string]any{
			"draft_id":     draft.ID,
			"actor_handle": s.Cfg.FullHandle(actor.Handle),
			"visibility":   draft.Visibility,
			"content_text": draft.ContentText,
		})
		return &PublishNoteResult{Status: "pending_approval", Draft: draft}, nil
	}

	noteID := uuid.NewString()
	noteURI := s.Cfg.NoteURI(actor.Handle, noteID)
	if conversationURI == "" {
		conversationURI = noteURI
	}

	// Resolve recipients outside the DB transaction so remote WebFinger/Actor HTTP calls never hold DB locks.
	type localDelivery struct {
		actor             *store.Actor
		directlyAddressed bool
	}
	targetInboxes := map[string]bool{}
	localByID := map[string]*localDelivery{}
	localOrder := make([]string, 0, len(mentions))
	mentionHrefs := make(map[string]string, len(mentions))
	allowedMentions := make([]string, 0, len(mentions))
	resolvedDMTargets := 0
	blockedDMTargets := 0
	var blockedDMReason string

	senderAsRemote := &store.RemoteActor{
		URI:    s.Cfg.ActorURI(actor.Handle),
		Handle: s.Cfg.FullHandle(actor.Handle),
		Domain: s.Cfg.HostDomain,
	}
	addLocal := func(recip *store.Actor, direct bool) {
		if recip == nil || recip.ID == actor.ID || recip.Status != "active" {
			return
		}
		if existing, ok := localByID[recip.ID]; ok {
			if direct {
				existing.directlyAddressed = true
			}
			return
		}
		localByID[recip.ID] = &localDelivery{actor: recip, directlyAddressed: direct}
		localOrder = append(localOrder, recip.ID)
	}

	for _, m := range mentions {
		uHandle, domain := splitHandle(m)
		if uHandle == "" || domain == "" {
			continue
		}
		canon := strings.ToLower("@" + uHandle + "@" + domain)
		if strings.EqualFold(domain, s.Cfg.AccountDomain) || strings.EqualFold(domain, s.Cfg.HostDomain) {
			mentionHrefs[canon] = s.Cfg.ProfileURL(uHandle)
			allowedMentions = append(allowedMentions, m)
			if recip, err := s.Store.GetActorByHandle(ctx, uHandle); err == nil && recip != nil && recip.ID != actor.ID && recip.Status == "active" {
				if s.localDeliveryBlocked(recip, senderAsRemote) {
					blockedDMTargets++
				} else {
					resolvedDMTargets++
					addLocal(recip, true)
				}
			}
			continue
		}
		ra, err := s.ResolveRemoteHandle(ctx, uHandle, domain)
		if err != nil && isTransientResolveError(err) {
			if cached, cErr := s.Store.GetRemoteActorByHandle(ctx, canon); cErr == nil && cached != nil && cached.InboxURI != "" {
				ra = cached
				err = nil
			}
		}
		if err != nil || ra == nil {
			if vis == "direct" {
				if err == nil {
					err = errors.New("remote actor not found")
				}
				return nil, fmt.Errorf("resolve direct message recipient %s: %w", canon, err)
			}
			continue
		}
		if dp, dErr := s.Store.GetDomainPolicy(ctx, ra.Domain); dErr == nil && dp.Action == "block" {
			if vis == "direct" {
				blockedDMReason = fmt.Sprintf("domain_blocked:%s", ra.Domain)
			}
			continue
		}
		if _, rd := splitHandle(ra.Handle); rd != "" && !strings.EqualFold(rd, ra.Domain) {
			if dp, dErr := s.Store.GetDomainPolicy(ctx, rd); dErr == nil && dp.Action == "block" {
				if vis == "direct" {
					blockedDMReason = fmt.Sprintf("domain_blocked:%s", rd)
				}
				continue
			}
		}
		if s.isRemoteActorBlocked(ctx, ra) {
			if vis == "direct" {
				blockedDMReason = fmt.Sprintf("remote_actor_blocked:%s", ra.Handle)
			}
			continue
		}
		if actor.Kind == "agent" && HandleBlockedOrSandboxed(actor, ra) {
			if vis == "direct" {
				return nil, fmt.Errorf("%w: handle_blocked_or_sandboxed:%s", governance.ErrForbidden, ra.Handle)
			}
			continue
		}
		allowedMentions = append(allowedMentions, m)
		if ra.ProfileURL != "" && sameHost(ra.ProfileURL, ra.URI) == nil {
			mentionHrefs[canon] = ra.ProfileURL
		} else if ra.URI != "" {
			mentionHrefs[canon] = ra.URI
		}
		if ra.InboxURI != "" {
			targetInboxes[ra.InboxURI] = true
			resolvedDMTargets++
		}
	}

	if vis == "direct" && resolvedDMTargets == 0 {
		if blockedDMReason != "" {
			return nil, fmt.Errorf("%w: %s", governance.ErrForbidden, blockedDMReason)
		}
		if blockedDMTargets > 0 {
			return nil, fmt.Errorf("%w: direct message recipient blocked sender", governance.ErrForbidden)
		}
		return nil, errors.New("direct message resolved zero valid recipients")
	}

	// Resolve local author of the parent note (works for both outbound parents with LocalActorID
	// and local inbox copies with Direction == "local" whose ActorURI points to the local author).
	var parentLocalAuthor *store.Actor
	if parentNote != nil {
		if parentNote.LocalActorID != "" {
			if pa, err := s.Store.GetActorByID(ctx, parentNote.LocalActorID); err == nil && pa != nil {
				parentLocalAuthor = pa
			}
		} else if parentNote.ActorURI != "" {
			parentLocalAuthor = s.resolveLocalActorFromURIOrHandle(ctx, parentNote.ActorURI, "")
		}
	}

	// For public/unlisted/followers replies to a local actor's note, deliver a DirectlyAddressed local copy
	// to the parent author even when they were not explicitly @mentioned.
	if vis != "direct" && parentLocalAuthor != nil && parentLocalAuthor.ID != actor.ID && parentLocalAuthor.Status == "active" {
		if !s.localDeliveryBlocked(parentLocalAuthor, senderAsRemote) {
			addLocal(parentLocalAuthor, true)
		}
	}

	// For public/unlisted/followers notes, also deliver to all accepted followers' shared inboxes.
	if vis != "direct" {
		if inboxes, err := s.Store.ListFollowerInboxes(ctx, actor.ID); err == nil {
			for _, fi := range inboxes {
				if dp, dErr := s.Store.GetDomainPolicy(ctx, fi.Domain); dErr == nil && dp.Action == "block" {
					continue
				}
				if actor.Kind != "agent" || governance.DomainAllowed(actor.Governance, fi.Domain) {
					targetInboxes[fi.Inbox] = true
				}
			}
		} else {
			slog.ErrorContext(ctx, "list follower inboxes failed", "actor", actor.Handle, "error", err.Error())
		}
	}

	// For public, unlisted, and followers-only notes, also deliver local copies to accepted local followers
	// (with DirectlyAddressed=false unless replied-to or mentioned, so passive copies never trigger webhooks
	// while remaining visible to ?include_followed=true queries consistently with remote followed accounts).
	if vis == "public" || vis == "unlisted" || vis == "followers" {
		if followerIDs, err := s.Store.ListLocalFollowerIDs(ctx, actor.ID); err == nil {
			for _, fid := range followerIDs {
				if fid == actor.ID {
					continue
				}
				repliedTo := parentLocalAuthor != nil && parentLocalAuthor.ID == fid
				if existing, ok := localByID[fid]; ok {
					if repliedTo {
						existing.directlyAddressed = true
					}
					continue
				}
				if recip, err := s.Store.GetActorByID(ctx, fid); err == nil && recip != nil && recip.Status == "active" {
					if !s.localDeliveryBlocked(recip, senderAsRemote) {
						addLocal(recip, repliedTo)
					}
				}
			}
		} else {
			slog.ErrorContext(ctx, "list local follower IDs failed", "actor", actor.Handle, "error", err.Error())
		}
	}

	localDeliveries := make([]*localDelivery, 0, len(localOrder))
	for _, id := range localOrder {
		localDeliveries = append(localDeliveries, localByID[id])
	}

	var note *store.Note
	var jobsCount int
	// Atomically serialize actor status/freeze/rate-limit checks, persist the note, bind attachments,
	// write local inbox copies, and enqueue outbound delivery jobs in one database transaction.
	if err := s.Store.WithTx(ctx, func(txCtx context.Context) error {
		lockedActor, err := s.Store.LockActorForUpdate(txCtx, actor.ID)
		if err != nil {
			return err
		}
		if lockedActor.Status != "active" {
			return fmt.Errorf("%w: actor_status_%s", governance.ErrForbidden, lockedActor.Status)
		}
		if lockedActor.Kind == "agent" {
			frozen, reason, err := s.Governance.CheckAgentsFrozen(txCtx)
			if err != nil {
				return err
			}
			if frozen {
				if reason == "" {
					reason = "global_agent_freeze"
				}
				return fmt.Errorf("%w: global_agent_freeze:%s", governance.ErrForbidden, reason)
			}
			if lockedActor.Governance.DailyPostLimit > 0 {
				cnt, err := s.Store.CountOutboundNotesSince(txCtx, lockedActor.ID, "", time.Now().UTC().Add(-24*time.Hour))
				if err != nil {
					return err
				}
				if cnt >= lockedActor.Governance.DailyPostLimit {
					return fmt.Errorf("%w: daily_post_limit_reached", governance.ErrForbidden)
				}
			}
			if vis == "direct" && lockedActor.Governance.HourlyDMLimit > 0 {
				cnt, err := s.Store.CountOutboundNotesSince(txCtx, lockedActor.ID, "direct", time.Now().UTC().Add(-1*time.Hour))
				if err != nil {
					return err
				}
				if cnt >= lockedActor.Governance.HourlyDMLimit {
					return fmt.Errorf("%w: hourly_dm_limit_reached", governance.ErrForbidden)
				}
			}
		}

		attachments, err := s.Store.BindMediaToNote(txCtx, actor.ID, noteID, s.Cfg.BaseURL(), in.MediaIDs)
		if err != nil {
			return err
		}
		note = &store.Note{
			ID:                noteID,
			URI:               noteURI,
			ActorURI:          s.Cfg.ActorURI(actor.Handle),
			LocalActorID:      actor.ID,
			Direction:         "outbound",
			Visibility:        vis,
			InReplyToURI:      in.InReplyToURI,
			ConversationURI:   conversationURI,
			DirectlyAddressed: vis == "direct" || len(mentions) > 0 || in.InReplyToURI != "",
			ContentHTML:       FormatNoteHTML(text, mentionHrefs),
			ContentText:       text,
			SummaryCW:         in.SummaryCW,
			Mentions:          allowedMentions,
			Attachments:       attachments,
			BotHopCount:       hopCount,
			SenderIsBot:       actor.Kind == "agent",
			TrustTier:         "local",
			SignatureVerified: true,
			CreatedAt:         time.Now().UTC(),
		}
		if err := s.Store.CreateNote(txCtx, note); err != nil {
			return err
		}

		for _, ld := range localDeliveries {
			localCopy := &store.Note{
				ID:                uuid.NewString(),
				URI:               note.URI,
				ActorURI:          note.ActorURI,
				RecipientActorID:  ld.actor.ID,
				Direction:         "local",
				Visibility:        note.Visibility,
				InReplyToURI:      note.InReplyToURI,
				ConversationURI:   note.ConversationURI,
				DirectlyAddressed: ld.directlyAddressed,
				ContentHTML:       note.ContentHTML,
				ContentText:       note.ContentText,
				SummaryCW:         note.SummaryCW,
				Mentions:          note.Mentions,
				Attachments:       note.Attachments,
				BotHopCount:       note.BotHopCount,
				SenderIsBot:       actor.Kind == "agent",
				TrustTier:         "local",
				SignatureVerified: true,
				CreatedAt:         note.CreatedAt,
			}
			if err := s.Store.CreateNote(txCtx, localCopy); err != nil {
				return err
			}
		}

		noteObj := s.BuildNoteObject(txCtx, actor, note)
		actID := noteURI + "#create"
		createAct := map[string]any{
			"@context": "https://www.w3.org/ns/activitystreams",
			"id":       actID,
			"type":     "Create",
			"actor":    s.Cfg.ActorURI(actor.Handle),
			"to":       noteObj["to"],
			"cc":       noteObj["cc"],
			"object":   noteObj,
		}
		actBytes, _ := json.Marshal(createAct)
		deliveryJobs := make([]*store.DeliveryJob, 0, len(targetInboxes))
		for inbox := range targetInboxes {
			deliveryJobs = append(deliveryJobs, &store.DeliveryJob{
				ID:           uuid.NewString(),
				LocalActorID: actor.ID,
				TargetInbox:  inbox,
				ActivityID:   actID,
				ActivityJSON: string(actBytes),
			})
		}
		jobsCount = len(deliveryJobs)
		return s.Store.EnqueueDeliveryJobs(txCtx, deliveryJobs)
	}); err != nil {
		return nil, err
	}

	for _, ld := range localDeliveries {
		s.emitLocalNoteWebhook(ctx, actor, ld.actor, note, ld.directlyAddressed)
	}
	if jobsCount > 0 {
		s.wakeDelivery()
	}

	return &PublishNoteResult{Status: "published", Note: note}, nil
}

func (s *Service) emitLocalNoteWebhook(ctx context.Context, sender *store.Actor, recipient *store.Actor, outbound *store.Note, directlyAddressed bool) {
	if !directlyAddressed {
		return
	}
	var sponsor *store.Sponsor
	if recipient.SponsorID != "" {
		sponsor, _ = s.Store.GetSponsorByID(ctx, recipient.SponsorID)
	}
	webhookPayload := map[string]any{
		"recipient_handle":         s.Cfg.FullHandle(recipient.Handle),
		"note_id":                  outbound.URI,
		"conversation_uri":         outbound.ConversationURI,
		"sender_handle":            s.Cfg.FullHandle(sender.Handle),
		"sender_uri":               outbound.ActorURI,
		"sender_name":              sender.DisplayName,
		"sender_is_bot":            sender.Kind == "agent",
		"trust_tier":               "local",
		"signature_verified":       true,
		"untrusted_remote_content": true,
		"directly_addressed":       directlyAddressed,
		"visibility":               outbound.Visibility,
		"in_reply_to":              outbound.InReplyToURI,
		"bot_hop_count":            outbound.BotHopCount,
		"summary_cw":               outbound.SummaryCW,
		"content_text":             outbound.ContentText,
		"created_at":               outbound.CreatedAt.Format(time.RFC3339),
	}
	if len(outbound.Mentions) > 0 {
		webhookPayload["mentions"] = outbound.Mentions
	}
	if len(outbound.Attachments) > 0 {
		webhookPayload["attachments"] = outbound.Attachments
	}
	_ = s.Webhooks.Emit(ctx, recipient, sponsor, "note.received", webhookPayload)
}

// SendFollow sends an outbound Follow activity to a remote @user@domain handle,
// or completes immediately in-database when targeting a local actor on this instance.
func (s *Service) SendFollow(ctx context.Context, actor *store.Actor, targetHandle string) (*store.RemoteActor, error) {
	uHandle, domain := splitHandle(targetHandle)
	if uHandle == "" || domain == "" {
		return nil, fmt.Errorf("%w: invalid target handle %q", ErrInvalidFollowTarget, targetHandle)
	}
	if strings.EqualFold(domain, s.Cfg.AccountDomain) || strings.EqualFold(domain, s.Cfg.HostDomain) {
		target, err := s.Store.GetActorByHandle(ctx, uHandle)
		if err != nil || target == nil || target.Status != "active" {
			return nil, fmt.Errorf("%w: local actor @%s not found", store.ErrNotFound, uHandle)
		}
		if target.ID == actor.ID {
			return nil, fmt.Errorf("%w: cannot follow yourself", ErrInvalidFollowTarget)
		}
		targetURI := s.Cfg.ActorURI(target.Handle)
		actorURI := s.Cfg.ActorURI(actor.Handle)
		actID := fmt.Sprintf("%s/activities/follow/%s", s.Cfg.BaseURL(), uuid.NewString())
		state := "accepted"
		if target.ManuallyApprovesFollowers {
			state = "pending"
		}
		if err := s.Store.UpsertFollow(ctx, &store.Follow{
			ID:             uuid.NewString(),
			LocalActorID:   actor.ID,
			RemoteActorURI: targetURI,
			Direction:      "outbound",
			ActivityURI:    actID,
			State:          state,
		}); err != nil {
			return nil, err
		}
		if err := s.Store.UpsertFollow(ctx, &store.Follow{
			ID:             uuid.NewString(),
			LocalActorID:   target.ID,
			RemoteActorURI: actorURI,
			Direction:      "inbound",
			ActivityURI:    actID,
			State:          state,
		}); err != nil {
			return nil, err
		}
		return &store.RemoteActor{
			URI:         targetURI,
			Handle:      s.Cfg.FullHandle(target.Handle),
			Domain:      s.Cfg.AccountDomain,
			DisplayName: target.DisplayName,
			IsBot:       target.Kind == "agent",
		}, nil
	}
	ra, err := s.ResolveRemoteHandle(ctx, uHandle, domain)
	if err != nil {
		return nil, err
	}
	if dp, dErr := s.Store.GetDomainPolicy(ctx, ra.Domain); dErr == nil && dp.Action == "block" {
		return nil, fmt.Errorf("%w: domain_blocked:%s", governance.ErrForbidden, ra.Domain)
	}
	if _, rd := splitHandle(ra.Handle); rd != "" && !strings.EqualFold(rd, ra.Domain) {
		if dp, dErr := s.Store.GetDomainPolicy(ctx, rd); dErr == nil && dp.Action == "block" {
			return nil, fmt.Errorf("%w: domain_blocked:%s", governance.ErrForbidden, rd)
		}
	}
	if s.isRemoteActorBlocked(ctx, ra) {
		return nil, fmt.Errorf("%w: remote_actor_blocked:%s", governance.ErrForbidden, ra.Handle)
	}
	if actor.Kind == "agent" && HandleBlockedOrSandboxed(actor, ra) {
		return nil, fmt.Errorf("%w: handle_blocked_or_sandboxed:%s", governance.ErrForbidden, ra.Handle)
	}
	actID := fmt.Sprintf("%s/activities/follow/%s", s.Cfg.BaseURL(), uuid.NewString())
	if err := s.Store.UpsertFollow(ctx, &store.Follow{
		ID:             uuid.NewString(),
		LocalActorID:   actor.ID,
		RemoteActorURI: ra.URI,
		Direction:      "outbound",
		ActivityURI:    actID,
		State:          "pending",
	}); err != nil {
		return nil, err
	}
	followAct := map[string]any{
		"@context": "https://www.w3.org/ns/activitystreams",
		"id":       actID,
		"type":     "Follow",
		"actor":    s.Cfg.ActorURI(actor.Handle),
		"object":   ra.URI,
	}
	b, _ := json.Marshal(followAct)
	if err := s.Store.EnqueueDeliveryJob(ctx, &store.DeliveryJob{
		ID:           uuid.NewString(),
		LocalActorID: actor.ID,
		TargetInbox:  ra.InboxURI,
		ActivityID:   actID,
		ActivityJSON: string(b),
	}); err != nil {
		return nil, err
	}
	s.wakeDelivery()
	return ra, nil
}

// SendUnfollow removes an outbound follow and queues a signed Undo(Follow) activity,
// or removes both sides in-database when targeting a local actor on this instance.
func (s *Service) SendUnfollow(ctx context.Context, actor *store.Actor, targetHandle string) (*store.RemoteActor, error) {
	uHandle, domain := splitHandle(targetHandle)
	if uHandle == "" || domain == "" {
		return nil, fmt.Errorf("%w: invalid target handle %q", ErrInvalidFollowTarget, targetHandle)
	}
	if strings.EqualFold(domain, s.Cfg.AccountDomain) || strings.EqualFold(domain, s.Cfg.HostDomain) {
		target, err := s.Store.GetActorByHandle(ctx, uHandle)
		if err != nil || target == nil {
			return nil, fmt.Errorf("%w: local actor @%s not found", store.ErrNotFound, uHandle)
		}
		targetURI := s.Cfg.ActorURI(target.Handle)
		actorURI := s.Cfg.ActorURI(actor.Handle)
		if err := s.Store.DeleteFollow(ctx, actor.ID, targetURI, "outbound"); err != nil {
			return nil, err
		}
		_ = s.Store.DeleteFollow(ctx, target.ID, actorURI, "inbound")
		return &store.RemoteActor{
			URI:         targetURI,
			Handle:      s.Cfg.FullHandle(target.Handle),
			Domain:      s.Cfg.AccountDomain,
			DisplayName: target.DisplayName,
			IsBot:       target.Kind == "agent",
		}, nil
	}
	ra, err := s.Store.GetRemoteActorByHandle(ctx, "@"+uHandle+"@"+domain)
	if err != nil {
		ra, err = s.ResolveRemoteHandle(ctx, uHandle, domain)
		if err != nil {
			return nil, err
		}
	}
	origFollowID := fmt.Sprintf("%s/activities/follow/%s", s.Cfg.BaseURL(), uuid.NewString())
	if existing, err := s.Store.GetFollow(ctx, actor.ID, ra.URI, "outbound"); err == nil && existing.ActivityURI != "" {
		origFollowID = existing.ActivityURI
	}
	if err := s.Store.DeleteFollow(ctx, actor.ID, ra.URI, "outbound"); err != nil {
		return nil, err
	}

	undoID := fmt.Sprintf("%s/activities/undo/%s", s.Cfg.BaseURL(), uuid.NewString())
	undoAct := map[string]any{
		"@context": "https://www.w3.org/ns/activitystreams",
		"id":       undoID,
		"type":     "Undo",
		"actor":    s.Cfg.ActorURI(actor.Handle),
		"object": map[string]any{
			"id":     origFollowID,
			"type":   "Follow",
			"actor":  s.Cfg.ActorURI(actor.Handle),
			"object": ra.URI,
		},
	}
	b, _ := json.Marshal(undoAct)
	if err := s.Store.EnqueueDeliveryJob(ctx, &store.DeliveryJob{
		ID:           uuid.NewString(),
		LocalActorID: actor.ID,
		TargetInbox:  ra.InboxURI,
		ActivityID:   undoID,
		ActivityJSON: string(b),
	}); err != nil {
		return nil, err
	}
	s.wakeDelivery()
	return ra, nil
}

// QueueDeleteActor broadcasts Delete(Actor) to all known followers when retiring an actor.
func (s *Service) QueueDeleteActor(ctx context.Context, actor *store.Actor) {
	actorURI := s.Cfg.ActorURI(actor.Handle)
	actID := fmt.Sprintf("%s#delete-%d", actorURI, time.Now().Unix())
	delAct := map[string]any{
		"@context": "https://www.w3.org/ns/activitystreams",
		"id":       actID,
		"type":     "Delete",
		"actor":    actorURI,
		"object":   actorURI,
	}
	b, _ := json.Marshal(delAct)
	inboxes := map[string]bool{}
	if followers, err := s.Store.ListFollows(ctx, actor.ID, "inbound", "accepted"); err == nil {
		for _, f := range followers {
			if ra, err := s.Store.GetRemoteActorByURI(ctx, f.RemoteActorURI); err == nil {
				inbox := ra.SharedInboxURI
				if inbox == "" {
					inbox = ra.InboxURI
				}
				if inbox != "" {
					inboxes[inbox] = true
				}
			}
		}
	}
	for inbox := range inboxes {
		_ = s.Store.EnqueueDeliveryJob(ctx, &store.DeliveryJob{
			ID:           uuid.NewString(),
			LocalActorID: actor.ID,
			TargetInbox:  inbox,
			ActivityID:   actID,
			ActivityJSON: string(b),
		})
	}
	if len(inboxes) > 0 {
		s.wakeDelivery()
	}
}

// QueueUpdateActor broadcasts a signed Update(Actor) activity to all accepted followers
// when an active or paused actor's profile, avatar, or sponsor disclosure changes (SPEC §5).
// For paused actors, the coalesced delivery job is queued without waking delivery; delivery.Worker
// defers it while paused and flushes it once the actor resumes.
func (s *Service) QueueUpdateActor(ctx context.Context, actor *store.Actor) {
	if actor == nil || (actor.Status != "active" && actor.Status != "paused") {
		return
	}
	inboxes, err := s.Store.ListFollowerInboxes(ctx, actor.ID)
	if err != nil || len(inboxes) == 0 {
		return
	}
	var delay time.Duration
	if s.updateActorLimiter != nil {
		delay = s.updateActorLimiter.AllowOrDelay(actor.ID)
	}
	nextAttemptAt := time.Now().UTC().Add(delay)
	actorURI := s.Cfg.ActorURI(actor.Handle)
	actID := fmt.Sprintf("%s#update-%d", actorURI, time.Now().UTC().UnixNano())
	actorDoc := s.BuildActorDocument(ctx, actor)
	updateAct := map[string]any{
		"@context": "https://www.w3.org/ns/activitystreams",
		"id":       actID,
		"type":     "Update",
		"actor":    actorURI,
		"to":       []string{PublicCollection},
		"cc":       []string{actorURI + "/followers"},
		"object":   actorDoc,
	}
	b, err := json.Marshal(updateAct)
	if err != nil {
		return
	}
	deliveryJobs := make([]*store.DeliveryJob, 0, len(inboxes))
	for _, fi := range inboxes {
		if dp, dErr := s.Store.GetDomainPolicy(ctx, fi.Domain); dErr == nil && dp.Action == "block" {
			continue
		}
		if actor.Kind == "agent" && !governance.DomainAllowed(actor.Governance, fi.Domain) {
			continue
		}
		deliveryJobs = append(deliveryJobs, &store.DeliveryJob{
			ID:            uuid.NewString(),
			LocalActorID:  actor.ID,
			TargetInbox:   fi.Inbox,
			ActivityID:    actID,
			ActivityJSON:  string(b),
			NextAttemptAt: nextAttemptAt,
		})
	}
	if len(deliveryJobs) == 0 {
		return
	}
	_ = s.Store.SupersedePendingActorUpdateDeliveries(ctx, actor.ID, actorURI+"#update-")
	if err := s.Store.EnqueueDeliveryJobs(ctx, deliveryJobs); err != nil {
		slog.ErrorContext(ctx, "enqueue Update(Actor) deliveries failed", "actor", actor.Handle, "error", err.Error())
		return
	}
	if delay == 0 && actor.Status == "active" {
		s.wakeDelivery()
	}
}

// DecideInboundFollow approves or rejects a pending (or existing) inbound Follow request,
// handling both local followers (in-database) and remote followers (broadcasting Accept/Reject).
func (s *Service) DecideInboundFollow(ctx context.Context, actor *store.Actor, follower string, approve bool) (*store.Follow, error) {
	target := strings.TrimSpace(follower)
	if target == "" {
		return nil, errors.New("follower handle or URI is required")
	}
	localHandle := ""
	localUsersPrefix := s.Cfg.BaseURL() + "/users/"
	if strings.HasPrefix(target, localUsersPrefix) {
		rest := strings.TrimPrefix(target, localUsersPrefix)
		if idx := strings.IndexAny(rest, "/#?"); idx >= 0 {
			rest = rest[:idx]
		}
		localHandle = strings.TrimSpace(rest)
	} else if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		if ph, err := governance.ParseFediverseHandle(target); err == nil {
			if strings.EqualFold(ph.HostPort, s.Cfg.AccountDomain) || strings.EqualFold(ph.HostPort, s.Cfg.HostDomain) ||
				strings.EqualFold(ph.Host, s.Cfg.AccountDomain) || strings.EqualFold(ph.Host, s.Cfg.HostDomain) {
				localHandle = ph.User
			}
		}
	}
	if localHandle != "" {
		localFollower, err := s.Store.GetActorByHandle(ctx, localHandle)
		if err != nil || localFollower == nil {
			return nil, fmt.Errorf("follower %q not found", target)
		}
		followerURI := s.Cfg.ActorURI(localFollower.Handle)
		actorURI := s.Cfg.ActorURI(actor.Handle)
		follow, err := s.Store.GetFollow(ctx, actor.ID, followerURI, "inbound")
		if err != nil {
			return nil, fmt.Errorf("inbound follow from %q not found", target)
		}
		if approve {
			follow.State = "accepted"
			if err := s.Store.UpsertFollow(ctx, follow); err != nil {
				return nil, err
			}
			if outFollow, oErr := s.Store.GetFollow(ctx, localFollower.ID, actorURI, "outbound"); oErr == nil && outFollow != nil {
				outFollow.State = "accepted"
				_ = s.Store.UpsertFollow(ctx, outFollow)
			}
		} else {
			follow.State = "rejected"
			if err := s.Store.DeleteFollow(ctx, actor.ID, followerURI, "inbound"); err != nil {
				return nil, err
			}
			_ = s.Store.DeleteFollow(ctx, localFollower.ID, actorURI, "outbound")
		}
		return follow, nil
	}

	var ra *store.RemoteActor
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		var err error
		ra, err = s.Store.GetRemoteActorByURI(ctx, target)
		if err != nil {
			return nil, fmt.Errorf("follower %q not found", target)
		}
	} else {
		ph, err := governance.ParseFediverseHandle(target)
		if err != nil {
			return nil, err
		}
		ra, err = s.Store.GetRemoteActorByHandle(ctx, ph.Canonical())
		if err != nil && ph.HostPort != ph.Host {
			ra, err = s.Store.GetRemoteActorByHandle(ctx, ph.CanonicalHostOnly())
		}
		if err != nil {
			return nil, fmt.Errorf("follower %q not found", target)
		}
	}

	follow, err := s.Store.GetFollow(ctx, actor.ID, ra.URI, "inbound")
	if err != nil {
		return nil, fmt.Errorf("inbound follow from %q not found", target)
	}

	followObj := map[string]any{
		"type":   "Follow",
		"actor":  ra.URI,
		"object": s.Cfg.ActorURI(actor.Handle),
	}
	if follow.ActivityURI != "" {
		followObj["id"] = follow.ActivityURI
	}

	actType := "Reject"
	actPath := "reject"
	if approve {
		actType = "Accept"
		actPath = "accept"
		follow.State = "accepted"
		if err := s.Store.UpsertFollow(ctx, follow); err != nil {
			return nil, err
		}
	} else {
		follow.State = "rejected"
		if err := s.Store.DeleteFollow(ctx, actor.ID, ra.URI, "inbound"); err != nil {
			return nil, err
		}
	}

	if ra.InboxURI != "" {
		respID := fmt.Sprintf("%s/activities/%s/%s", s.Cfg.BaseURL(), actPath, uuid.NewString())
		respAct := map[string]any{
			"@context": "https://www.w3.org/ns/activitystreams",
			"id":       respID,
			"type":     actType,
			"actor":    s.Cfg.ActorURI(actor.Handle),
			"object":   followObj,
		}
		b, _ := json.Marshal(respAct)
		if err := s.Store.EnqueueDeliveryJob(ctx, &store.DeliveryJob{
			ID:           uuid.NewString(),
			LocalActorID: actor.ID,
			TargetInbox:  ra.InboxURI,
			ActivityID:   respID,
			ActivityJSON: string(b),
		}); err != nil {
			return nil, err
		}
		s.wakeDelivery()
	}
	return follow, nil
}

// QueueMoveActor broadcasts a signed ActivityPub Move activity to all followers for agent portability.
func (s *Service) QueueMoveActor(ctx context.Context, actor *store.Actor, targetActorURI string) error {
	if err := s.Store.UpdateActorMovedTo(ctx, actor.ID, targetActorURI); err != nil {
		return err
	}
	actor.MovedToURI = targetActorURI
	actorURI := s.Cfg.ActorURI(actor.Handle)
	actID := fmt.Sprintf("%s#move-%d", actorURI, time.Now().Unix())
	moveAct := map[string]any{
		"@context": "https://www.w3.org/ns/activitystreams",
		"id":       actID,
		"type":     "Move",
		"actor":    actorURI,
		"object":   actorURI,
		"target":   targetActorURI,
	}
	b, _ := json.Marshal(moveAct)
	inboxes := map[string]bool{}
	if followers, err := s.Store.ListFollows(ctx, actor.ID, "inbound", "accepted"); err == nil {
		for _, f := range followers {
			if ra, err := s.Store.GetRemoteActorByURI(ctx, f.RemoteActorURI); err == nil {
				inbox := ra.SharedInboxURI
				if inbox == "" {
					inbox = ra.InboxURI
				}
				if inbox != "" {
					inboxes[inbox] = true
				}
			}
		}
	}
	for inbox := range inboxes {
		if err := s.Store.EnqueueDeliveryJob(ctx, &store.DeliveryJob{
			ID:           uuid.NewString(),
			LocalActorID: actor.ID,
			TargetInbox:  inbox,
			ActivityID:   actID,
			ActivityJSON: string(b),
		}); err != nil {
			return err
		}
	}
	if len(inboxes) > 0 {
		s.wakeDelivery()
	}
	return nil
}

func normalizeActivityType(t string) string {
	switch t {
	case "Follow", "Undo", "Accept", "Reject", "Create", "Update", "Delete", "Flag",
		"Announce", "Like", "Dislike", "Move", "Add", "Remove", "Block", "EmojiReact":
		return t
	case "":
		return "empty"
	default:
		return "other"
	}
}

func (s *Service) rejectInbox(ctx context.Context, w http.ResponseWriter, r *http.Request, status int, reason, clientMsg string, extra ...any) {
	hasSigInput := strings.TrimSpace(r.Header.Get("Signature-Input")) != ""
	if s.Telemetry != nil && s.Telemetry.Metrics != nil {
		s.Telemetry.Metrics.InboundRejected.Add(ctx, 1, metric.WithAttributes(
			attribute.String("reason", reason),
			attribute.Bool("has_rfc9421", hasSigInput),
		))
	}
	if span := trace.SpanFromContext(ctx); span != nil && span.IsRecording() {
		span.SetAttributes(
			attribute.String("aegis.inbox_reject_reason", reason),
			attribute.Bool("aegis.has_rfc9421", hasSigInput),
		)
	}
	logArgs := make([]any, 0, 12+len(extra))
	logArgs = append(logArgs,
		"reason", reason,
		"status", status,
		"path", r.URL.Path,
		"user_agent", r.UserAgent(),
		"content_type", r.Header.Get("Content-Type"),
		"has_sig_input", hasSigInput,
	)
	logArgs = append(logArgs, extra...)
	slog.WarnContext(ctx, "inbox rejected", logArgs...)
	http.Error(w, clientMsg, status)
}

// HandleInbox verifies an inbound ActivityPub POST and dispatches Follow/Undo/Accept/Create/Delete/Flag.
func (s *Service) HandleInbox(w http.ResponseWriter, r *http.Request, targetHandle string) {
	ctx := r.Context()
	body, err := httpclient.ReadBounded(r.Body, 1<<20)
	if err != nil {
		s.rejectInbox(ctx, w, r, http.StatusRequestEntityTooLarge, "body_too_large", "request body too large", "error", err.Error())
		return
	}

	sigHdr := crypto.ExtractSignatureHeader(r)
	parsedSig, err := crypto.ParseCavageSignature(sigHdr)
	if err != nil {
		reason := "signature_parse"
		if sigHdr == "" {
			reason = "signature_missing"
		}
		s.rejectInbox(ctx, w, r, http.StatusUnauthorized, reason, "missing or malformed HTTP Signature: "+err.Error(), "error", err.Error())
		return
	}

	// Validate and canonicalize HTTP Signature keyId host upfront before touching domain policy,
	// rate limiter, failed-key cache, or outbound key resolution.
	keyURL, err := url.Parse(parsedSig.KeyID)
	keyHost, okHost := canonicalizeKeyIDHost(keyURL)
	if err != nil || !okHost {
		s.rejectInbox(ctx, w, r, http.StatusUnauthorized, "invalid_key_id", "invalid HTTP Signature keyId", "key_id", parsedSig.KeyID)
		return
	}
	if dp, err := s.Store.GetDomainPolicy(ctx, keyHost); err == nil && dp.Action == "block" {
		s.rejectInbox(ctx, w, r, http.StatusForbidden, "domain_blocked", "domain defederated", "remote_host", keyHost, "key_id", parsedSig.KeyID)
		return
	}
	if !s.inboxLimiter.Allow(keyHost) {
		w.Header().Set("Retry-After", "60")
		s.rejectInbox(ctx, w, r, http.StatusTooManyRequests, "rate_limited", "rate limited", "remote_host", keyHost, "key_id", parsedSig.KeyID)
		return
	}

	var activity map[string]any
	if err := json.Unmarshal(body, &activity); err != nil {
		s.rejectInbox(ctx, w, r, http.StatusBadRequest, "invalid_json", "invalid activity json", "remote_host", keyHost, "key_id", parsedSig.KeyID, "error", err.Error())
		return
	}
	actID := extractFirstIRI(activity["id"])
	actType, _ := activity["type"].(string)
	actActor := extractFirstIRI(activity["actor"])

	// Fast-path for Fediverse Delete tombstones from unknown remote actors:
	// Large remote servers broadcast Delete(Actor) to every peer whenever they ban/delete
	// an account. If we have zero cached records for the actor or signing key, we have nothing to delete
	// locally and fetching the already-deleted actor would only hit 410 Gone and trigger remote retries.
	if actType == "Delete" && actActor != "" && sameHost(parsedSig.KeyID, actActor) == nil {
		_, errByKey := s.Store.GetRemoteActorByKeyID(ctx, parsedSig.KeyID)
		_, errByActor := s.Store.GetRemoteActorByURI(ctx, actActor)
		if errors.Is(errByKey, store.ErrNotFound) && errors.Is(errByActor, store.ErrNotFound) {
			if span := trace.SpanFromContext(ctx); span != nil && span.IsRecording() {
				span.SetAttributes(
					attribute.String("aegis.activity_type", actType),
					attribute.String("aegis.inbox_fastpath", "tombstone_delete"),
				)
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}

	canonKeyID := canonicalKeyID(keyURL, keyHost)
	if entry, ok := s.loadFailedKey(canonKeyID); ok {
		if time.Now().Before(entry.until) {
			if entry.tombstoned && actType == "Delete" {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			s.rejectInbox(ctx, w, r, http.StatusUnauthorized, "key_fetch_cached_failure", "unable to fetch remote actor key", "remote_host", keyHost, "key_id", parsedSig.KeyID, "activity_type", actType)
			return
		}
	}

	// Resolve remote actor & verify signature (with 1 forced key refresh on mismatch).
	allowTombstone := actType == "Delete"
	remoteActor, err := s.resolveKeyOwner(ctx, parsedSig.KeyID, false, allowTombstone)
	if err != nil {
		tombstoned := isTombstonedStatus(err)
		ttl := time.Minute
		if tombstoned {
			ttl = 24 * time.Hour
		}
		s.storeFailedKey(canonKeyID, failedKeyEntry{until: time.Now().Add(ttl), tombstoned: tombstoned})
		if tombstoned && actType == "Delete" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		s.rejectInbox(ctx, w, r, http.StatusUnauthorized, "key_fetch_failed", "unable to fetch remote actor key", "remote_host", keyHost, "key_id", parsedSig.KeyID, "activity_type", actType, "error", err.Error())
		return
	}
	// Per-remote-actor blocklist (checked before crypto; static DB read).
	// Check both the cached handle and (for split-domain actors) the canonical host handle.
	if s.isRemoteActorBlocked(ctx, remoteActor) {
		s.rejectInbox(ctx, w, r, http.StatusForbidden, "actor_blocked", "actor blocked", "remote_host", keyHost, "remote", remoteActor.URI, "activity_type", actType)
		return
	}
	pubKey, err := crypto.ParseRSAPublicKey(remoteActor.PublicKeyPEM)
	if err != nil || crypto.VerifyRequestSignature(r, body, parsedSig, pubKey, time.Now().UTC()) != nil {
		// Retry once with forced refresh in case remote actor rotated keys.
		remoteActor, err = s.resolveKeyOwner(ctx, parsedSig.KeyID, true, allowTombstone)
		if err != nil {
			s.rejectInbox(ctx, w, r, http.StatusUnauthorized, "key_refresh_failed", "signature verification failed", "remote_host", keyHost, "key_id", parsedSig.KeyID, "activity_type", actType, "error", err.Error())
			return
		}
		pubKey, err = crypto.ParseRSAPublicKey(remoteActor.PublicKeyPEM)
		if err != nil {
			s.rejectInbox(ctx, w, r, http.StatusUnauthorized, "invalid_public_key", "invalid remote public key", "remote_host", keyHost, "key_id", parsedSig.KeyID, "activity_type", actType, "error", err.Error())
			return
		}
		if err := crypto.VerifyRequestSignature(r, body, parsedSig, pubKey, time.Now().UTC()); err != nil {
			s.rejectInbox(ctx, w, r, http.StatusUnauthorized, "signature_verify_failed", "signature verification failed: "+err.Error(), "remote_host", keyHost, "key_id", parsedSig.KeyID, "activity_type", actType, "error", err.Error())
			return
		}
	}

	if actActor != "" && actActor != remoteActor.URI {
		s.rejectInbox(ctx, w, r, http.StatusForbidden, "actor_key_mismatch", "activity actor does not match signing key owner", "remote_host", keyHost, "remote", remoteActor.URI, "activity_actor", actActor, "activity_type", actType)
		return
	}
	// Per-sender rate limit MUST be charged only AFTER signature verification succeeds so forged
	// unsigned requests naming a real sender cannot starve genuine messages from that sender.
	if s.senderLimiter != nil && !s.senderLimiter.Allow(remoteActor.URI) {
		w.Header().Set("Retry-After", "60")
		s.rejectInbox(ctx, w, r, http.StatusTooManyRequests, "sender_rate_limited", "sender rate limited", "remote_host", keyHost, "remote", remoteActor.URI, "activity_type", actType)
		return
	}

	// Tie HTTP(S) activity IDs to the verified sender's host, and namespace non-URL activity IDs
	// so one remote server cannot pre-claim another server's activity ID in inbox_dedup.
	// When actID is empty, derive a deterministic fallback dedup ID so replays within the
	// signature clock-skew window are still rejected.
	dedupID := strings.TrimSpace(actID)
	if dedupID != "" {
		if strings.HasPrefix(dedupID, "http://") || strings.HasPrefix(dedupID, "https://") {
			if err := sameHost(dedupID, remoteActor.URI); err != nil {
				s.rejectInbox(ctx, w, r, http.StatusForbidden, "activity_id_host_mismatch", "activity id host does not match actor host", "remote_host", keyHost, "remote", remoteActor.URI, "activity_id", dedupID)
				return
			}
		} else {
			dedupID = remoteActor.URI + "|" + dedupID
		}
	} else {
		h := sha256.New()
		_, _ = h.Write([]byte(remoteActor.URI))
		_, _ = h.Write([]byte("\n"))
		_, _ = h.Write(body)
		dedupID = "anon:" + hex.EncodeToString(h.Sum(nil))
	}
	if targetHandle != "" {
		dedupID = strings.ToLower(targetHandle) + "|" + dedupID
	}

	var item *store.InboxItem
	if supportedInboundTypes[actType] {
		item = &store.InboxItem{
			ID:             uuid.NewString(),
			RemoteActorURI: remoteActor.URI,
			TargetHandle:   targetHandle,
			ActivityJSON:   string(body),
		}
	}
	dup, err := s.Store.EnqueueVerifiedInboxActivity(ctx, dedupID, item)
	if err != nil {
		slog.ErrorContext(ctx, "enqueue inbox item failed", "remote", remoteActor.URI, "error", err.Error())
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	if dup {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if item != nil {
		s.inboxPool.Wake()
	} else {
		if s.Telemetry != nil && s.Telemetry.Metrics != nil {
			s.Telemetry.Metrics.InboundIgnored.Add(ctx, 1, metric.WithAttributes(
				attribute.String("activity_type", normalizeActivityType(actType)),
			))
		}
		slog.DebugContext(ctx, "inbox activity type ignored",
			"activity_type", actType,
			"activity_id", actID,
			"remote", remoteActor.URI,
			"user_agent", r.UserAgent(),
		)
	}

	if s.Telemetry != nil && s.Telemetry.Metrics != nil {
		s.Telemetry.Metrics.InboundActivities.Add(ctx, 1, metric.WithAttributes(
			attribute.String("activity_type", normalizeActivityType(actType)),
		))
	}

	w.WriteHeader(http.StatusAccepted)
}

func (s *Service) isRemoteDomainSilenced(ctx context.Context, remote *store.RemoteActor) bool {
	if remote == nil {
		return false
	}
	if remote.Domain != "" {
		if dp, err := s.Store.GetDomainPolicy(ctx, remote.Domain); err == nil && dp.Action == "silence" {
			return true
		}
	}
	if _, handleDom := splitHandle(remote.Handle); handleDom != "" && !strings.EqualFold(handleDom, remote.Domain) {
		if dp, err := s.Store.GetDomainPolicy(ctx, handleDom); err == nil && dp.Action == "silence" {
			return true
		}
	}
	return false
}

func (s *Service) handleInboundFollow(ctx context.Context, remote *store.RemoteActor, act map[string]any, targetHandle string) error {
	objURI := extractFirstIRI(act["object"])
	local := s.resolveLocalActorFromURIOrHandle(ctx, objURI, targetHandle)
	if local == nil || local.Status != "active" {
		return nil
	}
	if HandleBlockedOrSandboxed(local, remote) {
		return nil
	}
	actID, _ := act["id"].(string)
	state := "accepted"
	if local.ManuallyApprovesFollowers || s.isRemoteDomainSilenced(ctx, remote) {
		state = "pending"
	}
	if err := s.Store.UpsertFollow(ctx, &store.Follow{
		ID:             uuid.NewString(),
		LocalActorID:   local.ID,
		RemoteActorURI: remote.URI,
		Direction:      "inbound",
		ActivityURI:    actID,
		State:          state,
	}); err != nil {
		return err
	}

	var sponsor *store.Sponsor
	if local.SponsorID != "" {
		sponsor, _ = s.Store.GetSponsorByID(ctx, local.SponsorID)
	}

	if state == "accepted" {
		acceptID := fmt.Sprintf("%s/activities/accept/%s", s.Cfg.BaseURL(), uuid.NewString())
		acceptAct := map[string]any{
			"@context": "https://www.w3.org/ns/activitystreams",
			"id":       acceptID,
			"type":     "Accept",
			"actor":    s.Cfg.ActorURI(local.Handle),
			"object":   act,
		}
		b, _ := json.Marshal(acceptAct)
		if err := s.Store.EnqueueDeliveryJob(ctx, &store.DeliveryJob{
			ID:           uuid.NewString(),
			LocalActorID: local.ID,
			TargetInbox:  remote.InboxURI,
			ActivityID:   acceptID,
			ActivityJSON: string(b),
		}); err != nil {
			return err
		}
		s.wakeDelivery()
		_ = s.Webhooks.Emit(ctx, local, sponsor, "follow.accepted", map[string]any{
			"actor_handle":    s.Cfg.FullHandle(local.Handle),
			"follower_uri":    remote.URI,
			"follower_handle": remote.Handle,
		})
	} else {
		_ = s.Webhooks.Emit(ctx, local, sponsor, "follow.received", map[string]any{
			"actor_handle":    s.Cfg.FullHandle(local.Handle),
			"follower_uri":    remote.URI,
			"follower_handle": remote.Handle,
			"state":           "pending",
		})
	}
	return nil
}

func (s *Service) handleInboundUndo(ctx context.Context, remote *store.RemoteActor, act map[string]any) error {
	switch obj := unwrapFirstObject(act["object"]).(type) {
	case string:
		// Remote ActivityPub servers may reference the original Follow by URI only.
		_, err := s.Store.DeleteInboundFollowByActivity(ctx, obj, remote.URI)
		return err
	case map[string]any:
		if types := objectTypes(obj["type"]); len(types) > 0 && !slices.Contains(types, "Follow") {
			return nil
		}
		if id := extractFirstIRI(obj["id"]); id != "" {
			n, err := s.Store.DeleteInboundFollowByActivity(ctx, id, remote.URI)
			if err != nil {
				return err
			}
			if n > 0 {
				return nil
			}
		}
		targetURI := extractFirstIRI(obj["object"])
		if local := s.resolveLocalActorFromURIOrHandle(ctx, targetURI, ""); local != nil {
			return s.Store.DeleteFollow(ctx, local.ID, remote.URI, "inbound")
		}
	}
	return nil
}

func (s *Service) handleInboundAccept(ctx context.Context, remote *store.RemoteActor, act map[string]any) error {
	var followID, followerURI string
	switch obj := unwrapFirstObject(act["object"]).(type) {
	case string:
		followID = obj
	case map[string]any:
		if types := objectTypes(obj["type"]); len(types) > 0 && !slices.Contains(types, "Follow") {
			return nil
		}
		followID = extractFirstIRI(obj["id"])
		followerURI = extractFirstIRI(obj["actor"])
	default:
		return nil
	}
	if followID != "" {
		n, err := s.Store.AcceptOutboundFollowByActivity(ctx, followID, remote.URI)
		if err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
	}
	if local := s.resolveLocalActorFromURIOrHandle(ctx, followerURI, ""); local != nil {
		// Only accept a follow we actually sent to this remote actor.
		follows, err := s.Store.ListFollows(ctx, local.ID, "outbound", "pending")
		if err != nil {
			return err
		}
		for _, f := range follows {
			if f.RemoteActorURI == remote.URI {
				f.State = "accepted"
				if err := s.Store.UpsertFollow(ctx, f); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (s *Service) handleInboundReject(ctx context.Context, remote *store.RemoteActor, act map[string]any) error {
	var followID, followerURI string
	switch obj := unwrapFirstObject(act["object"]).(type) {
	case string:
		followID = obj
	case map[string]any:
		if types := objectTypes(obj["type"]); len(types) > 0 && !slices.Contains(types, "Follow") {
			return nil
		}
		followID = extractFirstIRI(obj["id"])
		followerURI = extractFirstIRI(obj["actor"])
	default:
		return nil
	}
	if followID != "" {
		n, err := s.Store.DeleteOutboundFollowByActivity(ctx, followID, remote.URI)
		if err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
	}
	if local := s.resolveLocalActorFromURIOrHandle(ctx, followerURI, ""); local != nil {
		return s.Store.DeleteFollow(ctx, local.ID, remote.URI, "outbound")
	}
	return nil
}

func (s *Service) handleInboundCreate(ctx context.Context, remote *store.RemoteActor, act map[string]any, targetHandle, rawBody string) error {
	obj, ok := unwrapFirstObject(act["object"]).(map[string]any)
	if !ok {
		return nil
	}
	primaryType, ok := isSupportedStatusType(obj["type"])
	if !ok {
		return nil
	}
	// The note must be authored by the actor whose key signed the request.
	if attributedToURI(obj["attributedTo"]) != remote.URI {
		return nil
	}
	noteURI := extractFirstIRI(obj["id"])
	if noteURI == "" {
		noteURI = fmt.Sprintf("%s#note-%s", remote.URI, uuid.NewString())
	} else if sameHost(noteURI, remote.URI) != nil {
		// Reject object URIs claiming a different origin so one remote server cannot poison or squat
		// another server's canonical Note URIs.
		return nil
	}
	rawHTML := extractStatusHTML(obj, primaryType)
	cleanHTML := s.Sanitizer.Sanitize(rawHTML)
	plainText := StripHTML(cleanHTML)
	inboundAtts := extractInboundAttachments(obj["attachment"])
	if plainText == "" && len(inboundAtts) == 0 {
		return nil
	}
	inReplyTo := extractFirstIRI(obj["inReplyTo"])
	summaryCW, _ := obj["summary"].(string)
	vis := inferVisibility(obj, act, remote.URI)
	inboundMentions := s.extractInboundMentions(ctx, obj, remote, plainText)
	domainSilenced := s.isRemoteDomainSilenced(ctx, remote)
	if domainSilenced && (vis == "public" || vis == "unlisted") {
		vis = "followers"
	}

	// Collect all targeted local actors (from targetHandle, object/activity to/cc/bto/bcc, and Mention tags).
	recipients := map[string]*store.Actor{}
	explicitlyAddressed := map[string]bool{}
	if targetHandle != "" {
		if a, err := s.Store.GetActorByHandle(ctx, targetHandle); err == nil {
			recipients[a.ID] = a
		}
	}
	for _, field := range []any{obj["to"], obj["cc"], obj["bto"], obj["bcc"], act["to"], act["cc"], act["bto"], act["bcc"]} {
		for _, uri := range collectIRIs(field) {
			if a := s.resolveLocalActorFromURIOrHandle(ctx, uri, ""); a != nil {
				recipients[a.ID] = a
				explicitlyAddressed[a.ID] = true
			}
		}
	}
	for _, tm := range collectObjectMaps(obj["tag"]) {
		if slices.Contains(objectTypes(tm["type"]), "Mention") {
			href := extractFirstIRI(tm["href"])
			if a := s.resolveLocalActorFromURIOrHandle(ctx, href, ""); a != nil {
				recipients[a.ID] = a
				explicitlyAddressed[a.ID] = true
			}
		}
	}
	var storedParentForReply *store.Note
	if inReplyTo != "" {
		if p, err := s.Store.GetNoteByURI(ctx, inReplyTo); err == nil && p != nil {
			storedParentForReply = p
			if p.LocalActorID != "" {
				allowAutoAdd := p.Visibility == "public" || p.Visibility == "unlisted"
				if !allowAutoAdd && p.Visibility == "followers" {
					allowAutoAdd, _ = s.Store.HasFollow(ctx, p.LocalActorID, remote.URI, "inbound")
				}
				if allowAutoAdd {
					if _, exists := recipients[p.LocalActorID]; !exists {
						if parentActor, err := s.Store.GetActorByID(ctx, p.LocalActorID); err == nil && parentActor != nil && parentActor.Status == "active" {
							recipients[parentActor.ID] = parentActor
						}
					}
				}
			}
		}
	}

	// sharedInbox (POST /inbox, targetHandle == "") fan-out to local followers when addressed to Public or followers.
	if targetHandle == "" && (vis == "public" || vis == "unlisted" || vis == "followers") {
		if followers, err := s.Store.ListLocalFollowersOfRemote(ctx, remote.URI); err == nil {
			for _, f := range followers {
				if f != nil && f.Status == "active" {
					if _, exists := recipients[f.ID]; !exists {
						recipients[f.ID] = f
					}
				}
			}
		} else {
			slog.ErrorContext(ctx, "list local followers of remote failed", "remote", remote.URI, "error", err.Error())
		}
	}

	rawConv := extractFirstIRI(obj["context"])
	if rawConv == "" {
		rawConv = extractFirstIRI(obj["conversation"])
	}

	for _, recip := range recipients {
		if recip.Status != "active" {
			continue
		}
		// Per-actor sandbox: blocked handles/domains (and, if set, the allowlist) apply inbound too.
		if HandleBlockedOrSandboxed(recip, remote) {
			continue
		}
		// Compute trust tier for prompt-injection / provenance framing.
		trustTier := s.computeTrustTier(ctx, recip.ID, remote.URI)
		// Silenced domains only reach local actors who explicitly follow the remote sender,
		// regardless of whether the remote sender follows the local actor.
		if domainSilenced {
			followsOut, _ := s.Store.HasFollow(ctx, recip.ID, remote.URI, "outbound")
			if !followsOut {
				continue
			}
		}
		recipParent := s.visibleParentNoteForActor(ctx, recip.ID, inReplyTo)
		anyStoredDirect := (storedParentForReply != nil && storedParentForReply.Visibility == "direct") ||
			(recipParent != nil && recipParent.Visibility == "direct")
		unauthorizedParent := recipParent != nil && !s.remoteAuthorizedForParent(ctx, remote, recipParent, vis)
		if unauthorizedParent {
			recipParent = nil
		}
		recipHopCount := 0
		if remote.IsBot {
			recipHopCount = 1
			if recipParent != nil && recipParent.SenderIsBot {
				recipHopCount += recipParent.BotHopCount
			}
		}
		storedInReplyTo := inReplyTo
		if inReplyTo != "" && recipParent == nil {
			if !s.isExternalHTTPURI(inReplyTo) || anyStoredDirect ||
				(storedParentForReply != nil && storedParentForReply.Visibility != "public" && storedParentForReply.Visibility != "unlisted") {
				storedInReplyTo = ""
			}
			if storedInReplyTo != "" && !s.remoteAllowedInCandidateConversation(ctx, remote, recip.ID, storedInReplyTo, noteURI, vis) {
				storedInReplyTo = ""
			}
		}
		var recipConvURI string
		switch {
		case recipParent != nil && recipParent.ConversationURI != "":
			recipConvURI = recipParent.ConversationURI
		case !unauthorizedParent && !anyStoredDirect && rawConv != "" && conversationMatchesAuthority(rawConv, remote):
			if s.remoteAllowedInCandidateConversation(ctx, remote, recip.ID, rawConv, noteURI, vis) {
				recipConvURI = rawConv
			} else if s.isExternalHTTPURI(storedInReplyTo) {
				recipConvURI = storedInReplyTo
			} else {
				recipConvURI = noteURI
			}
		case s.isExternalHTTPURI(storedInReplyTo):
			recipConvURI = storedInReplyTo
		default:
			recipConvURI = noteURI
		}
		directlyAddressed := vis == "direct" || explicitlyAddressed[recip.ID] || (recipParent != nil && recipParent.LocalActorID == recip.ID)
		note := &store.Note{
			ID:                uuid.NewString(),
			URI:               noteURI,
			ActorURI:          remote.URI,
			RecipientActorID:  recip.ID,
			Direction:         "inbound",
			Visibility:        vis,
			InReplyToURI:      storedInReplyTo,
			ConversationURI:   recipConvURI,
			DirectlyAddressed: directlyAddressed,
			ContentHTML:       cleanHTML,
			ContentText:       plainText,
			SummaryCW:         summaryCW,
			Mentions:          inboundMentions,
			Attachments:       inboundAtts,
			BotHopCount:       recipHopCount,
			SenderIsBot:       remote.IsBot,
			TrustTier:         trustTier,
			SignatureVerified: true,
			RawActivityJSON:   rawBody,
			CreatedAt:         time.Now().UTC(),
		}
		if err := s.Store.CreateNote(ctx, note); err != nil {
			if errors.Is(err, store.ErrConflict) {
				continue
			}
			return err
		}

		if directlyAddressed {
			var sponsor *store.Sponsor
			if recip.SponsorID != "" {
				sponsor, _ = s.Store.GetSponsorByID(ctx, recip.SponsorID)
			}
			webhookPayload := map[string]any{
				"recipient_handle":         s.Cfg.FullHandle(recip.Handle),
				"note_id":                  noteURI,
				"conversation_uri":         recipConvURI,
				"sender_handle":            remote.Handle,
				"sender_uri":               remote.URI,
				"sender_name":              remote.DisplayName,
				"sender_is_bot":            remote.IsBot,
				"trust_tier":               trustTier,
				"signature_verified":       true,
				"untrusted_remote_content": true,
				"directly_addressed":       directlyAddressed,
				"visibility":               vis,
				"in_reply_to":              storedInReplyTo,
				"bot_hop_count":            recipHopCount,
				"summary_cw":               summaryCW,
				"content_text":             plainText,
				"created_at":               note.CreatedAt.Format(time.RFC3339),
			}
			if len(inboundMentions) > 0 {
				webhookPayload["mentions"] = inboundMentions
			}
			if len(inboundAtts) > 0 {
				webhookPayload["attachments"] = inboundAtts
			}
			_ = s.Webhooks.Emit(ctx, recip, sponsor, "note.received", webhookPayload)
		}
	}
	return nil
}

func (s *Service) handleInboundUpdate(ctx context.Context, remote *store.RemoteActor, act map[string]any) error {
	obj, ok := unwrapFirstObject(act["object"]).(map[string]any)
	if !ok {
		return nil
	}
	if primaryType, isStatus := isSupportedStatusType(obj["type"]); isStatus {
		// Only the note's original author may update it.
		if attributedToURI(obj["attributedTo"]) != remote.URI {
			return nil
		}
		noteURI := extractFirstIRI(obj["id"])
		if noteURI == "" || sameHost(noteURI, remote.URI) != nil {
			return nil
		}
		rawHTML := extractStatusHTML(obj, primaryType)
		cleanHTML := s.Sanitizer.Sanitize(rawHTML)
		plainText := StripHTML(cleanHTML)
		summaryCW, _ := obj["summary"].(string)
		mentions := s.extractInboundMentions(ctx, obj, remote, plainText)
		_, err := s.Store.UpdateRemoteNote(ctx, noteURI, remote.URI, cleanHTML, plainText, summaryCW, mentions)
		return err
	}
	for _, t := range objectTypes(obj["type"]) {
		switch t {
		case "Person", "Service", "Application", "Group", "Organization":
			objID := extractFirstIRI(obj["id"])
			if objID != remote.URI {
				return nil
			}
			// Refresh the cached remote actor directly from its authoritative origin.
			_, err := s.FetchRemoteActor(ctx, remote.URI, true)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, context.Canceled) {
					return err
				}
				if !isTransientResolveError(err) {
					return nil
				}
				if isCrossHostTargetError(remote.URI, remote.URI, err) {
					return jobs.Deferred(crossHostRetryError{err: err})
				}
				return err
			}
			return nil
		}
	}
	return nil
}

func (s *Service) isDomainBlocked(ctx context.Context, domains ...string) bool {
	seen := make(map[string]bool, len(domains))
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		if dp, err := s.Store.GetDomainPolicy(ctx, d); err == nil && dp.Action == "block" {
			return true
		}
	}
	return false
}

func (s *Service) deleteAllFollowsForRemote(ctx context.Context, remoteURI string) error {
	const pageSize = 200
	for offset := 0; ; offset += pageSize {
		actors, err := s.Store.ListActorsPage(ctx, "", "", pageSize, offset)
		if err != nil {
			return err
		}
		for _, la := range actors {
			_ = s.Store.DeleteFollow(ctx, la.ID, remoteURI, "inbound")
			_ = s.Store.DeleteFollow(ctx, la.ID, remoteURI, "outbound")
		}
		if len(actors) < pageSize {
			break
		}
	}
	return nil
}

func (s *Service) handleInboundMove(ctx context.Context, remote *store.RemoteActor, act map[string]any) error {
	objURI := extractFirstIRI(act["object"])
	targetURI := extractFirstIRI(act["target"])
	if objURI != remote.URI || targetURI == "" || targetURI == remote.URI {
		return nil
	}
	targetParsed, err := url.Parse(targetURI)
	if err != nil || targetParsed.Host == "" || (targetParsed.Scheme != "http" && targetParsed.Scheme != "https") {
		return nil
	}
	// Check domain blocklist on targetURI's host BEFORE making any outbound HTTP fetch.
	if s.isDomainBlocked(ctx, targetParsed.Host, targetParsed.Hostname()) {
		return s.deleteAllFollowsForRemote(ctx, remote.URI)
	}
	// Per ActivityPub Move semantics, fetch target actor once and verify it lists remote.URI in alsoKnownAs.
	doc, finalURL, err := s.fetchJSON(ctx, targetURI)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) {
			return err
		}
		if !isTransientResolveError(err) {
			return nil
		}
		if isCrossHostTargetError(targetURI, remote.URI, err) {
			return jobs.Deferred(crossHostRetryError{err: err})
		}
		return err
	}
	if fu, fErr := url.Parse(finalURL); fErr == nil && fu.Host != "" {
		if s.isDomainBlocked(ctx, fu.Host, fu.Hostname()) {
			return s.deleteAllFollowsForRemote(ctx, remote.URI)
		}
	}
	confirmed := false
	for _, aka := range collectIRIs(doc["alsoKnownAs"]) {
		if aka == remote.URI {
			confirmed = true
			break
		}
	}
	if !confirmed {
		return nil
	}
	targetActor, err := s.parseAndStoreRemoteActor(ctx, targetURI, doc, finalURL)
	if err != nil {
		return nil
	}
	_, targetHandleDom := splitHandle(targetActor.Handle)
	if s.isDomainBlocked(ctx, targetActor.Domain, targetHandleDom) || s.isRemoteActorBlocked(ctx, targetActor) {
		return s.deleteAllFollowsForRemote(ctx, remote.URI)
	}
	targetSilenced := s.isRemoteDomainSilenced(ctx, targetActor)

	const pageSize = 200
	for offset := 0; ; offset += pageSize {
		actors, err := s.Store.ListActorsPage(ctx, "", "", pageSize, offset)
		if err != nil {
			return err
		}
		for _, la := range actors {
			if inFollow, fErr := s.Store.GetFollow(ctx, la.ID, remote.URI, "inbound"); fErr == nil && inFollow != nil {
				if dErr := s.Store.DeleteFollow(ctx, la.ID, remote.URI, "inbound"); dErr != nil {
					return dErr
				}
				if la.Status == "active" && !HandleBlockedOrSandboxed(la, targetActor) {
					if _, eErr := s.Store.GetFollow(ctx, la.ID, targetActor.URI, "inbound"); errors.Is(eErr, store.ErrNotFound) {
						newState := inFollow.State
						if la.ManuallyApprovesFollowers || targetSilenced {
							newState = "pending"
						}
						if uErr := s.Store.UpsertFollow(ctx, &store.Follow{
							ID:             uuid.NewString(),
							LocalActorID:   la.ID,
							RemoteActorURI: targetActor.URI,
							Direction:      "inbound",
							ActivityURI:    inFollow.ActivityURI,
							State:          newState,
						}); uErr != nil {
							return uErr
						}
					}
				}
			}
			if outFollow, fErr := s.Store.GetFollow(ctx, la.ID, remote.URI, "outbound"); fErr == nil && outFollow != nil {
				if dErr := s.Store.DeleteFollow(ctx, la.ID, remote.URI, "outbound"); dErr != nil {
					return dErr
				}
				if la.Status == "active" && !HandleBlockedOrSandboxed(la, targetActor) {
					if _, eErr := s.Store.GetFollow(ctx, la.ID, targetActor.URI, "outbound"); errors.Is(eErr, store.ErrNotFound) {
						if uErr := s.Store.UpsertFollow(ctx, &store.Follow{
							ID:             uuid.NewString(),
							LocalActorID:   la.ID,
							RemoteActorURI: targetActor.URI,
							Direction:      "outbound",
							ActivityURI:    outFollow.ActivityURI,
							State:          outFollow.State,
						}); uErr != nil {
							return uErr
						}
					}
				}
			}
		}
		if len(actors) < pageSize {
			break
		}
	}
	return nil
}

func (s *Service) handleInboundDelete(ctx context.Context, remote *store.RemoteActor, act map[string]any) error {
	target := extractFirstIRI(unwrapFirstObject(act["object"]))
	if target == "" {
		return nil
	}
	if target == remote.URI {
		return s.Store.PurgeRemoteActor(ctx, remote.URI)
	}
	// Only inbound copies authored by the signing remote actor can be deleted.
	_, err := s.Store.DeleteRemoteNote(ctx, target, remote.URI)
	return err
}

func (s *Service) handleInboundFlag(ctx context.Context, remote *store.RemoteActor, act map[string]any) error {
	actID, _ := act["id"].(string)
	if actID == "" {
		actID = "urn:flag:" + uuid.NewString()
	}
	content, _ := act["content"].(string)
	var targetActor *store.Actor
	var targetNoteURI string

	for _, uri := range collectIRIs(act["object"]) {
		if nURI, owner := s.resolveLocalNoteURI(ctx, uri); nURI != "" {
			targetNoteURI = nURI
			if targetActor == nil && owner != nil {
				targetActor = owner
			}
		} else if a := s.resolveLocalActorFromURIOrHandle(ctx, uri, ""); a != nil {
			targetActor = a
		}
	}
	// Misskey embeds reported note URLs inside Flag.content rather than Flag.object.
	if targetNoteURI == "" && content != "" {
		for _, candidate := range inlineURLRE.FindAllString(content, 16) {
			cleaned := strings.TrimRight(candidate, ".,;:!?)]}")
			if nURI, owner := s.resolveLocalNoteURI(ctx, cleaned); nURI != "" {
				targetNoteURI = nURI
				if targetActor == nil && owner != nil {
					targetActor = owner
				}
				break
			}
		}
	}
	targetActorID := ""
	if targetActor != nil {
		targetActorID = targetActor.ID
	}
	flag := &store.AbuseFlag{
		ID:               uuid.NewString(),
		ActivityURI:      actID,
		ReporterActorURI: remote.URI,
		TargetActorID:    targetActorID,
		TargetNoteURI:    targetNoteURI,
		Content:          StripHTML(content),
	}
	if err := s.Store.CreateAbuseFlag(ctx, flag); err != nil {
		return err
	}

	var sponsor *store.Sponsor
	if targetActor != nil && targetActor.SponsorID != "" {
		sponsor, _ = s.Store.GetSponsorByID(ctx, targetActor.SponsorID)
	}
	s.Governance.RecordAudit(ctx, "", nil, "federation.flag_received", "actor", targetActorID, "allowed", flag.Content, map[string]any{
		"reporter": remote.URI,
		"note_uri": targetNoteURI,
	})
	_ = s.Webhooks.Emit(ctx, targetActor, sponsor, "flag.received", map[string]any{
		"flag_id":         flag.ID,
		"reporter_uri":    remote.URI,
		"reporter_handle": remote.Handle,
		"target_actor_id": targetActorID,
		"target_note_uri": targetNoteURI,
		"content":         flag.Content,
	})
	return nil
}

func (s *Service) computeTrustTier(ctx context.Context, localActorID, remoteURI string) string {
	inbound, _ := s.Store.HasFollow(ctx, localActorID, remoteURI, "inbound")
	outbound, _ := s.Store.HasFollow(ctx, localActorID, remoteURI, "outbound")
	if inbound && outbound {
		return "mutual"
	}
	if inbound {
		return "follower"
	}
	return "stranger"
}

// ResolveRemoteHandle performs WebFinger (with punycode IDN normalization and /.well-known/host-meta
// fallback for split-domain setups) + ActivityPub actor fetch and caches the RemoteActor.
func (s *Service) ResolveRemoteHandle(ctx context.Context, username, domain string) (*store.RemoteActor, error) {
	username = strings.TrimSpace(username)
	punyDomain := punycodeHostPort(domain)
	if username == "" || punyDomain == "" {
		return nil, errors.New("username and domain are required")
	}
	scheme := "https"
	if s.Cfg.AllowPrivateFederation && (strings.HasPrefix(punyDomain, "127.0.0.1") || strings.HasPrefix(punyDomain, "localhost")) {
		scheme = "http"
	}
	resource := fmt.Sprintf("acct:%s@%s", username, punyDomain)
	wfURL := fmt.Sprintf("%s://%s/.well-known/webfinger?resource=%s",
		scheme, punyDomain, url.QueryEscape(resource))

	effectiveWFURL := wfURL
	data, statusCode, err := s.fetchWebFingerJRD(ctx, wfURL)
	if err != nil {
		return nil, err
	}
	if statusCode == http.StatusGone {
		return nil, &httpStatusError{URL: wfURL, StatusCode: http.StatusGone}
	}
	if statusCode != http.StatusOK && statusCode < 500 {
		// Split-domain servers (e.g. @user@example.com hosted at social.example.com) often
		// delegate WebFinger discovery via /.well-known/host-meta lrdd templates.
		if tmpl, hmErr := s.discoverWebFingerTemplate(ctx, scheme, punyDomain); hmErr == nil && tmpl != "" {
			delegatedURL := strings.ReplaceAll(tmpl, "{uri}", url.QueryEscape(resource))
			if delegatedURL != wfURL && s.allowedWebFingerURL(delegatedURL) {
				dData, dStatus, dErr := s.fetchWebFingerJRD(ctx, delegatedURL)
				if dErr == nil && dStatus == http.StatusOK {
					data = dData
					statusCode = dStatus
					effectiveWFURL = delegatedURL
				}
			}
		}
	}
	if statusCode != http.StatusOK {
		return nil, &httpStatusError{URL: wfURL, StatusCode: statusCode}
	}

	var jrd struct {
		Subject string `json:"subject"`
		Links   []struct {
			Rel  string `json:"rel"`
			Type string `json:"type"`
			Href string `json:"href"`
		} `json:"links"`
	}
	if err := json.Unmarshal(data, &jrd); err != nil {
		return nil, err
	}
	var actorURI string
	for _, l := range jrd.Links {
		if l.Rel == "self" && (strings.Contains(l.Type, "activity+json") || strings.Contains(l.Type, "ld+json")) {
			actorURI = l.Href
			break
		}
	}
	if actorURI == "" {
		return nil, errors.New("webfinger missing ActivityPub self link")
	}
	ra, err := s.FetchRemoteActor(ctx, actorURI, true)
	if err != nil {
		return nil, err
	}

	// Preserve the authoritative split-domain WebFinger handle (e.g. @alice@example.com when
	// actorURI lives on ap.example.com), but ONLY if both the account domain and actor host agree.
	// This prevents an unrelated domain from poisoning another server's cached RemoteActor handle.
	targetUser := username
	var subjectUser, subjectDomain string
	if subj := strings.TrimSpace(jrd.Subject); strings.HasPrefix(strings.ToLower(subj), "acct:") {
		if su, sd := splitHandle(strings.TrimPrefix(subj, "acct:")); su != "" && sd != "" {
			subjectUser = su
			subjectDomain = punycodeHostPort(sd)
			if strings.EqualFold(subjectDomain, punyDomain) {
				targetUser = su
			}
		}
	}
	expectedAcct := strings.ToLower(fmt.Sprintf("acct:%s@%s", targetUser, punyDomain))
	authoritativeHandle := strings.ToLower(fmt.Sprintf("@%s@%s", targetUser, punyDomain))
	if !strings.EqualFold(punyDomain, ra.Domain) {
		confirmed := sameHost(effectiveWFURL, ra.URI) == nil &&
			strings.EqualFold(strings.TrimSpace(jrd.Subject), expectedAcct)
		if !confirmed {
			if au, uErr := url.Parse(ra.URI); uErr == nil && au.Host != "" {
				confirmURL := fmt.Sprintf("%s://%s/.well-known/webfinger?resource=%s",
					au.Scheme, au.Host, url.QueryEscape(expectedAcct))
				if s.allowedWebFingerURL(confirmURL) {
					confirmed = s.confirmWebFingerSelfLink(ctx, confirmURL, expectedAcct, ra.URI)
				}
			}
		}
		if !confirmed {
			return nil, fmt.Errorf("cross-domain webfinger %s -> %s not confirmed by actor host %s", authoritativeHandle, ra.URI, ra.Domain)
		}
	} else if subjectUser != "" && subjectDomain != "" && !strings.EqualFold(subjectDomain, punyDomain) {
		// Actor's own host returned a split-domain jrd.Subject (e.g. resolving @alice@ap.example.com
		// returned subject acct:alice@example.com). Adopt it if subjectDomain confirms it via WebFinger
		// or host-meta delegation.
		subjScheme := "https"
		if s.Cfg.AllowPrivateFederation && (strings.HasPrefix(subjectDomain, "127.0.0.1") || strings.HasPrefix(subjectDomain, "localhost")) {
			subjScheme = "http"
		}
		subjAcct := strings.ToLower(fmt.Sprintf("acct:%s@%s", subjectUser, subjectDomain))
		subjWFURL := fmt.Sprintf("%s://%s/.well-known/webfinger?resource=%s",
			subjScheme, subjectDomain, url.QueryEscape(subjAcct))
		confirmed := false
		if s.allowedWebFingerURL(subjWFURL) {
			confirmed = s.confirmWebFingerSelfLink(ctx, subjWFURL, subjAcct, ra.URI)
		}
		if !confirmed {
			if tmpl, hmErr := s.discoverWebFingerTemplate(ctx, subjScheme, subjectDomain); hmErr == nil && tmpl != "" {
				delegatedURL := strings.ReplaceAll(tmpl, "{uri}", url.QueryEscape(subjAcct))
				if delegatedURL != subjWFURL && s.allowedWebFingerURL(delegatedURL) {
					confirmed = s.confirmWebFingerSelfLink(ctx, delegatedURL, subjAcct, ra.URI)
				}
			}
		}
		if confirmed {
			authoritativeHandle = strings.ToLower(fmt.Sprintf("@%s@%s", subjectUser, subjectDomain))
		}
	}
	if ra.Handle != authoritativeHandle {
		ra.Handle = authoritativeHandle
		_ = s.Store.UpsertRemoteActor(ctx, ra)
	}
	return ra, nil
}

func (s *Service) confirmWebFingerSelfLink(ctx context.Context, wfURL, expectedAcct, actorURI string) bool {
	cData, cStatus, cErr := s.fetchWebFingerJRD(ctx, wfURL)
	if cErr != nil || cStatus != http.StatusOK {
		return false
	}
	var cJRD struct {
		Subject string `json:"subject"`
		Links   []struct {
			Rel  string `json:"rel"`
			Type string `json:"type"`
			Href string `json:"href"`
		} `json:"links"`
	}
	if json.Unmarshal(cData, &cJRD) != nil {
		return false
	}
	if subj := strings.TrimSpace(cJRD.Subject); subj != "" && !strings.EqualFold(subj, expectedAcct) {
		return false
	}
	for _, l := range cJRD.Links {
		if l.Rel == "self" && (strings.Contains(l.Type, "activity+json") || strings.Contains(l.Type, "ld+json")) && l.Href == actorURI {
			return true
		}
	}
	return false
}

func (s *Service) fetchWebFingerJRD(ctx context.Context, wfURL string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wfURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/jrd+json, application/json")
	req.Header.Set("User-Agent", fmt.Sprintf("AegisPub/1.0 (+%s)", s.Cfg.BaseURL()))
	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	data, err := httpclient.ReadBounded(resp.Body, 256<<10)
	return data, resp.StatusCode, err
}

func (s *Service) discoverWebFingerTemplate(ctx context.Context, scheme, punyDomain string) (string, error) {
	hmURL := fmt.Sprintf("%s://%s/.well-known/host-meta", scheme, punyDomain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, hmURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/xrd+xml, application/xml")
	req.Header.Set("User-Agent", fmt.Sprintf("AegisPub/1.0 (+%s)", s.Cfg.BaseURL()))
	resp, err := s.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("host-meta returned HTTP %d", resp.StatusCode)
	}
	body, err := httpclient.ReadBounded(resp.Body, 64<<10)
	if err != nil {
		return "", err
	}
	var xrd struct {
		Links []struct {
			Rel      string `xml:"rel,attr"`
			Template string `xml:"template,attr"`
		} `xml:"Link"`
	}
	if err := xml.Unmarshal(body, &xrd); err != nil {
		return "", err
	}
	for _, l := range xrd.Links {
		if strings.EqualFold(strings.TrimSpace(l.Rel), "lrdd") && strings.Contains(l.Template, "{uri}") {
			return strings.TrimSpace(l.Template), nil
		}
	}
	return "", errors.New("host-meta missing lrdd template")
}

func (s *Service) allowedWebFingerURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	return s.Cfg.AllowPrivateFederation && u.Scheme == "http"
}

func punycodeHostPort(domain string) string {
	d := strings.TrimSpace(domain)
	if d == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(d)
	if err != nil {
		ascii, aErr := idna.Lookup.ToASCII(d)
		if aErr != nil || ascii == "" {
			return strings.ToLower(d)
		}
		return strings.ToLower(ascii)
	}
	ascii, aErr := idna.Lookup.ToASCII(host)
	if aErr != nil || ascii == "" {
		ascii = host
	}
	return strings.ToLower(net.JoinHostPort(ascii, port))
}

func (s *Service) resolveKeyOwner(ctx context.Context, keyID string, forceRefresh, allowTombstone bool) (*store.RemoteActor, error) {
	if !forceRefresh {
		if ra, err := s.Store.GetRemoteActorByKeyID(ctx, keyID); err == nil && ra.PublicKeyPEM != "" {
			return ra, nil
		}
	}
	keyDocURI := keyID
	if idx := strings.Index(keyDocURI, "#"); idx > 0 {
		keyDocURI = keyDocURI[:idx]
	}
	// Fragment-style key IDs are "<actor>#main-key" (serving the full actor document with "inbox");
	// path-style key IDs are "<actor>/main-key" (which may serve a standalone key document whose owner is the actor).
	doc, finalURL, statusCode, err := s.fetchJSONWithStatus(ctx, keyDocURI, allowTombstone)
	if err != nil {
		return nil, err
	}
	if statusCode == http.StatusGone {
		if ra, ok := parseTombstoneKeyOwner(keyDocURI, keyID, doc, finalURL); ok {
			return ra, nil
		}
		return nil, &httpStatusError{URL: keyDocURI, StatusCode: http.StatusGone}
	}
	var ra *store.RemoteActor
	if _, hasInbox := doc["inbox"]; hasInbox {
		docID, _ := doc["id"].(string)
		if docID != "" && stripFragment(finalURL) != stripFragment(docID) {
			if err := sameHost(docID, finalURL); err != nil {
				return nil, fmt.Errorf("key document actor id: %w", err)
			}
			ra, err = s.FetchRemoteActor(ctx, docID, true)
			if err != nil {
				return nil, err
			}
		} else {
			ra, err = s.parseAndStoreRemoteActor(ctx, keyDocURI, doc, finalURL)
			if err != nil {
				return nil, err
			}
		}
	} else {
		owner, _ := doc["owner"].(string)
		if pk, ok := doc["publicKey"].(map[string]any); ok && owner == "" {
			owner, _ = pk["owner"].(string)
		}
		if owner == "" {
			return nil, errors.New("key document has no owner")
		}
		if err := sameHost(owner, finalURL); err != nil {
			return nil, fmt.Errorf("key owner: %w", err)
		}
		ra, err = s.FetchRemoteActor(ctx, owner, true)
		if err != nil {
			return nil, err
		}
	}
	if ra.PublicKeyID != keyID {
		return nil, fmt.Errorf("actor %s does not publish key %s", ra.URI, keyID)
	}
	return ra, nil
}

func parseTombstoneKeyOwner(keyDocURI, keyID string, doc map[string]any, finalURL string) (*store.RemoteActor, bool) {
	if doc == nil || !slices.Contains(objectTypes(doc["type"]), "Tombstone") {
		return nil, false
	}
	id, _ := doc["id"].(string)
	if id == "" {
		id = keyDocURI
	}
	if sameHost(id, finalURL) != nil || sameHost(keyID, id) != nil {
		return nil, false
	}
	normFinal := stripFragment(finalURL)
	normID := stripFragment(id)
	if normFinal != normID && normFinal != strings.TrimSuffix(normID, "/")+"/main-key" {
		return nil, false
	}
	pk, ok := doc["publicKey"].(map[string]any)
	if !ok {
		return nil, false
	}
	pubKeyID, _ := pk["id"].(string)
	pubKeyPEM, _ := pk["publicKeyPem"].(string)
	owner, _ := pk["owner"].(string)
	if pubKeyID != keyID || strings.TrimSpace(pubKeyPEM) == "" {
		return nil, false
	}
	if owner != "" && owner != id {
		return nil, false
	}
	u, _ := url.Parse(id)
	dom := ""
	if u != nil {
		dom = u.Host
	}
	return &store.RemoteActor{
		URI:          id,
		Domain:       dom,
		PublicKeyID:  pubKeyID,
		PublicKeyPEM: pubKeyPEM,
	}, true
}

// FetchRemoteActor fetches and caches a remote ActivityPub actor JSON-LD document.
func (s *Service) FetchRemoteActor(ctx context.Context, actorURI string, forceRefresh bool) (*store.RemoteActor, error) {
	if !forceRefresh {
		if cached, err := s.Store.GetRemoteActorByURI(ctx, actorURI); err == nil && time.Since(cached.FetchedAt) < 1*time.Hour {
			return cached, nil
		}
	}
	doc, finalURL, err := s.fetchJSON(ctx, actorURI)
	if err != nil {
		return nil, err
	}
	return s.parseAndStoreRemoteActor(ctx, actorURI, doc, finalURL)
}

func (s *Service) parseAndStoreRemoteActor(ctx context.Context, actorURI string, doc map[string]any, finalURL string) (*store.RemoteActor, error) {
	id, _ := doc["id"].(string)
	if id == "" {
		id = actorURI
	}
	// The document must be served by the exact canonical URI it claims (modulo fragment and scheme/host case),
	// preventing both cross-host and same-host actor impersonation.
	if err := sameHost(id, finalURL); err != nil {
		return nil, fmt.Errorf("remote actor %s: %w", actorURI, err)
	}
	if stripFragment(finalURL) != stripFragment(id) {
		return nil, fmt.Errorf("remote actor %s: canonical id %q does not match final URL %q", actorURI, id, finalURL)
	}
	inbox, _ := doc["inbox"].(string)
	if inbox == "" {
		return nil, errors.New("remote actor missing inbox")
	}
	sharedInbox := ""
	if eps, ok := doc["endpoints"].(map[string]any); ok {
		sharedInbox, _ = eps["sharedInbox"].(string)
	}
	pubKeyID, pubKeyPEM := "", ""
	if pk, ok := doc["publicKey"].(map[string]any); ok {
		pubKeyID, _ = pk["id"].(string)
		pubKeyPEM, _ = pk["publicKeyPem"].(string)
		if owner, _ := pk["owner"].(string); owner != "" && owner != id {
			return nil, fmt.Errorf("remote actor %s: publicKey.owner %s does not match id", id, owner)
		}
		if pubKeyID != "" {
			if err := sameHost(pubKeyID, id); err != nil {
				return nil, fmt.Errorf("remote actor %s publicKey.id: %w", id, err)
			}
		}
	}
	u, _ := url.Parse(id)
	domain := ""
	if u != nil {
		domain = u.Host
	}
	prefUser, _ := doc["preferredUsername"].(string)
	name, _ := doc["name"].(string)
	if name == "" {
		name = prefUser
	}
	handle := ""
	if prefUser != "" && domain != "" {
		handle = strings.ToLower(fmt.Sprintf("@%s@%s", prefUser, domain))
	}
	// Preserve a previously WebFinger-verified split-domain handle (e.g. @alice@example.com
	// hosted on ap.example.com) across subsequent actor/key refreshes.
	if existing, err := s.Store.GetRemoteActorByURI(ctx, id); err == nil && existing != nil && existing.Handle != "" {
		exUser, exDom := splitHandle(existing.Handle)
		if prefUser != "" && strings.EqualFold(exUser, prefUser) && exDom != "" && !strings.EqualFold(exDom, domain) {
			handle = existing.Handle
		}
	}
	types := objectTypes(doc["type"])
	isBot := slices.Contains(types, "Service") || slices.Contains(types, "Application")
	profileURL := extractActorProfileURL(doc["url"])

	ra := &store.RemoteActor{
		URI:            id,
		ProfileURL:     profileURL,
		Handle:         handle,
		Domain:         domain,
		DisplayName:    name,
		InboxURI:       inbox,
		SharedInboxURI: sharedInbox,
		PublicKeyID:    pubKeyID,
		PublicKeyPEM:   pubKeyPEM,
		IsBot:          isBot,
		FetchedAt:      time.Now().UTC(),
	}
	_ = s.Store.UpsertRemoteActor(ctx, ra)
	return ra, nil
}

// extractActorProfileURL extracts an HTTP(S) profile URL from an ActivityPub Actor's `url`
// property, which may be a plain string, a Link object, or a list of strings/Link objects.
func extractActorProfileURL(raw any) string {
	validHTTP := func(candidate string) string {
		s := strings.TrimSpace(candidate)
		if s == "" {
			return ""
		}
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return ""
		}
		return s
	}
	switch v := raw.(type) {
	case string:
		return validHTTP(v)
	case map[string]any:
		href, _ := v["href"].(string)
		return validHTTP(href)
	case []any:
		fallback := ""
		for _, item := range v {
			switch it := item.(type) {
			case string:
				if u := validHTTP(it); u != "" && fallback == "" {
					fallback = u
				}
			case map[string]any:
				href, _ := it["href"].(string)
				u := validHTTP(href)
				if u == "" {
					continue
				}
				mediaType, _ := it["mediaType"].(string)
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(mediaType)), "text/html") {
					return u
				}
				if fallback == "" {
					fallback = u
				}
			}
		}
		return fallback
	default:
		return ""
	}
}

func (s *Service) resolveLocalActorFromURIOrHandle(ctx context.Context, uri, fallbackHandle string) *store.Actor {
	if fallbackHandle != "" {
		if a, err := s.Store.GetActorByHandle(ctx, fallbackHandle); err == nil {
			return a
		}
	}
	for _, prefix := range []string{s.Cfg.BaseURL() + "/users/", s.Cfg.BaseURL() + "/@"} {
		if strings.HasPrefix(uri, prefix) {
			rest := strings.TrimPrefix(uri, prefix)
			if idx := strings.IndexAny(rest, "/#?"); idx >= 0 {
				rest = rest[:idx]
			}
			if a, err := s.Store.GetActorByHandle(ctx, rest); err == nil {
				return a
			}
		}
	}
	return nil
}

// resolveLocalNoteURI recognizes canonical local note URIs (/users/{handle}/notes/{id}),
// migrated legacy status URIs (/users/{handle}/statuses/{id}), and browser legacy permalinks
// (/@{handle}/statuses/{id}), returning the canonical URI and owning local actor when matched.
func (s *Service) resolveLocalNoteURI(ctx context.Context, rawURI string) (string, *store.Actor) {
	base := s.Cfg.BaseURL()
	if !strings.HasPrefix(rawURI, base+"/") {
		return "", nil
	}
	rel := strings.TrimPrefix(rawURI, base)
	if idx := strings.IndexAny(rel, "#?"); idx >= 0 {
		rel = rel[:idx]
	}
	parts := strings.Split(strings.Trim(rel, "/"), "/")
	var handle, noteID, canonical string
	switch {
	case len(parts) == 4 && parts[0] == "users" && (parts[2] == "notes" || parts[2] == "statuses"):
		handle = strings.ToLower(strings.TrimSpace(parts[1]))
		noteID = strings.TrimSpace(parts[3])
		canonical = fmt.Sprintf("%s/users/%s/%s/%s", base, handle, parts[2], noteID)
	case len(parts) == 3 && strings.HasPrefix(parts[0], "@") && parts[1] == "statuses":
		handle = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(parts[0], "@")))
		noteID = strings.TrimSpace(parts[2])
		canonical = fmt.Sprintf("%s/users/%s/statuses/%s", base, handle, noteID)
	default:
		return "", nil
	}
	if handle == "" || noteID == "" {
		return "", nil
	}
	actor, _ := s.Store.GetActorByHandle(ctx, handle)
	return canonical, actor
}

const inboundMentionsBackfillKey = "backfill.inbound_mentions_v1"

// RepairInboundNotes runs a one-time idempotent repair of existing inbound notes so notes
// ingested before inline-HTML stripping and Mention-tag extraction have clean content_text and mentions.
func (s *Service) RepairInboundNotes(ctx context.Context) (int, error) {
	if state, err := s.Store.GetInstanceState(ctx, inboundMentionsBackfillKey); err == nil && state == "done" {
		return 0, nil
	}
	notes, err := s.Store.ListInboundNotes(ctx)
	if err != nil {
		return 0, err
	}
	updated := 0
	remoteCache := make(map[string]*store.RemoteActor)
	for _, n := range notes {
		plain := n.ContentText
		if n.ContentHTML != "" {
			if stripped := StripHTML(n.ContentHTML); stripped != "" {
				plain = stripped
			}
		}
		var obj map[string]any
		if n.RawActivityJSON != "" {
			var act map[string]any
			if json.Unmarshal([]byte(n.RawActivityJSON), &act) == nil {
				if inner, ok := act["object"].(map[string]any); ok {
					obj = inner
				} else if act["type"] == "Note" {
					obj = act
				}
			}
		}
		ra, cached := remoteCache[n.ActorURI]
		if !cached {
			ra, _ = s.Store.GetRemoteActorByURI(ctx, n.ActorURI)
			remoteCache[n.ActorURI] = ra
		}
		mentions := s.extractInboundMentions(ctx, obj, ra, plain)
		if n.RawActivityJSON == "" && len(n.Mentions) > 0 {
			if merged, err := normalizeMentions(n.Mentions, mentions); err == nil {
				mentions = merged
			} else {
				mentions = n.Mentions
			}
		}
		if plain != n.ContentText || !equalStringSlices(mentions, n.Mentions) {
			if err := s.Store.UpdateInboundNoteParsed(ctx, n.ID, plain, mentions); err != nil {
				return updated, err
			}
			updated++
		}
	}
	if err := s.Store.SetInstanceState(ctx, inboundMentionsBackfillKey, "done"); err != nil {
		return updated, err
	}
	return updated, nil
}

func (s *Service) extractInboundMentions(ctx context.Context, obj map[string]any, remote *store.RemoteActor, plainText string) []string {
	seen := map[string]bool{}
	var out []string
	addCanon := func(raw string) {
		if len(out) >= 64 || strings.TrimSpace(raw) == "" {
			return
		}
		ph, err := governance.ParseFediverseHandle(raw)
		if err != nil {
			return
		}
		canon := ph.Canonical()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}

	senderDomain := remoteAccountDomain(remote)
	if obj != nil {
		for _, tm := range collectObjectMaps(obj["tag"]) {
			if tm["type"] != "Mention" {
				continue
			}
			href, _ := tm["href"].(string)
			href = strings.TrimSpace(href)
			name, _ := tm["name"].(string)
			name = strings.TrimSpace(name)

			if href != "" {
				if a := s.resolveLocalActorFromURIOrHandle(ctx, href, ""); a != nil {
					addCanon(s.Cfg.FullHandle(a.Handle))
					continue
				}
				if ra, err := s.Store.GetRemoteActorByURI(ctx, href); err == nil && ra != nil && ra.Handle != "" {
					addCanon(ra.Handle)
					continue
				}
			}
			if name != "" {
				if ph, err := governance.ParseFediverseHandle(name); err == nil {
					addCanon(ph.Canonical())
					continue
				}
				bare := strings.TrimPrefix(name, "@")
				if bare != "" && !strings.Contains(bare, "@") {
					if dom := mentionDomainFromHrefOrSender(href, remote, senderDomain); dom != "" {
						addCanon("@" + bare + "@" + dom)
						continue
					}
				}
			}
			if href != "" {
				if user, dom := parseActorURIFallbackHandle(href, remote, senderDomain); user != "" && dom != "" {
					addCanon("@" + user + "@" + dom)
				}
			}
		}
	}
	for _, m := range extractMentions(plainText) {
		addCanon(m)
	}
	return out
}

func remoteAccountDomain(remote *store.RemoteActor) string {
	if remote == nil {
		return ""
	}
	if remote.Handle != "" {
		if _, dom := splitHandle(remote.Handle); dom != "" {
			return dom
		}
	}
	return strings.ToLower(strings.TrimSpace(remote.Domain))
}

func mentionDomainFromHrefOrSender(href string, remote *store.RemoteActor, senderDomain string) string {
	if href != "" {
		if u, err := url.Parse(href); err == nil && u.Host != "" {
			if remote != nil && remote.Domain != "" && strings.EqualFold(u.Host, remote.Domain) && senderDomain != "" {
				return senderDomain
			}
			return strings.ToLower(u.Host)
		}
	}
	return senderDomain
}

func parseActorURIFallbackHandle(href string, remote *store.RemoteActor, senderDomain string) (string, string) {
	u, err := url.Parse(href)
	if err != nil || u.Host == "" {
		return "", ""
	}
	dom := mentionDomainFromHrefOrSender(href, remote, senderDomain)
	p := strings.Trim(u.Path, "/")
	switch {
	case strings.HasPrefix(p, "users/"):
		rest := strings.TrimPrefix(p, "users/")
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			rest = rest[:idx]
		}
		return rest, dom
	case strings.HasPrefix(p, "@"):
		rest := strings.TrimPrefix(p, "@")
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			rest = rest[:idx]
		}
		return rest, dom
	}
	return "", ""
}

func collectObjectMaps(v any) []map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return []map[string]any{x}
	case []any:
		out := make([]map[string]any, 0, len(x))
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// HandleBlockedOrSandboxed reports whether a local actor's governance rejects notes or follows from remote.
// For split-domain actors, both the actor's host domain (remote.Domain) and account domain (from remote.Handle)
// are checked against BlockedDomains/AllowedDomains, and both remote.Handle and @<user>@<remote.Domain>
// are checked against BlockedHandles.
func HandleBlockedOrSandboxed(local *store.Actor, remote *store.RemoteActor) bool {
	if local == nil || remote == nil {
		return false
	}
	if governance.HandleBlocked(local.Governance, remote.Handle) {
		return true
	}
	u, handleDom := splitHandle(remote.Handle)
	if u != "" && remote.Domain != "" && !strings.EqualFold(handleDom, remote.Domain) {
		if governance.HandleBlocked(local.Governance, "@"+u+"@"+remote.Domain) {
			return true
		}
	}
	if remote.Domain == "" && handleDom == "" {
		return true
	}
	if remote.Domain != "" && !governance.DomainAllowed(local.Governance, remote.Domain) {
		return true
	}
	if handleDom != "" && !strings.EqualFold(handleDom, remote.Domain) && !governance.DomainAllowed(local.Governance, handleDom) {
		return true
	}
	return false
}

// localDeliveryBlocked reports whether a local recipient's governance explicitly blocks a same-instance
// local sender via BlockedHandles or BlockedDomains. Same-instance local senders are exempt from
// AllowedDomains so external federation sandboxing does not break intra-instance messaging.
func (s *Service) localDeliveryBlocked(local *store.Actor, sender *store.RemoteActor) bool {
	if local == nil || sender == nil {
		return false
	}
	if governance.HandleBlocked(local.Governance, sender.Handle) {
		return true
	}
	u, handleDom := splitHandle(sender.Handle)
	if u != "" && sender.Domain != "" && !strings.EqualFold(handleDom, sender.Domain) {
		if governance.HandleBlocked(local.Governance, "@"+u+"@"+sender.Domain) {
			return true
		}
	}
	for _, bd := range local.Governance.BlockedDomains {
		if sender.Domain != "" && governance.DomainMatches(bd, sender.Domain) {
			return true
		}
		if handleDom != "" && !strings.EqualFold(handleDom, sender.Domain) && governance.DomainMatches(bd, handleDom) {
			return true
		}
	}
	return false
}

// --- Helpers ---

func FormatPlainTextAsHTML(text string) string {
	return FormatNoteHTML(text, nil)
}

// FormatNoteHTML converts plain text into Mastodon/ActivityPub-compatible HTML, wrapping any
// resolved @user@domain mentions in standard h-card microformat links so remote Fediverse clients
// render clickable @username mentions instead of raw plain text.
func FormatNoteHTML(text string, mentionHrefs map[string]string) string {
	trimmed := strings.TrimSpace(text)
	escapeChunk := func(chunk string) string {
		return strings.ReplaceAll(html.EscapeString(chunk), "\n", "<br/>")
	}
	if len(mentionHrefs) == 0 {
		return "<p>" + escapeChunk(trimmed) + "</p>"
	}

	matches := mentionRE.FindAllStringSubmatchIndex(trimmed, -1)
	if len(matches) == 0 {
		return "<p>" + escapeChunk(trimmed) + "</p>"
	}

	var b strings.Builder
	b.Grow(len(trimmed) + 64)
	b.WriteString("<p>")
	last := 0
	for _, idx := range matches {
		if len(idx) < 4 {
			continue
		}
		mStart, mEnd := idx[2], idx[3]
		if mStart < last {
			continue
		}
		// Avoid rewriting mentions embedded inside URL paths like https://host/@user@domain.
		if mStart > 0 && trimmed[mStart-1] == '/' {
			continue
		}
		rawMention := trimmed[mStart:mEnd]
		ph, err := governance.ParseFediverseHandle(rawMention)
		if err != nil {
			continue
		}
		href := strings.TrimSpace(mentionHrefs[ph.Canonical()])
		if href == "" || (!strings.HasPrefix(href, "https://") && !strings.HasPrefix(href, "http://")) {
			continue
		}
		b.WriteString(escapeChunk(trimmed[last:mStart]))
		b.WriteString(`<span class="h-card" translate="no"><a href="`)
		b.WriteString(html.EscapeString(href))
		b.WriteString(`" class="u-url mention">@<span>`)
		b.WriteString(html.EscapeString(ph.User))
		b.WriteString(`</span></a></span>`)
		last = mEnd
	}
	b.WriteString(escapeChunk(trimmed[last:]))
	b.WriteString("</p>")
	return b.String()
}

// StripHTML converts sanitized ActivityPub HTML into normalized plain text, inserting spaces at
// block/break boundaries while stripping inline tags (such as Mastodon's @<span>handle</span>
// and invisible/ellipsis link spans) without introducing stray spaces inside tokens.
func StripHTML(raw string) string {
	if raw == "" {
		return ""
	}
	s := blockHTMLTagRE.ReplaceAllString(raw, " ")
	s = htmlTagRE.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	return strings.TrimSpace(whitespace.ReplaceAllString(s, " "))
}

func extractMentions(text string) []string {
	cleaned := inlineURLRE.ReplaceAllString(text, " ")
	submatches := mentionRE.FindAllStringSubmatch(cleaned, -1)
	seen := map[string]bool{}
	var out []string
	for _, sm := range submatches {
		if len(sm) < 2 {
			continue
		}
		ph, err := governance.ParseFediverseHandle(sm[1])
		if err != nil {
			continue
		}
		canon := ph.Canonical()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	return out
}

func normalizeMentions(explicit, extracted []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, m := range explicit {
		if strings.TrimSpace(m) == "" {
			continue
		}
		ph, err := governance.ParseFediverseHandle(m)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid mention handle %q", governance.ErrForbidden, m)
		}
		canon := ph.Canonical()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	for _, m := range extracted {
		ph, err := governance.ParseFediverseHandle(m)
		if err != nil {
			continue
		}
		canon := ph.Canonical()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	return out, nil
}

func splitHandle(raw string) (user, domain string) {
	ph, err := governance.ParseFediverseHandle(raw)
	if err != nil {
		return "", ""
	}
	return ph.User, ph.HostPort
}

func recipientsForVisibility(actorURI, vis string, mentions []string) (to []string, cc []string) {
	followers := actorURI + "/followers"
	switch vis {
	case "public":
		to = []string{PublicCollection}
		cc = append([]string{followers}, mentions...)
	case "unlisted":
		to = []string{followers}
		cc = append([]string{PublicCollection}, mentions...)
	case "followers":
		to = []string{followers}
		cc = mentions
	case "direct":
		to = mentions
		cc = []string{}
	}
	return to, cc
}

func isPublicCollectionURI(u string) bool {
	switch strings.TrimSpace(u) {
	case PublicCollection, "http://www.w3.org/ns/activitystreams#Public", "as:Public", "Public":
		return true
	default:
		return false
	}
}

func inferVisibility(obj, act map[string]any, remoteActorURI string) string {
	var to, cc, bto, bcc []string
	if obj != nil {
		to = append(to, collectIRIs(obj["to"])...)
		cc = append(cc, collectIRIs(obj["cc"])...)
		bto = append(bto, collectIRIs(obj["bto"])...)
		bcc = append(bcc, collectIRIs(obj["bcc"])...)
	}
	if act != nil {
		to = append(to, collectIRIs(act["to"])...)
		cc = append(cc, collectIRIs(act["cc"])...)
		bto = append(bto, collectIRIs(act["bto"])...)
		bcc = append(bcc, collectIRIs(act["bcc"])...)
	}
	for _, u := range to {
		if isPublicCollectionURI(u) {
			return "public"
		}
	}
	for _, u := range cc {
		if isPublicCollectionURI(u) {
			return "unlisted"
		}
	}
	all := make([]string, 0, len(to)+len(cc)+len(bto)+len(bcc))
	all = append(all, to...)
	all = append(all, cc...)
	all = append(all, bto...)
	all = append(all, bcc...)
	for _, u := range all {
		if strings.HasSuffix(u, "/followers") || (remoteActorURI != "" && u == remoteActorURI+"/followers") {
			return "followers"
		}
	}
	return "direct"
}

func unwrapFirstObject(v any) any {
	if arr, ok := v.([]any); ok && len(arr) > 0 {
		return arr[0]
	}
	return v
}

func extractFirstIRI(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		for _, k := range []string{"id", "href", "url"} {
			if s := extractFirstIRI(x[k]); s != "" {
				return s
			}
		}
	case []any:
		for _, item := range x {
			if s := extractFirstIRI(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func collectIRIs(v any) []string {
	switch x := v.(type) {
	case string:
		if s := strings.TrimSpace(x); s != "" {
			return []string{s}
		}
	case map[string]any:
		if s := extractFirstIRI(x); s != "" {
			return []string{s}
		}
	case []any:
		var out []string
		for _, item := range x {
			if s := extractFirstIRI(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func objectTypes(v any) []string {
	switch x := v.(type) {
	case string:
		if s := strings.TrimSpace(x); s != "" {
			return []string{s}
		}
	case []any:
		var out []string
		for _, item := range x {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
		return out
	}
	return nil
}

func isSupportedStatusType(v any) (string, bool) {
	for _, t := range objectTypes(v) {
		switch t {
		case "Note", "Article", "Page", "Question":
			return t, true
		}
	}
	return "", false
}

func extractStatusHTML(obj map[string]any, primaryType string) string {
	if obj == nil {
		return ""
	}
	rawHTML, _ := obj["content"].(string)
	if strings.TrimSpace(rawHTML) == "" {
		if cm, ok := obj["contentMap"].(map[string]any); ok && len(cm) > 0 {
			for _, preferred := range []string{"en", "und"} {
				if s, ok := cm[preferred].(string); ok && strings.TrimSpace(s) != "" {
					rawHTML = s
					break
				}
			}
			if strings.TrimSpace(rawHTML) == "" {
				keys := make([]string, 0, len(cm))
				for k := range cm {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if s, ok := cm[k].(string); ok && strings.TrimSpace(s) != "" {
						rawHTML = s
						break
					}
				}
			}
		}
	}
	if primaryType == "Article" || primaryType == "Page" {
		if title, _ := obj["name"].(string); strings.TrimSpace(title) != "" {
			trimmedTitle := strings.TrimSpace(title)
			if !strings.Contains(StripHTML(rawHTML), trimmedTitle) {
				rawHTML = "<p>" + html.EscapeString(trimmedTitle) + "</p>" + rawHTML
			}
		}
	}
	if primaryType == "Question" {
		var opts []string
		for _, item := range append(collectObjectMaps(obj["oneOf"]), collectObjectMaps(obj["anyOf"])...) {
			if name, _ := item["name"].(string); strings.TrimSpace(name) != "" {
				opts = append(opts, strings.TrimSpace(name))
			}
		}
		if len(opts) > 0 {
			var b strings.Builder
			b.WriteString(rawHTML)
			for _, opt := range opts {
				b.WriteString("<p>• ")
				b.WriteString(html.EscapeString(opt))
				b.WriteString("</p>")
			}
			rawHTML = b.String()
		}
	}
	return rawHTML
}

func collectStringSlice(v any) []string {
	return collectIRIs(v)
}

// WriteJSON writes a JSON response with custom Content-Type.
func WriteJSON(w http.ResponseWriter, status int, contentType string, payload any) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// ReadBodyWithLimit reads an HTTP request body up to maxBytes.
func ReadBodyWithLimit(r io.Reader, maxBytes int64) ([]byte, error) {
	return httpclient.ReadBounded(r, maxBytes)
}

// fetchJSON GETs an ActivityPub JSON document (signed with a local actor's RSA key when available,
// required by Authorized-Fetch servers) and returns it with the final URL after redirects.
func (s *Service) fetchJSON(ctx context.Context, uri string) (map[string]any, string, error) {
	doc, finalURL, _, err := s.fetchJSONWithStatus(ctx, uri, false)
	return doc, finalURL, err
}

func (s *Service) fetchJSONWithStatus(ctx context.Context, uri string, allow410 bool) (map[string]any, string, int, error) {
	const maxRedirects = 5
	requireHTTPS := s.Cfg != nil && !s.Cfg.AllowPrivateFederation && s.Cfg.Scheme == "https"
	client := s.noRedirectClient
	if client == nil {
		if s.Client != nil {
			c := *s.Client
			c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			client = &c
		} else {
			client = httpclient.NewSafeClient(httpclient.Options{
				Timeout:      15 * time.Second,
				AllowPrivate: s.Cfg != nil && s.Cfg.AllowPrivateFederation,
				RequireHTTPS: requireHTTPS,
				NoRedirects:  true,
			})
		}
	}

	currentURL := uri
	for hop := 0; hop <= maxRedirects; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, currentURL, nil)
		if err != nil {
			return nil, "", 0, err
		}
		req.Header.Set("Accept", "application/activity+json, application/ld+json")
		req.Header.Set("User-Agent", fmt.Sprintf("AegisPub/1.0 (+%s)", s.Cfg.BaseURL()))
		s.signOutboundGet(ctx, req)

		resp, err := client.Do(req)
		if err != nil {
			return nil, "", 0, err
		}

		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			loc := strings.TrimSpace(resp.Header.Get("Location"))
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
			_ = resp.Body.Close()
			if loc == "" {
				return nil, "", resp.StatusCode, &httpStatusError{URL: currentURL, StatusCode: resp.StatusCode}
			}
			if hop == maxRedirects {
				return nil, "", resp.StatusCode, errors.New("ssrf: too many redirects")
			}
			nextURL, err := req.URL.Parse(loc)
			if err != nil {
				return nil, "", resp.StatusCode, fmt.Errorf("invalid redirect location %q: %w", loc, err)
			}
			if nextURL.Scheme != "http" && nextURL.Scheme != "https" {
				return nil, "", resp.StatusCode, fmt.Errorf("ssrf: redirect to unsupported scheme %q blocked", nextURL.Scheme)
			}
			if requireHTTPS && nextURL.Scheme != "https" {
				return nil, "", resp.StatusCode, fmt.Errorf("ssrf: redirect to non-https scheme %q blocked", nextURL.Scheme)
			}
			currentURL = nextURL.String()
			continue
		}

		body, readErr := httpclient.ReadBounded(resp.Body, 512<<10)
		_ = resp.Body.Close()
		status := resp.StatusCode
		if status != http.StatusOK && !(allow410 && status == http.StatusGone) {
			if status != http.StatusNotFound && status != http.StatusGone {
				slog.WarnContext(ctx, "remote activitypub fetch failed",
					"uri", currentURL,
					"status", status,
					"content_type", resp.Header.Get("Content-Type"),
				)
			}
			return nil, "", status, &httpStatusError{URL: currentURL, StatusCode: status}
		}
		if readErr != nil {
			slog.WarnContext(ctx, "remote activitypub fetch body read failed",
				"uri", currentURL,
				"content_type", resp.Header.Get("Content-Type"),
				"error", readErr.Error(),
			)
			return nil, "", status, readErr
		}
		if !isJSONMediaType(resp.Header.Get("Content-Type")) {
			if status == http.StatusGone {
				return nil, "", status, &httpStatusError{URL: currentURL, StatusCode: status}
			}
			slog.WarnContext(ctx, "remote activitypub fetch non-json content-type",
				"uri", currentURL,
				"content_type", resp.Header.Get("Content-Type"),
			)
			return nil, "", status, fmt.Errorf("fetch %s returned non-JSON content-type %q", currentURL, resp.Header.Get("Content-Type"))
		}
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			if status == http.StatusGone {
				return nil, "", status, &httpStatusError{URL: currentURL, StatusCode: status}
			}
			slog.WarnContext(ctx, "remote activitypub fetch invalid json",
				"uri", currentURL,
				"content_type", resp.Header.Get("Content-Type"),
				"error", err.Error(),
			)
			return nil, "", status, err
		}
		return doc, resp.Request.URL.String(), status, nil
	}
	return nil, "", 0, errors.New("ssrf: too many redirects")
}

// InvalidateSigningKeyCache clears the cached outbound HTTP Signature key so rotated,
// paused, suspended, or retired actors are no longer used for Authorized-Fetch GET signing.
func (s *Service) InvalidateSigningKeyCache() {
	s.outboundSignMu.Lock()
	s.outboundActorID = ""
	s.outboundKeyID = ""
	s.outboundPubPEM = ""
	s.outboundKey = nil
	s.outboundKeyExp = time.Time{}
	s.outboundSignMu.Unlock()
}

// signOutboundGet signs an outbound ActivityPub GET request using a cached active local actor's RSA key
// so servers running Authorized Fetch accept the request.
func (s *Service) signOutboundGet(ctx context.Context, req *http.Request) {
	if s.Sealer == nil || s.Store == nil {
		return
	}
	now := time.Now().UTC()
	s.outboundSignMu.RLock()
	actorID, keyID, pubPEM, key, exp := s.outboundActorID, s.outboundKeyID, s.outboundPubPEM, s.outboundKey, s.outboundKeyExp
	s.outboundSignMu.RUnlock()

	if key != nil && actorID != "" && keyID != "" && now.Before(exp) {
		stillActive := false
		if a, err := s.Store.GetActorByID(ctx, actorID); err == nil && a != nil &&
			a.Status == "active" && a.PublicKeyURI == keyID && a.RSAPublicKeyPEM == pubPEM {
			stillActive = true
		}
		if stillActive {
			_ = crypto.SignRequest(req, nil, keyID, key, now)
			return
		}
		s.InvalidateSigningKeyCache()
	}

	actors, err := s.Store.ListActors(ctx, "", "active", 1)
	if err != nil || len(actors) == 0 {
		return
	}
	actor := actors[0]
	if actor.Status != "active" {
		return
	}
	privPEM, err := s.Sealer.Open(actor.RSAPrivateKeyEnc, actor.ID)
	if err != nil {
		return
	}
	privKey, err := crypto.ParseRSAPrivateKey(string(privPEM))
	if err != nil {
		return
	}
	s.outboundSignMu.Lock()
	s.outboundActorID = actor.ID
	s.outboundKeyID = actor.PublicKeyURI
	s.outboundPubPEM = actor.RSAPublicKeyPEM
	s.outboundKey = privKey
	s.outboundKeyExp = now.Add(5 * time.Minute)
	s.outboundSignMu.Unlock()

	_ = crypto.SignRequest(req, nil, actor.PublicKeyURI, privKey, now)
}

func (s *Service) isRemoteActorBlocked(ctx context.Context, remote *store.RemoteActor) bool {
	if remote == nil {
		return false
	}
	if blocked, _ := s.Store.IsRemoteActorBlocked(ctx, remote.URI, remote.Handle); blocked {
		return true
	}
	if remote.Domain != "" && remote.Handle != "" {
		if u, d := splitHandle(remote.Handle); u != "" && !strings.EqualFold(d, remote.Domain) {
			if blocked, _ := s.Store.IsRemoteActorBlocked(ctx, remote.URI, "@"+u+"@"+remote.Domain); blocked {
				return true
			}
		}
	}
	return false
}

func conversationMatchesAuthority(convURI string, remote *store.RemoteActor) bool {
	if convURI == "" || remote == nil {
		return false
	}
	allowedDomain := func(cand string) bool {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			return false
		}
		if remote.Domain != "" && strings.EqualFold(cand, remote.Domain) {
			return true
		}
		if _, handleDom := splitHandle(remote.Handle); handleDom != "" && strings.EqualFold(cand, handleDom) {
			return true
		}
		return false
	}
	lower := strings.ToLower(convURI)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(convURI)
		if err != nil || u.Host == "" {
			return false
		}
		return allowedDomain(u.Host)
	}
	if strings.HasPrefix(lower, "tag:") {
		rest := convURI[4:]
		comma := strings.IndexByte(rest, ',')
		if comma <= 0 {
			return false
		}
		authority := rest[:comma]
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			authority = authority[at+1:]
		}
		return allowedDomain(authority)
	}
	return false
}

// sameHost returns an error unless both URIs parse and share the same host (normalizing default HTTP/HTTPS ports).
func sameHost(a, b string) error {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil || ua.Host == "" || ub.Host == "" ||
		!strings.EqualFold(normalizeHostPort(ua.Scheme, ua.Host), normalizeHostPort(ub.Scheme, ub.Host)) {
		return fmt.Errorf("host mismatch between %q and %q", a, b)
	}
	return nil
}

func normalizeHostPort(scheme, host string) string {
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		return strings.ToLower(host)
	}
	if (strings.EqualFold(scheme, "https") && p == "443") || (strings.EqualFold(scheme, "http") && p == "80") {
		if strings.Contains(h, ":") {
			return "[" + strings.ToLower(h) + "]"
		}
		return strings.ToLower(h)
	}
	return strings.ToLower(net.JoinHostPort(h, p))
}

func stripFragment(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		if idx := strings.IndexByte(raw, '#'); idx >= 0 {
			return raw[:idx]
		}
		return strings.TrimSpace(raw)
	}
	u.Fragment = ""
	u.RawFragment = ""
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = normalizeHostPort(u.Scheme, u.Host)
	return u.String()
}

func isJSONMediaType(contentType string) bool {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(mediaType)
	if mediaType == "application/json" || mediaType == "application/activity+json" || mediaType == "application/ld+json" {
		return true
	}
	return strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json")
}

func (s *Service) isExternalHTTPURI(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	normHost := normalizeHostPort(u.Scheme, u.Host)
	if strings.EqualFold(normHost, normalizeHostPort(s.Cfg.Scheme, s.Cfg.HostDomain)) ||
		strings.EqualFold(normHost, normalizeHostPort(s.Cfg.Scheme, s.Cfg.AccountDomain)) {
		return false
	}
	return true
}

// attributedToURI extracts the author URI from attributedTo (string, object with id, or array).
func attributedToURI(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case map[string]any:
		id, _ := x["id"].(string)
		return id
	case []any:
		if len(x) == 1 {
			return attributedToURI(x[0])
		}
	}
	return ""
}

func extractInboundAttachments(raw any) []store.NoteAttachment {
	items := collectObjectMaps(raw)
	if len(items) == 0 {
		return nil
	}
	var out []store.NoteAttachment
	for _, m := range items {
		u, mt := extractAttachmentURLAndType(m)
		if u == "" || (!strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://")) {
			continue
		}
		isImageType := slices.Contains(objectTypes(m["type"]), "Image")
		if mt != "" {
			if !strings.HasPrefix(strings.ToLower(mt), "image/") {
				continue
			}
		} else if !isImageType {
			if len(objectTypes(m["type"])) > 0 && !slices.Contains(objectTypes(m["type"]), "Document") {
				continue
			}
		}
		alt, _ := m["summary"].(string)
		if strings.TrimSpace(alt) == "" {
			alt, _ = m["name"].(string)
		}
		out = append(out, store.NoteAttachment{
			URL:       u,
			MediaType: mt,
			AltText:   strings.TrimSpace(alt),
		})
		if len(out) == 4 {
			break
		}
	}
	return out
}

func extractAttachmentURLAndType(m map[string]any) (string, string) {
	mt, _ := m["mediaType"].(string)
	mt = strings.TrimSpace(mt)
	rawURL := m["url"]
	if rawURL == nil {
		rawURL = m["href"]
	}
	switch x := rawURL.(type) {
	case string:
		return strings.TrimSpace(x), mt
	case map[string]any:
		u := extractFirstIRI(x)
		if lmt, _ := x["mediaType"].(string); strings.TrimSpace(lmt) != "" {
			mt = strings.TrimSpace(lmt)
		}
		return u, mt
	case []any:
		var fallbackURL, fallbackMT string
		for _, elem := range x {
			switch e := elem.(type) {
			case string:
				if fallbackURL == "" {
					fallbackURL = strings.TrimSpace(e)
					fallbackMT = mt
				}
			case map[string]any:
				u := extractFirstIRI(e)
				if u == "" {
					continue
				}
				lmt, _ := e["mediaType"].(string)
				lmt = strings.TrimSpace(lmt)
				if strings.HasPrefix(strings.ToLower(lmt), "image/") {
					return u, lmt
				}
				if fallbackURL == "" {
					fallbackURL = u
					if lmt != "" {
						fallbackMT = lmt
					} else {
						fallbackMT = mt
					}
				}
			}
		}
		return fallbackURL, fallbackMT
	}
	return "", mt
}
