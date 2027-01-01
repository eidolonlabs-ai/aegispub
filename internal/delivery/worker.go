package delivery

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/httpclient"
	"github.com/eidolonlabs-ai/aegispub/internal/jobs"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/telemetry"
)

// Worker signs and delivers queued outbound ActivityPub activities with bounded global and per-host
// concurrency, a per-host circuit breaker, and exponential backoff (SPEC §7.4).
type Worker struct {
	Store     *store.Store
	Cfg       *config.Config
	Sealer    *crypto.Sealer
	Telemetry *telemetry.Telemetry
	Client    *http.Client

	pool *jobs.Pool[*store.DeliveryJob]
	keys sync.Map // actorID -> signingIdentity
}

// signingIdentity caches an actor's key ID and parsed private key (refreshed every 5 minutes).
type signingIdentity struct {
	keyID   string
	key     *rsa.PrivateKey
	fetched time.Time
}

// NewWorker creates an outbound ActivityPub delivery worker backed by an SSRF-safe HTTP client.
func NewWorker(st *store.Store, cfg *config.Config, sealer *crypto.Sealer, tel *telemetry.Telemetry) *Worker {
	w := &Worker{
		Store:     st,
		Cfg:       cfg,
		Sealer:    sealer,
		Telemetry: tel,
		Client: httpclient.NewSafeClient(httpclient.Options{
			Timeout:      15 * time.Second,
			AllowPrivate: cfg.AllowPrivateFederation,
			RequireHTTPS: !cfg.AllowPrivateFederation && cfg.Scheme == "https",
			NoRedirects:  true,
		}),
	}
	w.pool = &jobs.Pool[*store.DeliveryJob]{
		Concurrency: cfg.DeliveryConcurrency,
		PerHost:     cfg.DeliveryPerHost,
		Claim: func(ctx context.Context, n int) ([]*store.DeliveryJob, error) {
			return st.ClaimDueDeliveryJobs(ctx, n, 2*time.Minute)
		},
		Host:   func(j *store.DeliveryJob) string { return hostOf(j.TargetInbox) },
		Handle: w.handleJob,
		Deferred: func(ctx context.Context, j *store.DeliveryJob, until time.Time) {
			dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			if dErr := st.DeferDeliveryJob(dbCtx, j.ID, until); dErr != nil {
				slog.ErrorContext(dbCtx, "defer delivery job failed", "job_id", j.ID, "error", dErr.Error())
			}
		},
	}
	return w
}

// RunLoop processes outbound deliveries until ctx is cancelled.
func (w *Worker) RunLoop(ctx context.Context) { w.pool.Run(ctx) }

// Wake nudges the outbound delivery worker pool to claim newly enqueued jobs immediately.
func (w *Worker) Wake() {
	if w != nil && w.pool != nil {
		w.pool.Wake()
	}
}

// ProcessBatch synchronously delivers everything currently due (tests and one-shot tools).
func (w *Worker) ProcessBatch(ctx context.Context, _ int) (int, error) { return w.pool.Drain(ctx) }

const deferDeliveryInterval = 5 * time.Minute

func (w *Worker) done(ctx context.Context, job *store.DeliveryJob, err error) {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()

	if errors.Is(err, errDeferDelivery) {
		if dErr := w.Store.DeferDeliveryJob(dbCtx, job.ID, time.Now().UTC().Add(deferDeliveryInterval)); dErr != nil {
			slog.ErrorContext(dbCtx, "defer delivery job failed", "job_id", job.ID, "error", dErr.Error())
		}
		return
	}
	if err != nil && ctx.Err() != nil && errors.Is(err, context.Canceled) {
		if dErr := w.Store.DeferDeliveryJob(dbCtx, job.ID, time.Now().UTC()); dErr != nil {
			slog.ErrorContext(dbCtx, "defer delivery job on cancel failed", "job_id", job.ID, "error", dErr.Error())
		}
		return
	}
	if err == nil {
		if cErr := w.Store.CompleteDeliveryJob(dbCtx, job.ID); cErr != nil {
			slog.ErrorContext(dbCtx, "complete delivery job failed", "job_id", job.ID, "error", cErr.Error())
		}
		if w.Telemetry != nil && w.Telemetry.Metrics != nil {
			w.Telemetry.Metrics.OutboundDelivered.Add(dbCtx, 1)
		}
		return
	}
	if w.Telemetry != nil && w.Telemetry.Metrics != nil {
		w.Telemetry.Metrics.OutboundFailed.Add(dbCtx, 1, metric.WithAttributes(
			attribute.Bool("permanent", jobs.IsPermanent(err)),
		))
	}
	next := job.Attempt + 1
	if jobs.IsPermanent(err) || next >= job.MaxAttempts {
		slog.ErrorContext(dbCtx, "delivery dead-lettered", "job_id", job.ID, "inbox", job.TargetInbox, "attempt", next, "error", err.Error())
		if fErr := w.Store.FailDeliveryJob(dbCtx, job.ID, next, time.Now().UTC(), "dead_letter", err.Error()); fErr != nil {
			slog.ErrorContext(dbCtx, "fail delivery job (dead_letter) update failed", "job_id", job.ID, "error", fErr.Error())
		}
		return
	}
	backoff := time.Duration(10*(1<<min(next, 10))) * time.Second
	if backoff > 6*time.Hour {
		backoff = 6 * time.Hour
	}
	slog.WarnContext(dbCtx, "delivery failed, will retry", "job_id", job.ID, "inbox", job.TargetInbox, "attempt", next, "retry_in", backoff.String(), "error", err.Error())
	if fErr := w.Store.FailDeliveryJob(dbCtx, job.ID, next, time.Now().UTC().Add(backoff), "pending", err.Error()); fErr != nil {
		slog.ErrorContext(dbCtx, "fail delivery job (retry) update failed", "job_id", job.ID, "error", fErr.Error())
	}
}

func (w *Worker) privateKey(ctx context.Context, actorID string) (string, *rsa.PrivateKey, error) {
	if v, ok := w.keys.Load(actorID); ok {
		if id := v.(signingIdentity); time.Since(id.fetched) < 5*time.Minute {
			return id.keyID, id.key, nil
		}
	}
	actor, err := w.Store.GetActorByID(ctx, actorID)
	if err != nil {
		return "", nil, fmt.Errorf("load local actor: %w", err)
	}
	privPEM, err := w.Sealer.Open(actor.RSAPrivateKeyEnc, actor.ID)
	if err != nil {
		return "", nil, fmt.Errorf("unseal actor private key: %w", err)
	}
	key, err := crypto.ParseRSAPrivateKey(string(privPEM))
	if err != nil {
		return "", nil, fmt.Errorf("parse actor private key: %w", err)
	}
	w.keys.Store(actorID, signingIdentity{keyID: actor.PublicKeyURI, key: key, fetched: time.Now()})
	return actor.PublicKeyURI, key, nil
}

func (w *Worker) tracer() trace.Tracer {
	if w.Telemetry != nil && w.Telemetry.Tracer != nil {
		return w.Telemetry.Tracer
	}
	return otel.Tracer("aegispub")
}

var errDeferDelivery = errors.New("delivery deferred")

func isLifecycleTombstoneActivity(activityJSON string) bool {
	var act struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal([]byte(activityJSON), &act); err != nil {
		return false
	}
	switch act.Type {
	case "Delete", "Move", "Undo", "Reject":
		return true
	default:
		return false
	}
}

func (w *Worker) checkOutboundPermitted(ctx context.Context, job *store.DeliveryJob) error {
	if targetHost := hostOf(job.TargetInbox); targetHost != "" {
		dp, err := w.Store.GetDomainPolicy(ctx, targetHost)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return errDeferDelivery
		}
		if err == nil && dp.Action == "block" {
			return jobs.Permanent(fmt.Errorf("target domain %s blocked by instance policy", targetHost))
		}
	}
	actor, err := w.Store.GetActorByID(ctx, job.LocalActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return jobs.Permanent(fmt.Errorf("local actor %s not found", job.LocalActorID))
		}
		return errDeferDelivery
	}
	// Lifecycle tombstones and cancellations (Delete, Move, Undo, Reject) must still deliver
	// after an actor is paused, suspended, or retired.
	if isLifecycleTombstoneActivity(job.ActivityJSON) {
		return nil
	}
	if actor.Status == "paused" {
		return errDeferDelivery
	}
	if actor.Status != "active" {
		return jobs.Permanent(fmt.Errorf("outbound delivery cancelled: actor %s is %s", actor.Handle, actor.Status))
	}
	if actor.Kind == "agent" {
		frozenVal, err := w.Store.GetInstanceState(ctx, "agents_frozen")
		if err != nil {
			// Fail closed on transient DB failure without tripping remote host circuit breaker.
			return errDeferDelivery
		}
		if frozenVal == "true" {
			return errDeferDelivery
		}
		if actor.SponsorID != "" {
			sp, err := w.Store.GetSponsorByID(ctx, actor.SponsorID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return jobs.Permanent(errors.New("outbound delivery cancelled: sponsor not found"))
				}
				return errDeferDelivery
			}
			if sp.Status != "active" {
				return jobs.Permanent(fmt.Errorf("outbound delivery cancelled: sponsor is %s", sp.Status))
			}
		}
	}
	return nil
}

func (w *Worker) handleJob(ctx context.Context, job *store.DeliveryJob) error {
	ctx, span := w.tracer().Start(ctx, "aegispub.delivery", trace.WithAttributes(
		attribute.String("aegis.job_id", job.ID),
		attribute.String("aegis.actor_id", job.LocalActorID),
		attribute.String("aegis.target_inbox", job.TargetInbox),
		attribute.Int("aegis.attempt", job.Attempt),
	))
	defer span.End()

	err := w.deliverOne(ctx, job)
	if errors.Is(err, errDeferDelivery) {
		w.done(ctx, job, err)
		return jobs.Deferred(err)
	}
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	w.done(ctx, job, err)
	return err
}

func (w *Worker) deliverOne(ctx context.Context, job *store.DeliveryJob) error {
	if err := w.checkOutboundPermitted(ctx, job); err != nil {
		return err
	}
	keyID, privKey, err := w.privateKey(ctx, job.LocalActorID)
	if err != nil {
		return jobs.Permanent(err)
	}

	body := []byte(job.ActivityJSON)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, job.TargetInbox, bytes.NewReader(body))
	if err != nil {
		return jobs.Permanent(err)
	}
	req.Header.Set("Content-Type", "application/activity+json")
	req.Header.Set("Accept", "application/activity+json, application/ld+json")
	req.Header.Set("User-Agent", fmt.Sprintf("AegisPub/1.0 (+%s)", w.Cfg.BaseURL()))

	if err := crypto.SignRequest(req, body, keyID, privKey, time.Now().UTC()); err != nil {
		return jobs.Permanent(err)
	}

	resp, err := w.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	herr := fmt.Errorf("remote inbox %s returned HTTP %d: %s", job.TargetInbox, resp.StatusCode, string(respBody))
	// 4xx (other than timeout / rate limit) will not succeed on retry and says nothing about host health.
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
		return jobs.Permanent(herr)
	}
	return herr
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Host
}
