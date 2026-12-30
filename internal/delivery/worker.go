package delivery

import (
	"bytes"
	"context"
	"crypto/rsa"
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
			_ = st.DeferDeliveryJob(dbCtx, j.ID, until)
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

func (w *Worker) done(ctx context.Context, job *store.DeliveryJob, err error) {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()

	if err != nil && ctx.Err() != nil && errors.Is(err, context.Canceled) {
		_ = w.Store.DeferDeliveryJob(dbCtx, job.ID, time.Now().UTC())
		return
	}
	if err == nil {
		_ = w.Store.CompleteDeliveryJob(dbCtx, job.ID)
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
		_ = w.Store.FailDeliveryJob(dbCtx, job.ID, next, time.Now().UTC(), "dead_letter", err.Error())
		return
	}
	backoff := time.Duration(10*(1<<min(next, 10))) * time.Second
	if backoff > 6*time.Hour {
		backoff = 6 * time.Hour
	}
	slog.WarnContext(dbCtx, "delivery failed, will retry", "job_id", job.ID, "inbox", job.TargetInbox, "attempt", next, "retry_in", backoff.String(), "error", err.Error())
	_ = w.Store.FailDeliveryJob(dbCtx, job.ID, next, time.Now().UTC().Add(backoff), "pending", err.Error())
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

func (w *Worker) handleJob(ctx context.Context, job *store.DeliveryJob) error {
	ctx, span := w.tracer().Start(ctx, "aegispub.delivery", trace.WithAttributes(
		attribute.String("aegis.job_id", job.ID),
		attribute.String("aegis.actor_id", job.LocalActorID),
		attribute.String("aegis.target_inbox", job.TargetInbox),
		attribute.Int("aegis.attempt", job.Attempt),
	))
	defer span.End()

	err := w.deliverOne(ctx, job)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	w.done(ctx, job, err)
	return err
}

func (w *Worker) deliverOne(ctx context.Context, job *store.DeliveryJob) error {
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
