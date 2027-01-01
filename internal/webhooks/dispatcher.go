package webhooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/httpclient"
	"github.com/eidolonlabs-ai/aegispub/internal/jobs"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/telemetry"
)

// Dispatcher enqueues and delivers signed HMAC-SHA256 webhooks to agent runtimes and sponsors.
type Dispatcher struct {
	Store     *store.Store
	Cfg       *config.Config
	Sealer    *crypto.Sealer
	Telemetry *telemetry.Telemetry
	Client    *http.Client

	pool *jobs.Pool[*store.WebhookDelivery]
}

// NewDispatcher constructs a webhook dispatcher using an SSRF-safe client with optional private CIDR allowlist.
func NewDispatcher(st *store.Store, cfg *config.Config, sealer *crypto.Sealer, tel *telemetry.Telemetry) *Dispatcher {
	client := httpclient.NewSafeClient(httpclient.Options{
		Timeout:            10 * time.Second,
		AllowPrivate:       cfg.AllowPrivateFederation,
		AllowedPrivateCIDR: cfg.WebhookAllowPrivateCIDRs,
		RequireHTTPS:       false,
		NoRedirects:        true,
	})
	d := &Dispatcher{
		Store:     st,
		Cfg:       cfg,
		Sealer:    sealer,
		Telemetry: tel,
		Client:    client,
	}
	d.pool = &jobs.Pool[*store.WebhookDelivery]{
		Concurrency: 16,
		PerHost:     8,
		Claim: func(ctx context.Context, n int) ([]*store.WebhookDelivery, error) {
			return st.ClaimDueWebhookDeliveries(ctx, n, time.Minute)
		},
		Host: func(w *store.WebhookDelivery) string {
			if u, err := url.Parse(w.TargetURL); err == nil {
				return u.Host
			}
			return ""
		},
		Handle: d.handleJob,
		Deferred: func(ctx context.Context, w *store.WebhookDelivery, until time.Time) {
			dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			if dErr := st.DeferWebhookDelivery(dbCtx, w.ID, until); dErr != nil {
				slog.ErrorContext(dbCtx, "defer webhook delivery failed", "delivery_id", w.ID, "error", dErr.Error())
			}
		},
	}
	return d
}

// Emit resolves the target webhook URL (actor override -> sponsor override -> instance default)
// and enqueues a durable signed webhook delivery.
func (d *Dispatcher) Emit(ctx context.Context, actor *store.Actor, sponsor *store.Sponsor, eventType string, payload map[string]any) error {
	// Suspended or retired actors and non-active sponsors receive nothing.
	if actor != nil && (actor.Status == "suspended" || actor.Status == "retired") {
		return nil
	}
	if sponsor != nil && sponsor.Status != "active" {
		return nil
	}
	targetURL := ""
	secretEnc := ""
	actorID := ""
	sponsorID := ""

	if actor != nil {
		actorID = actor.ID
		sponsorID = actor.SponsorID
		if actor.WebhookURL != "" {
			targetURL = actor.WebhookURL
			secretEnc = actor.WebhookSecretEnc
		}
	}
	if targetURL == "" && sponsor != nil {
		sponsorID = sponsor.ID
		if sponsor.WebhookURL != "" {
			targetURL = sponsor.WebhookURL
			secretEnc = sponsor.WebhookSecretEnc
		}
	}
	if targetURL == "" && d.Cfg.WebhookURL != "" {
		targetURL = d.Cfg.WebhookURL
	}
	if targetURL == "" {
		return nil
	}

	if payload == nil {
		payload = map[string]any{}
	}
	eventID := "evt_" + uuid.NewString()
	payload["event_id"] = eventID
	payload["event_type"] = eventType
	payload["emitted_at"] = time.Now().UTC().Format(time.RFC3339)

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	if err := d.Store.EnqueueWebhookDelivery(ctx, &store.WebhookDelivery{
		ID:            uuid.NewString(),
		ActorID:       actorID,
		SponsorID:     sponsorID,
		EventType:     eventType,
		TargetURL:     targetURL,
		SecretEnc:     secretEnc,
		PayloadJSON:   string(bodyBytes),
		MaxAttempts:   6,
		NextAttemptAt: time.Now().UTC(),
	}); err != nil {
		return err
	}
	d.Wake()
	return nil
}

// Wake nudges the background webhook worker pool to claim newly enqueued deliveries immediately.
func (d *Dispatcher) Wake() {
	if d != nil && d.pool != nil {
		d.pool.Wake()
	}
}

// RunLoop processes webhook deliveries until ctx is cancelled.
func (d *Dispatcher) RunLoop(ctx context.Context) { d.pool.Run(ctx) }

// ProcessBatch synchronously dispatches everything currently due (tests and one-shot tools).
func (d *Dispatcher) ProcessBatch(ctx context.Context, _ int) (int, error) { return d.pool.Drain(ctx) }

func (d *Dispatcher) done(ctx context.Context, job *store.WebhookDelivery, err error) {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()

	if err != nil && ctx.Err() != nil && errors.Is(err, context.Canceled) {
		if dErr := d.Store.DeferWebhookDelivery(dbCtx, job.ID, time.Now().UTC()); dErr != nil {
			slog.ErrorContext(dbCtx, "defer webhook delivery on cancel failed", "delivery_id", job.ID, "error", dErr.Error())
		}
		return
	}
	if d.Telemetry != nil && d.Telemetry.Metrics != nil {
		d.Telemetry.Metrics.WebhookDispatches.Add(dbCtx, 1)
	}
	if err == nil {
		if cErr := d.Store.CompleteWebhookDelivery(dbCtx, job.ID); cErr != nil {
			slog.ErrorContext(dbCtx, "complete webhook delivery failed", "delivery_id", job.ID, "error", cErr.Error())
		}
		return
	}
	next := job.Attempt + 1
	if jobs.IsPermanent(err) || next >= job.MaxAttempts {
		slog.ErrorContext(dbCtx, "webhook dead-lettered", "delivery_id", job.ID, "event", job.EventType, "attempt", next, "error", err.Error())
		if fErr := d.Store.FailWebhookDelivery(dbCtx, job.ID, next, time.Now().UTC(), "dead_letter", err.Error()); fErr != nil {
			slog.ErrorContext(dbCtx, "fail webhook delivery (dead_letter) update failed", "delivery_id", job.ID, "error", fErr.Error())
		}
		return
	}
	backoff := time.Duration(10*(1<<min(next, 6))) * time.Second
	slog.WarnContext(dbCtx, "webhook failed, will retry", "delivery_id", job.ID, "event", job.EventType, "attempt", next, "retry_in", backoff.String(), "error", err.Error())
	if fErr := d.Store.FailWebhookDelivery(dbCtx, job.ID, next, time.Now().UTC().Add(backoff), "pending", err.Error()); fErr != nil {
		slog.ErrorContext(dbCtx, "fail webhook delivery (retry) update failed", "delivery_id", job.ID, "error", fErr.Error())
	}
}

func (d *Dispatcher) tracer() trace.Tracer {
	if d.Telemetry != nil && d.Telemetry.Tracer != nil {
		return d.Telemetry.Tracer
	}
	return otel.Tracer("aegispub")
}

func (d *Dispatcher) handleJob(ctx context.Context, job *store.WebhookDelivery) error {
	ctx, span := d.tracer().Start(ctx, "aegispub.webhook.deliver", trace.WithAttributes(
		attribute.String("aegis.delivery_id", job.ID),
		attribute.String("aegis.event_type", job.EventType),
		attribute.String("aegis.target_url", job.TargetURL),
		attribute.Int("aegis.attempt", job.Attempt),
	))
	defer span.End()

	err := d.deliverOne(ctx, job)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	d.done(ctx, job, err)
	return err
}

func (d *Dispatcher) deliverOne(ctx context.Context, job *store.WebhookDelivery) error {
	secret := ""
	if job.SecretEnc != "" {
		if d.Sealer == nil {
			return jobs.Permanent(errors.New("webhook secret is sealed but sealer is nil"))
		}
		opened := false
		if job.ActorID != "" {
			if plain, err := d.Sealer.Open(job.SecretEnc, "webhook:"+job.ActorID); err == nil {
				secret = string(plain)
				opened = true
			}
		}
		if !opened && job.SponsorID != "" {
			if plain, err := d.Sealer.Open(job.SecretEnc, "webhook:sponsor:"+job.SponsorID); err == nil {
				secret = string(plain)
				opened = true
			}
		}
		if !opened {
			return jobs.Permanent(errors.New("failed to unseal webhook secret"))
		}
	} else if d.Cfg.WebhookURL != "" && job.TargetURL == d.Cfg.WebhookURL {
		// Only sign with the instance-wide secret when delivering to the instance-wide webhook URL.
		secret = d.Cfg.WebhookSecret
	}

	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	body := []byte(job.PayloadJSON)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, job.TargetURL, bytes.NewReader(body))
	if err != nil {
		return jobs.Permanent(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "AegisPub/1.0")
	req.Header.Set("X-Aegis-Event", job.EventType)
	req.Header.Set("X-Aegis-Delivery-Id", job.ID)
	req.Header.Set("X-Aegis-Timestamp", ts)
	if secret != "" {
		req.Header.Set("X-Aegis-Signature-256", crypto.SignWebhook(secret, ts, body))
	}

	resp, err := d.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	herr := fmt.Errorf("webhook target returned HTTP %d", resp.StatusCode)
	// 4xx (other than timeout / rate limit) will not succeed on retry and says nothing about host health.
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
		return jobs.Permanent(herr)
	}
	return herr
}
