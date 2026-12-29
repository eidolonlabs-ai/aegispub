package webhooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/httpclient"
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
}

// NewDispatcher constructs a webhook dispatcher using an SSRF-safe client with optional private CIDR allowlist.
func NewDispatcher(st *store.Store, cfg *config.Config, sealer *crypto.Sealer, tel *telemetry.Telemetry) *Dispatcher {
	client := httpclient.NewSafeClient(httpclient.Options{
		Timeout:            10 * time.Second,
		AllowPrivate:       cfg.AllowPrivateFederation,
		AllowedPrivateCIDR: cfg.WebhookAllowPrivateCIDRs,
		RequireHTTPS:       false,
	})
	return &Dispatcher{
		Store:     st,
		Cfg:       cfg,
		Sealer:    sealer,
		Telemetry: tel,
		Client:    client,
	}
}

// Emit resolves the target webhook URL (actor override -> sponsor override -> instance default)
// and enqueues a durable signed webhook delivery.
func (d *Dispatcher) Emit(ctx context.Context, actor *store.Actor, sponsor *store.Sponsor, eventType string, payload map[string]any) error {
	// Suspended or retired actors and non-active sponsors receive nothing (kill switch).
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

	return d.Store.EnqueueWebhookDelivery(ctx, &store.WebhookDelivery{
		ID:            uuid.NewString(),
		ActorID:       actorID,
		SponsorID:     sponsorID,
		EventType:     eventType,
		TargetURL:     targetURL,
		SecretEnc:     secretEnc,
		PayloadJSON:   string(bodyBytes),
		MaxAttempts:   6,
		NextAttemptAt: time.Now().UTC(),
	})
}

// RunLoop continuously processes due webhook deliveries until ctx is cancelled.
func (d *Dispatcher) RunLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = d.ProcessBatch(ctx, 20)
		}
	}
}

// ProcessBatch claims and dispatches up to limit due webhook deliveries.
func (d *Dispatcher) ProcessBatch(ctx context.Context, limit int) error {
	jobs, err := d.Store.ClaimDueWebhookDeliveries(ctx, limit)
	if err != nil {
		return err
	}
	for _, job := range jobs {
		if err := d.deliverOne(ctx, job); err != nil {
			nextAttempt := job.Attempt + 1
			status := "pending"
			backoff := time.Duration(10*(1<<min(nextAttempt, 6))) * time.Second
			if nextAttempt >= job.MaxAttempts {
				status = "dead_letter"
			}
			_ = d.Store.FailWebhookDelivery(ctx, job.ID, nextAttempt, time.Now().UTC().Add(backoff), status, err.Error())
		} else {
			_ = d.Store.CompleteWebhookDelivery(ctx, job.ID)
		}
		if d.Telemetry != nil && d.Telemetry.Metrics != nil {
			d.Telemetry.Metrics.WebhookDispatches.Add(ctx, 1)
		}
	}
	return nil
}

func (d *Dispatcher) deliverOne(ctx context.Context, job *store.WebhookDelivery) error {
	secret := d.Cfg.WebhookSecret
	if job.SecretEnc != "" && d.Sealer != nil {
		aad := "webhook:" + job.ActorID
		if plain, err := d.Sealer.Open(job.SecretEnc, aad); err == nil {
			secret = string(plain)
		} else if plain, err := d.Sealer.Open(job.SecretEnc, "webhook:sponsor:"+job.SponsorID); err == nil {
			secret = string(plain)
		}
	}

	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	body := []byte(job.PayloadJSON)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, job.TargetURL, bytes.NewReader(body))
	if err != nil {
		return err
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
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook target returned HTTP %d", resp.StatusCode)
	}
	return nil
}
