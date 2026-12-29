package delivery

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/httpclient"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/telemetry"
)

// Worker signs and delivers queued outbound ActivityPub activities with exponential backoff.
type Worker struct {
	Store     *store.Store
	Cfg       *config.Config
	Sealer    *crypto.Sealer
	Telemetry *telemetry.Telemetry
	Client    *http.Client
}

// NewWorker creates an outbound ActivityPub delivery worker backed by an SSRF-safe HTTP client.
func NewWorker(st *store.Store, cfg *config.Config, sealer *crypto.Sealer, tel *telemetry.Telemetry) *Worker {
	client := httpclient.NewSafeClient(httpclient.Options{
		Timeout:      15 * time.Second,
		AllowPrivate: cfg.AllowPrivateFederation,
		RequireHTTPS: !cfg.AllowPrivateFederation && cfg.Scheme == "https",
	})
	return &Worker{
		Store:     st,
		Cfg:       cfg,
		Sealer:    sealer,
		Telemetry: tel,
		Client:    client,
	}
}

// RunLoop polls and processes due outbound ActivityPub delivery jobs until ctx is cancelled.
func (w *Worker) RunLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = w.ProcessBatch(ctx, 20)
		}
	}
}

// ProcessBatch claims and delivers up to limit due outbound ActivityPub jobs.
func (w *Worker) ProcessBatch(ctx context.Context, limit int) error {
	jobs, err := w.Store.ClaimDueDeliveryJobs(ctx, limit)
	if err != nil {
		return err
	}
	for _, job := range jobs {
		if err := w.deliverOne(ctx, job); err != nil {
			nextAttempt := job.Attempt + 1
			status := "pending"
			backoff := time.Duration(10*(1<<min(nextAttempt, 7))) * time.Second
			if nextAttempt >= job.MaxAttempts {
				status = "dead_letter"
			}
			_ = w.Store.FailDeliveryJob(ctx, job.ID, nextAttempt, time.Now().UTC().Add(backoff), status, err.Error())
			if w.Telemetry != nil && w.Telemetry.Metrics != nil {
				w.Telemetry.Metrics.OutboundFailed.Add(ctx, 1)
			}
		} else {
			_ = w.Store.CompleteDeliveryJob(ctx, job.ID)
			if w.Telemetry != nil && w.Telemetry.Metrics != nil {
				w.Telemetry.Metrics.OutboundDelivered.Add(ctx, 1)
			}
		}
	}
	return nil
}

func (w *Worker) deliverOne(ctx context.Context, job *store.DeliveryJob) error {
	actor, err := w.Store.GetActorByID(ctx, job.LocalActorID)
	if err != nil {
		return fmt.Errorf("load local actor: %w", err)
	}
	privPEM, err := w.Sealer.Open(actor.RSAPrivateKeyEnc, actor.ID)
	if err != nil {
		return fmt.Errorf("unseal actor private key: %w", err)
	}
	privKey, err := crypto.ParseRSAPrivateKey(string(privPEM))
	if err != nil {
		return fmt.Errorf("parse actor private key: %w", err)
	}

	body := []byte(job.ActivityJSON)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, job.TargetInbox, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/activity+json")
	req.Header.Set("Accept", "application/activity+json, application/ld+json")
	req.Header.Set("User-Agent", fmt.Sprintf("AegisPub/1.0 (+%s)", w.Cfg.BaseURL()))

	if err := crypto.SignRequest(req, body, actor.PublicKeyURI, privKey, time.Now().UTC()); err != nil {
		return err
	}

	resp, err := w.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("remote inbox %s returned HTTP %d: %s", job.TargetInbox, resp.StatusCode, string(respBody))
	}
	return nil
}
