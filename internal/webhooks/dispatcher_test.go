package webhooks_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
	"github.com/eidolonlabs-ai/aegispub/internal/webhooks"
)

func TestWebhookSecretIsolationAndNoRedirects(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	sealer, err := crypto.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}

	var actorSig atomic.Value
	actorHookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actorSig.Store(r.Header.Get("X-Aegis-Signature-256"))
		w.WriteHeader(http.StatusOK)
	}))
	defer actorHookSrv.Close()

	var instanceSig atomic.Value
	instanceHookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		instanceSig.Store(r.Header.Get("X-Aegis-Signature-256"))
		w.WriteHeader(http.StatusOK)
	}))
	defer instanceHookSrv.Close()

	var redirectTargetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	redirectSource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusTemporaryRedirect)
	}))
	defer redirectSource.Close()

	cfg := &config.Config{
		AllowPrivateFederation: true,
		WebhookURL:             instanceHookSrv.URL,
		WebhookSecret:          "super-secret-instance-hmac-key",
	}
	disp := webhooks.NewDispatcher(st, cfg, sealer, nil)

	// 1. Actor with custom WebhookURL and NO WebhookSecret must NOT leak instance WebhookSecret.
	customActor := &store.Actor{
		ID:         "act-custom",
		Handle:     "custombot",
		Kind:       "agent",
		SponsorID:  "sp-1",
		Status:     "active",
		WebhookURL: actorHookSrv.URL,
	}
	if err := disp.Emit(ctx, customActor, nil, "note.received", map[string]any{"hello": "world"}); err != nil {
		t.Fatal(err)
	}
	if _, err := disp.ProcessBatch(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got, _ := actorSig.Load().(string); got != "" {
		t.Fatalf("custom actor webhook without secret must not be signed with instance secret, got header %q", got)
	}

	// 2. Actor without custom WebhookURL falls back to instance WebhookURL and IS signed with instance secret.
	defaultActor := &store.Actor{
		ID:        "act-default",
		Handle:    "defaultbot",
		Kind:      "agent",
		SponsorID: "sp-1",
		Status:    "active",
	}
	if err := disp.Emit(ctx, defaultActor, nil, "note.received", map[string]any{"hello": "instance"}); err != nil {
		t.Fatal(err)
	}
	if _, err := disp.ProcessBatch(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got, _ := instanceSig.Load().(string); got == "" {
		t.Fatal("expected instance webhook to carry X-Aegis-Signature-256")
	}

	// 3. Corrupted SecretEnc must permanently dead-letter rather than falling back to instance secret.
	badSecretActor := &store.Actor{
		ID:               "act-bad-secret",
		Handle:           "badsecretbot",
		Kind:             "agent",
		SponsorID:        "sp-1",
		Status:           "active",
		WebhookURL:       actorHookSrv.URL,
		WebhookSecretEnc: "v1:corruptedciphertext",
	}
	if err := disp.Emit(ctx, badSecretActor, nil, "note.received", map[string]any{"test": 1}); err != nil {
		t.Fatal(err)
	}
	_, _ = disp.ProcessBatch(ctx, 0)
	sum, err := st.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Webhook.DeadLetter != 1 {
		t.Fatalf("expected corrupted webhook secret job to dead-letter immediately, got %+v", sum.Webhook)
	}

	// 4. Signed webhook POSTs must NOT follow 307 redirects.
	redirActor := &store.Actor{
		ID:         "act-redir",
		Handle:     "redirbot",
		Kind:       "agent",
		SponsorID:  "sp-1",
		Status:     "active",
		WebhookURL: redirectSource.URL,
	}
	if err := disp.Emit(ctx, redirActor, nil, "note.received", map[string]any{"test": "redirect"}); err != nil {
		t.Fatal(err)
	}
	_, _ = disp.ProcessBatch(ctx, 0)
	if hits := redirectTargetHits.Load(); hits != 0 {
		t.Fatalf("webhook dispatcher followed redirect (%d hits to redirect target)", hits)
	}
}

func TestWebhookPermanent4xxAndRetryable408And429(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key := make([]byte, 32)
	sealer, err := crypto.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}

	var status404Hits, status200Hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/400":
			w.WriteHeader(http.StatusBadRequest)
		case "/401":
			w.WriteHeader(http.StatusUnauthorized)
		case "/404":
			status404Hits.Add(1)
			w.WriteHeader(http.StatusNotFound)
		case "/408":
			w.WriteHeader(http.StatusRequestTimeout)
		case "/429":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/500":
			w.WriteHeader(http.StatusInternalServerError)
		case "/200":
			status200Hits.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	cfg := &config.Config{AllowPrivateFederation: true}
	disp := webhooks.NewDispatcher(st, cfg, sealer, nil)

	emitTo := func(id, path string) {
		t.Helper()
		actor := &store.Actor{
			ID:         id,
			Handle:     id,
			Kind:       "agent",
			SponsorID:  "sp-1",
			Status:     "active",
			WebhookURL: srv.URL + path,
		}
		if err := disp.Emit(ctx, actor, nil, "note.received", map[string]any{"path": path}); err != nil {
			t.Fatal(err)
		}
	}

	// Send 6 consecutive 404s + 400 + 401 on the same host (exceeds default breaker threshold of 5).
	for i := 0; i < 6; i++ {
		emitTo("act-404", "/404")
	}
	emitTo("act-400", "/400")
	emitTo("act-401", "/401")
	if _, err := disp.ProcessBatch(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := status404Hits.Load(); got != 6 {
		t.Fatalf("expected all 6 404 webhooks to be attempted once without tripping breaker, got %d hits", got)
	}

	// A healthy endpoint on the same host must still succeed immediately (breaker must remain closed).
	emitTo("act-200", "/200")
	if _, err := disp.ProcessBatch(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := status200Hits.Load(); got != 1 {
		t.Fatalf("expected /200 on same host to succeed (breaker must not be tripped by 4xx), got %d hits", got)
	}

	// 408, 429, and 500 must NOT dead-letter on first attempt (they remain pending for retry).
	emitTo("act-408", "/408")
	emitTo("act-429", "/429")
	emitTo("act-500", "/500")
	if _, err := disp.ProcessBatch(ctx, 0); err != nil {
		t.Fatal(err)
	}

	sum, err := st.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Webhook.DeadLetter != 8 || sum.Webhook.Pending != 3 || sum.Webhook.Completed != 1 {
		t.Fatalf("expected 8 dead_letter (400/401/6x404), 3 pending (408/429/500), 1 completed (200); got %+v", sum.Webhook)
	}
}
