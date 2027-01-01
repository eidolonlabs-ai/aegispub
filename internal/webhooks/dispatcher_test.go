package webhooks_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWebhookPanicDeadLettersJobWithoutTrippingBreaker(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}

	var okHits atomic.Int32
	cfg := &config.Config{AllowPrivateFederation: true}
	disp := webhooks.NewDispatcher(st, cfg, sealer, nil)
	disp.Client = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/panic" {
				panic("simulated webhook transport panic")
			}
			okHits.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	// Emit 6 panicking webhooks to the same host (exceeds default breaker threshold of 5).
	for i := 0; i < 6; i++ {
		actor := &store.Actor{
			ID:         "act-panic",
			Handle:     "panicbot",
			Kind:       "agent",
			SponsorID:  "sp-1",
			Status:     "active",
			WebhookURL: "http://panic-webhook.example/panic",
		}
		if err := disp.Emit(ctx, actor, nil, "note.received", map[string]any{"idx": i}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := disp.ProcessBatch(ctx, 0); err != nil {
		t.Fatal(err)
	}

	sum, err := st.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Webhook.DeadLetter != 6 || sum.Webhook.Processing != 0 || sum.Webhook.Pending != 0 {
		t.Fatalf("expected all 6 panicked webhooks to dead-letter without leaking in_flight, got %+v", sum.Webhook)
	}
	if len(sum.DeadLetters) != 6 {
		t.Fatalf("expected 6 dead-letter entries, got %d", len(sum.DeadLetters))
	}
	for _, dl := range sum.DeadLetters {
		if dl.Attempt != 1 || !strings.Contains(dl.LastError, "simulated webhook transport panic") {
			t.Fatalf("unexpected dead-letter entry: %+v", dl)
		}
	}

	// A healthy webhook to the same host must still succeed immediately (breaker must stay closed).
	okActor := &store.Actor{
		ID:         "act-ok",
		Handle:     "okbot",
		Kind:       "agent",
		SponsorID:  "sp-1",
		Status:     "active",
		WebhookURL: "http://panic-webhook.example/ok",
	}
	if err := disp.Emit(ctx, okActor, nil, "note.received", map[string]any{"ok": true}); err != nil {
		t.Fatal(err)
	}
	if _, err := disp.ProcessBatch(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := okHits.Load(); got != 1 {
		t.Fatalf("expected healthy webhook on same host to succeed after panics, got %d hits", got)
	}
	sum, err = st.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Webhook.Completed != 1 || sum.Webhook.DeadLetter != 6 || sum.Webhook.Processing != 0 {
		t.Fatalf("expected 1 completed and 6 dead_letter webhooks, got %+v", sum.Webhook)
	}
}
