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
