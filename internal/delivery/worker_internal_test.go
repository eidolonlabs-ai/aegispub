package delivery

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/jobs"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
)

func TestPausedActorDeferredPreservesBreakerAndDefersFiveMinutes(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	sealer, err := crypto.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	privPEM, pubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sealedPriv, err := sealer.Seal([]byte(privPEM), "act-paused")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-p", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateActor(ctx, &store.Actor{
		ID:               "act-paused",
		Handle:           "pausedbot",
		Kind:             "agent",
		SponsorID:        "sp-p",
		DisplayName:      "Paused Bot",
		RSAPrivateKeyEnc: sealedPriv,
		RSAPublicKeyPEM:  pubPEM,
		PublicKeyURI:     "http://127.0.0.1/users/pausedbot#main-key",
		Status:           "paused",
		Governance:       store.DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             "127.0.0.1",
		AccountDomain:          "127.0.0.1",
		AllowPrivateFederation: true,
	}
	worker := NewWorker(st, cfg, sealer, nil)
	worker.pool.Breaker = jobs.NewBreaker(2, time.Minute, time.Hour)

	const targetHost = "remote.example"
	// Record 1 failure (one short of opening). If deferred delivery called Breaker.Success,
	// this failure count would be wiped out.
	worker.pool.Breaker.Failure(targetHost)

	job := &store.DeliveryJob{
		ID:           "job-paused-1",
		LocalActorID: "act-paused",
		TargetInbox:  "https://" + targetHost + "/inbox",
		ActivityID:   "http://127.0.0.1/act/paused-1",
		ActivityJSON: `{"type":"Create"}`,
		MaxAttempts:  5,
	}
	if err := st.EnqueueDeliveryJob(ctx, job); err != nil {
		t.Fatal(err)
	}

	if deferDeliveryInterval != 5*time.Minute {
		t.Fatalf("expected deferDeliveryInterval=5m, got %v", deferDeliveryInterval)
	}

	if _, err := worker.ProcessBatch(ctx, 0); err != nil {
		t.Fatal(err)
	}

	// Breaker must not have opened from the deferred job, AND must not have been reset.
	if _, open := worker.pool.Breaker.OpenUntil(targetHost); open {
		t.Fatal("deferred delivery must not open the circuit breaker")
	}
	// One more real failure must open the breaker (threshold=2), proving the prior failure was not cleared.
	worker.pool.Breaker.Failure(targetHost)
	if _, open := worker.pool.Breaker.OpenUntil(targetHost); !open {
		t.Fatal("deferred delivery prematurely cleared prior breaker failures")
	}

	// Verify job is still pending and not immediately due, and wakes on ReleaseDeferredDeliveries.
	sum, err := st.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Delivery.Pending != 1 || sum.Delivery.DeadLetter != 0 || sum.Delivery.Completed != 0 {
		t.Fatalf("expected 1 pending deferred job, got %+v", sum.Delivery)
	}
	due, err := st.ClaimDueDeliveryJobs(ctx, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 0 {
		t.Fatalf("expected deferred job not to be immediately due, claimed %d", len(due))
	}
	if err := st.ReleaseDeferredDeliveries(ctx, "act-paused"); err != nil {
		t.Fatal(err)
	}
	due, err = st.ClaimDueDeliveryJobs(ctx, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 1 {
		t.Fatalf("expected deferred job to be due after ReleaseDeferredDeliveries, got %d", len(due))
	}
	// Directly verify handleJob returns a jobs.Deferred error.
	if hErr := worker.handleJob(ctx, due[0]); !jobs.IsDeferred(hErr) {
		t.Fatalf("expected handleJob to return jobs.Deferred error for paused actor, got %v", hErr)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWorkerPanicDeadLettersJobWithoutTrippingBreaker(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 13)
	}
	sealer, err := crypto.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	privPEM, pubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sealedPriv, err := sealer.Seal([]byte(privPEM), "act-panic")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-panic", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateActor(ctx, &store.Actor{
		ID:               "act-panic",
		Handle:           "panicbot",
		Kind:             "agent",
		SponsorID:        "sp-panic",
		DisplayName:      "Panic Bot",
		RSAPrivateKeyEnc: sealedPriv,
		RSAPublicKeyPEM:  pubPEM,
		PublicKeyURI:     "http://127.0.0.1/users/panicbot#main-key",
		Status:           "active",
		Governance:       store.DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             "127.0.0.1",
		AccountDomain:          "127.0.0.1",
		AllowPrivateFederation: true,
	}
	worker := NewWorker(st, cfg, sealer, nil)
	// Threshold 1 ensures any Breaker.Failure call would immediately open the breaker.
	worker.pool.Breaker = jobs.NewBreaker(1, time.Minute, time.Hour)
	worker.Client = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/panic" {
				panic("simulated transport panic")
			}
			return &http.Response{
				StatusCode: http.StatusAccepted,
				Body:       io.NopCloser(strings.NewReader("ok")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	const targetHost = "panic-remote.example"
	panicJob := &store.DeliveryJob{
		ID:           "job-panic-1",
		LocalActorID: "act-panic",
		TargetInbox:  "https://" + targetHost + "/panic",
		ActivityID:   "http://127.0.0.1/act/panic-1",
		ActivityJSON: `{"type":"Create"}`,
		MaxAttempts:  5,
	}
	if err := st.EnqueueDeliveryJob(ctx, panicJob); err != nil {
		t.Fatal(err)
	}

	if _, err := worker.ProcessBatch(ctx, 0); err != nil {
		t.Fatal(err)
	}

	if _, open := worker.pool.Breaker.OpenUntil(targetHost); open {
		t.Fatal("handler panic must not open the circuit breaker for the remote host")
	}

	sum, err := st.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Delivery.DeadLetter != 1 || sum.Delivery.Processing != 0 || sum.Delivery.Pending != 0 || sum.Delivery.Completed != 0 {
		t.Fatalf("expected panicked delivery job to dead-letter without leaking in_flight, got %+v", sum.Delivery)
	}
	foundDL := false
	for _, dl := range sum.DeadLetters {
		if dl.Kind == "delivery" && dl.ID == panicJob.ID {
			foundDL = true
			if dl.Attempt != 1 {
				t.Fatalf("expected dead-lettered job attempt=1, got %d", dl.Attempt)
			}
			if !strings.Contains(dl.LastError, "simulated transport panic") {
				t.Fatalf("expected dead-letter error to contain panic message, got %q", dl.LastError)
			}
		}
	}
	if !foundDL {
		t.Fatalf("expected %s in dead_letters, got %+v", panicJob.ID, sum.DeadLetters)
	}

	// A subsequent healthy job to the same host must succeed immediately.
	okJob := &store.DeliveryJob{
		ID:           "job-ok-1",
		LocalActorID: "act-panic",
		TargetInbox:  "https://" + targetHost + "/ok",
		ActivityID:   "http://127.0.0.1/act/ok-1",
		ActivityJSON: `{"type":"Create"}`,
		MaxAttempts:  5,
	}
	if err := st.EnqueueDeliveryJob(ctx, okJob); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.ProcessBatch(ctx, 0); err != nil {
		t.Fatal(err)
	}
	sum, err = st.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Delivery.Completed != 1 || sum.Delivery.DeadLetter != 1 {
		t.Fatalf("expected healthy follow-up job to complete on same host, got %+v", sum.Delivery)
	}
}
