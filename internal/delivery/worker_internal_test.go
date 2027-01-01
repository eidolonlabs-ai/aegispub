package delivery

import (
	"context"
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
