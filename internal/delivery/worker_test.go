package delivery_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/delivery"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
)

func TestDeliveryWorkerNoRedirectsAndPermanent4xx(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	sealer, err := crypto.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	privPEM, pubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sealedPriv, err := sealer.Seal([]byte(privPEM), "act-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSponsor(ctx, &store.Sponsor{ID: "sp-1", DisplayName: "Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateActor(ctx, &store.Actor{
		ID:               "act-1",
		Handle:           "sender",
		Kind:             "agent",
		SponsorID:        "sp-1",
		DisplayName:      "Sender",
		RSAPrivateKeyEnc: sealedPriv,
		RSAPublicKeyPEM:  pubPEM,
		PublicKeyURI:     "http://127.0.0.1/users/sender#main-key",
		Status:           "active",
		Governance:       store.DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}

	var redirectTargetHits atomic.Int32
	redirTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer redirTarget.Close()

	redirInbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirTarget.URL, http.StatusTemporaryRedirect)
	}))
	defer redirInbox.Close()

	goneInbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusGone)
	}))
	defer goneInbox.Close()

	cfg := &config.Config{
		Scheme:                 "http",
		HostDomain:             "127.0.0.1",
		AccountDomain:          "127.0.0.1",
		AllowPrivateFederation: true,
	}
	worker := delivery.NewWorker(st, cfg, sealer, nil)

	// 1. 307 redirect on signed inbox POST must NOT be followed.
	if err := st.EnqueueDeliveryJob(ctx, &store.DeliveryJob{
		ID:           "job-redir",
		LocalActorID: "act-1",
		TargetInbox:  redirInbox.URL + "/inbox",
		ActivityID:   "http://127.0.0.1/act/1",
		ActivityJSON: `{"type":"Create"}`,
		MaxAttempts:  3,
	}); err != nil {
		t.Fatal(err)
	}
	// 2. 410 Gone must dead-letter permanently on the very first attempt.
	if err := st.EnqueueDeliveryJob(ctx, &store.DeliveryJob{
		ID:           "job-gone",
		LocalActorID: "act-1",
		TargetInbox:  goneInbox.URL + "/inbox",
		ActivityID:   "http://127.0.0.1/act/2",
		ActivityJSON: `{"type":"Create"}`,
		MaxAttempts:  8,
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := worker.ProcessBatch(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if hits := redirectTargetHits.Load(); hits != 0 {
		t.Fatalf("delivery worker followed redirect (%d hits to redirect target)", hits)
	}
	sum, err := st.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Delivery.DeadLetter != 1 || sum.Delivery.Pending != 1 {
		t.Fatalf("expected 1 dead_letter (410) and 1 pending retry (307), got %+v", sum.Delivery)
	}
}
