//go:build loadtest

package api_test

// Acceptance load test for SPEC §7.1. Run against Postgres:
//
//	AEGIS_TEST_POSTGRES_URL='postgres://postgres:aegis@localhost:55432/postgres?sslmode=disable' \
//	  go test -tags loadtest -run TestLoad -v -timeout 20m ./internal/api/
//
// Targets: ≥200 outbound deliveries/s sustained, inbound POST /inbox p95 < 200 ms, heap < 300 MB,
// with 10,000 local actors and one agent followed by 1,000 actors on 200 remote servers.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

const (
	loadLocalActors     = 10000
	loadRemoteHosts     = 200
	loadUsersPerHost    = 5 // 1,000 remote followers
	loadPosts           = 25
	loadInboundRequests = 2000
	loadInboundWorkers  = 20
)

type fakeRemote struct {
	srv       *httptest.Server
	delivered *int64
}

func TestLoad(t *testing.T) {
	if os.Getenv("AEGIS_TEST_POSTGRES_URL") == "" {
		t.Log("WARNING: running on SQLite; SPEC §7.1 targets are defined for Postgres")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	remoteKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	pubDER, _ := x509.MarshalPKIXPublicKey(&remoteKey.PublicKey)
	remotePubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	// --- 200 fake remote servers with 20–40 ms inbox latency ---
	var delivered int64
	remotes := make([]*fakeRemote, loadRemoteHosts)
	for i := range remotes {
		fr := &fakeRemote{delivered: &delivered}
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost:
				time.Sleep(time.Duration(20+mrand.Intn(20)) * time.Millisecond)
				atomic.AddInt64(fr.delivered, 1)
				w.WriteHeader(http.StatusAccepted)
			default:
				actor := srv.URL + r.URL.Path
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": actor, "type": "Person", "preferredUsername": r.URL.Path[len("/users/"):],
					"inbox": actor + "/inbox", "endpoints": map[string]any{"sharedInbox": srv.URL + "/inbox"},
					"publicKey": map[string]any{"id": actor + "#main-key", "owner": actor, "publicKeyPem": remotePubPEM},
				})
			}
		}))
		fr.srv = srv
		remotes[i] = fr
		defer srv.Close()
	}

	// --- 10,000 local actors (bulk insert; one shared keypair keeps setup fast) ---
	setupStart := time.Now()
	privPEM, pubPEM, _ := crypto.GenerateRSAKeypair()
	spID := uuid.NewString()
	if err := inst.store.CreateSponsor(ctx, &store.Sponsor{ID: spID, DisplayName: "load", Status: "active", MaxAgents: loadLocalActors}); err != nil {
		t.Fatal(err)
	}
	gov := store.DefaultAgentGovernance()
	gov.DailyPostLimit = 0
	localHandles := make([]string, loadLocalActors)
	var popularID string
	for i := 0; i < loadLocalActors; i++ {
		id := uuid.NewString()
		handle := "agent" + strconv.Itoa(i)
		sealed, _ := inst.sealer.Seal([]byte(privPEM), id)
		if err := inst.store.CreateActor(ctx, &store.Actor{
			ID: id, Handle: handle, Kind: "agent", SponsorID: spID, DisplayName: handle,
			RSAPrivateKeyEnc: sealed, RSAPublicKeyPEM: pubPEM, PublicKeyURI: inst.cfg.PublicKeyURI(handle),
			Governance: gov,
		}); err != nil {
			t.Fatal(err)
		}
		localHandles[i] = handle
		if i == 0 {
			popularID = id
		}
	}

	// --- 1,000 remote followers of agent0, spread over 200 hosts ---
	for _, fr := range remotes {
		for u := 0; u < loadUsersPerHost; u++ {
			uri := fmt.Sprintf("%s/users/u%d", fr.srv.URL, u)
			if err := inst.store.UpsertRemoteActor(ctx, &store.RemoteActor{
				URI: uri, Handle: fmt.Sprintf("@u%d@%s", u, fr.srv.Listener.Addr().String()), Domain: fr.srv.Listener.Addr().String(),
				InboxURI: uri + "/inbox", SharedInboxURI: fr.srv.URL + "/inbox",
				PublicKeyID: uri + "#main-key", PublicKeyPEM: remotePubPEM,
			}); err != nil {
				t.Fatal(err)
			}
			if err := inst.store.UpsertFollow(ctx, &store.Follow{ID: uuid.NewString(), LocalActorID: popularID, RemoteActorURI: uri, Direction: "inbound", State: "accepted"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	tokPlain, tokHash, _ := crypto.GenerateBearerToken()
	_ = inst.store.CreateActorToken(ctx, &store.ActorToken{ID: uuid.NewString(), ActorID: popularID, TokenHash: tokHash, Scopes: []string{"post"}})
	t.Logf("setup: %d actors, %d remote followers on %d hosts in %s", loadLocalActors, loadRemoteHosts*loadUsersPerHost, loadRemoteHosts, time.Since(setupStart).Round(time.Millisecond))

	go inst.worker.RunLoop(ctx)
	go inst.ap.RunInboxLoop(ctx)

	// --- Outbound: 25 public posts -> 25 × 200 shared inboxes = 5,000 deliveries ---
	expected := int64(loadPosts * loadRemoteHosts)
	outStart := time.Now()
	for i := 0; i < loadPosts; i++ {
		resp, data := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/agent0/notes", tokPlain, map[string]any{
			"visibility": "public", "content": fmt.Sprintf("load post %d", i),
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("publish %d: %d %s", i, resp.StatusCode, data)
		}
	}
	publishDur := time.Since(outStart)
	deadline := time.Now().Add(5 * time.Minute)
	for atomic.LoadInt64(&delivered) < expected && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	outDur := time.Since(outStart)
	got := atomic.LoadInt64(&delivered)
	rate := float64(got) / outDur.Seconds()
	t.Logf("outbound: %d/%d deliveries in %s (publish API %s for %d posts) = %.0f deliveries/s",
		got, expected, outDur.Round(time.Millisecond), publishDur.Round(time.Millisecond), loadPosts, rate)

	// --- Inbound: 2,000 pre-signed Create notes to random local actors, 20 concurrent senders ---
	type preparedReq struct {
		url  string
		body []byte
		hdr  http.Header
	}
	reqs := make([]preparedReq, loadInboundRequests)
	for i := range reqs {
		fr := remotes[i%loadRemoteHosts]
		sender := fmt.Sprintf("%s/users/u%d", fr.srv.URL, (i/loadRemoteHosts)%loadUsersPerHost)
		target := inst.cfg.ActorURI(localHandles[mrand.Intn(loadLocalActors)])
		body, _ := json.Marshal(map[string]any{
			"id": fmt.Sprintf("%s/act/%d", sender, i), "type": "Create", "actor": sender,
			"object": map[string]any{"id": fmt.Sprintf("%s/notes/%d", sender, i), "type": "Note", "attributedTo": sender,
				"content": "<p>hello</p>", "to": []string{target}},
		})
		r, _ := http.NewRequest(http.MethodPost, target+"/inbox", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/activity+json")
		if err := crypto.SignRequest(r, body, sender+"#main-key", remoteKey, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		reqs[i] = preparedReq{url: r.URL.String(), body: body, hdr: r.Header}
	}

	latencies := make([]time.Duration, loadInboundRequests)
	var non202 int64
	var next int64 = -1
	var wg sync.WaitGroup
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: loadInboundWorkers}}
	inStart := time.Now()
	for w := 0; w < loadInboundWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := atomic.AddInt64(&next, 1)
				if i >= loadInboundRequests {
					return
				}
				pr := reqs[i]
				r, _ := http.NewRequest(http.MethodPost, pr.url, bytes.NewReader(pr.body))
				r.Header = pr.hdr.Clone()
				start := time.Now()
				resp, err := client.Do(r)
				latencies[i] = time.Since(start)
				if err != nil || resp.StatusCode != http.StatusAccepted {
					atomic.AddInt64(&non202, 1)
				}
				if resp != nil {
					resp.Body.Close()
				}
			}
		}()
	}
	wg.Wait()
	inDur := time.Since(inStart)
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p50 := latencies[len(latencies)/2]
	p95 := latencies[len(latencies)*95/100]
	p99 := latencies[len(latencies)*99/100]
	t.Logf("inbound: %d requests in %s (%.0f req/s), p50 %s p95 %s p99 %s, non-202: %d",
		loadInboundRequests, inDur.Round(time.Millisecond), float64(loadInboundRequests)/inDur.Seconds(),
		p50.Round(time.Microsecond), p95.Round(time.Microsecond), p99.Round(time.Microsecond), non202)

	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	t.Logf("memory: heap in use %.1f MB, total from OS %.1f MB, goroutines %d, GOMAXPROCS %d",
		float64(ms.HeapInuse)/1e6, float64(ms.Sys)/1e6, runtime.NumGoroutine(), runtime.GOMAXPROCS(0))

	if got < expected {
		t.Errorf("only %d of %d deliveries completed", got, expected)
	}
	if rate < 200 {
		t.Errorf("outbound %.0f deliveries/s < 200 target", rate)
	}
	if p95 > 200*time.Millisecond {
		t.Errorf("inbound p95 %s > 200ms target", p95)
	}
	if non202 > 0 {
		t.Errorf("%d inbound requests were not accepted", non202)
	}
	if ms.HeapInuse > 300e6 {
		t.Errorf("heap %.0f MB > 300 MB target", float64(ms.HeapInuse)/1e6)
	}
}
