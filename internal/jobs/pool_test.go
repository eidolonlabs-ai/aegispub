package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPoolPerHostLimitAndBreaker(t *testing.T) {
	ctx := context.Background()
	type item struct{ host string }

	var queue []item
	for i := 0; i < 20; i++ {
		queue = append(queue, item{"slow.example"})
	}
	for i := 0; i < 10; i++ {
		queue = append(queue, item{"dead.example"})
	}
	var mu sync.Mutex
	claim := func(ctx context.Context, n int) ([]item, error) {
		mu.Lock()
		defer mu.Unlock()
		if n > len(queue) {
			n = len(queue)
		}
		out := queue[:n]
		queue = queue[n:]
		return out, nil
	}

	var inFlight, maxSlow int32
	var deferred, deadCalls int32
	p := &Pool[item]{
		Concurrency: 16,
		PerHost:     3,
		Breaker:     NewBreaker(3, time.Minute, time.Hour),
		Claim:       claim,
		Host:        func(i item) string { return i.host },
		Handle: func(ctx context.Context, i item) error {
			if i.host == "dead.example" {
				atomic.AddInt32(&deadCalls, 1)
				return errors.New("connection refused")
			}
			n := atomic.AddInt32(&inFlight, 1)
			for {
				m := atomic.LoadInt32(&maxSlow)
				if n <= m || atomic.CompareAndSwapInt32(&maxSlow, m, n) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			atomic.AddInt32(&inFlight, -1)
			return nil
		},
		Deferred: func(ctx context.Context, i item, until time.Time) { atomic.AddInt32(&deferred, 1) },
	}
	if _, err := p.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if maxSlow > 3 {
		t.Fatalf("per-host limit exceeded: %d concurrent requests to one host", maxSlow)
	}
	if _, open := p.Breaker.OpenUntil("dead.example"); !open {
		t.Fatal("breaker should be open for dead.example")
	}
	if _, open := p.Breaker.OpenUntil("slow.example"); open {
		t.Fatal("breaker must stay closed for a healthy host")
	}

	// Once open, further dead.example items are deferred without calling Handle.
	before := atomic.LoadInt32(&deadCalls)
	mu.Lock()
	queue = append(queue, item{"dead.example"}, item{"dead.example"})
	mu.Unlock()
	_, _ = p.Drain(ctx)
	if atomic.LoadInt32(&deadCalls) != before || atomic.LoadInt32(&deferred) < 2 {
		t.Fatalf("open breaker should defer: calls %d->%d, deferred=%d", before, deadCalls, deferred)
	}
}

func TestPermanentErrorsDoNotTripBreaker(t *testing.T) {
	b := NewBreaker(2, time.Minute, time.Hour)
	p := &Pool[int]{Breaker: b, Concurrency: 1}
	items := []int{1, 2, 3}
	p.Claim = func(ctx context.Context, n int) ([]int, error) {
		if len(items) == 0 {
			return nil, nil
		}
		it := items[:1]
		items = items[1:]
		return it, nil
	}
	p.Host = func(int) string { return "h" }
	p.Handle = func(ctx context.Context, i int) error { return Permanent(errors.New("410 gone")) }
	_, _ = p.Drain(context.Background())
	if _, open := b.OpenUntil("h"); open {
		t.Fatal("permanent errors must not open the breaker")
	}
}

func TestPoolSweepIdleConcurrencyAndSubThresholdBreakerSweep(t *testing.T) {
	ctx := context.Background()
	var items []int
	for i := 0; i < 40; i++ {
		items = append(items, i)
	}
	var mu sync.Mutex
	var inFlight, maxInFlight int32

	b := NewBreaker(5, -time.Millisecond, -time.Millisecond) // negative durations make entries immediately sweep-eligible
	p := &Pool[int]{
		Concurrency: 8,
		PerHost:     1,
		Breaker:     b,
		Claim: func(ctx context.Context, n int) ([]int, error) {
			mu.Lock()
			defer mu.Unlock()
			if n > len(items) {
				n = len(items)
			}
			out := items[:n]
			items = items[n:]
			return out, nil
		},
		Host: func(int) string { return "single-slot.example" },
		Handle: func(ctx context.Context, i int) error {
			cur := atomic.AddInt32(&inFlight, 1)
			for {
				m := atomic.LoadInt32(&maxInFlight)
				if cur <= m || atomic.CompareAndSwapInt32(&maxInFlight, m, cur) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			atomic.AddInt32(&inFlight, -1)
			return nil
		},
	}

	stopSweep := make(chan struct{})
	var sweepWG sync.WaitGroup
	sweepWG.Add(1)
	go func() {
		defer sweepWG.Done()
		p.init()
		for {
			select {
			case <-stopSweep:
				return
			default:
				p.sweepIdle()
				time.Sleep(100 * time.Microsecond)
			}
		}
	}()

	if _, err := p.Drain(ctx); err != nil {
		close(stopSweep)
		sweepWG.Wait()
		t.Fatal(err)
	}
	close(stopSweep)
	sweepWG.Wait()

	if got := atomic.LoadInt32(&maxInFlight); got > 1 {
		t.Fatalf("sweepIdle race violated PerHost=1: saw %d concurrent handlers", got)
	}
	p.sweepIdle()
	p.hostMu.Lock()
	rem := len(p.hostSem)
	p.hostMu.Unlock()
	if rem != 0 {
		t.Fatalf("expected idle hostSem map to be empty after drain+sweep, got %d entries", rem)
	}

	// Sub-threshold failure entry (1 < threshold 5) must also be evicted once stale.
	b2 := NewBreaker(5, time.Minute, time.Millisecond)
	b2.Failure("transient.example")
	b2.mu.Lock()
	b2.state["transient.example"].lastFailure = time.Now().Add(-15 * time.Minute)
	b2.mu.Unlock()
	b2.Sweep()
	b2.mu.Lock()
	_, stillThere := b2.state["transient.example"]
	b2.mu.Unlock()
	if stillThere {
		t.Fatal("expected stale sub-threshold breaker entry to be swept")
	}
}

func TestPoolPanicRecovery(t *testing.T) {
	items := []int{1, 2, 3, 4}
	var mu sync.Mutex
	var doneMu sync.Mutex
	results := map[int]error{}

	b := NewBreaker(2, time.Minute, time.Hour)
	p := &Pool[int]{
		Concurrency: 1,
		PerHost:     1,
		Breaker:     b,
		Claim: func(ctx context.Context, n int) ([]int, error) {
			mu.Lock()
			defer mu.Unlock()
			if len(items) == 0 {
				return nil, nil
			}
			if n > len(items) {
				n = len(items)
			}
			out := items[:n]
			items = items[n:]
			return out, nil
		},
		Host: func(int) string { return "panic.example" },
		Handle: func(ctx context.Context, i int) error {
			if i <= 3 {
				panic("unexpected handler crash")
			}
			return nil
		},
		Done: func(ctx context.Context, i int, err error) {
			doneMu.Lock()
			results[i] = err
			doneMu.Unlock()
		},
	}

	if _, err := p.Drain(context.Background()); err != nil {
		t.Fatalf("Drain failed: %v", err)
	}
	for _, id := range []int{1, 2, 3} {
		if results[id] == nil || !strings.Contains(results[id].Error(), "unexpected handler crash") {
			t.Fatalf("expected item %d to fail with panic error, got %v", id, results[id])
		}
		if !IsPermanent(results[id]) {
			t.Fatalf("expected panic error for item %d to be wrapped as Permanent, got %T (%v)", id, results[id], results[id])
		}
	}
	if _, open := b.OpenUntil("panic.example"); open {
		t.Fatal("handler panics must not open the remote host circuit breaker")
	}
	if results[4] != nil {
		t.Fatalf("expected item 4 to succeed after items 1..3 panicked, got %v", results[4])
	}
}

func TestDeferredErrorsDoNotModifyBreaker(t *testing.T) {
	baseErr := errors.New("actor paused")
	wrapped := fmt.Errorf("wrapped: %w", Deferred(baseErr))
	if !IsDeferred(wrapped) {
		t.Fatal("IsDeferred should match wrapped DeferredError")
	}
	if IsDeferred(baseErr) {
		t.Fatal("IsDeferred must be false for plain errors")
	}

	b := NewBreaker(2, time.Minute, time.Hour)
	// Record 1 prior failure (one short of opening).
	b.Failure("h")

	items := []int{1, 2, 3}
	var doneCount int32
	p := &Pool[int]{
		Breaker:     b,
		Concurrency: 1,
		Claim: func(ctx context.Context, n int) ([]int, error) {
			if len(items) == 0 {
				return nil, nil
			}
			it := items[:1]
			items = items[1:]
			return it, nil
		},
		Host:   func(int) string { return "h" },
		Handle: func(ctx context.Context, i int) error { return Deferred(baseErr) },
		Done:   func(ctx context.Context, i int, err error) { atomic.AddInt32(&doneCount, 1) },
	}
	if _, err := p.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&doneCount) != 3 {
		t.Fatalf("expected Done called 3 times, got %d", doneCount)
	}
	if _, open := b.OpenUntil("h"); open {
		t.Fatal("deferred errors must not open the breaker")
	}
	// One more real failure must open the breaker immediately, proving Deferred did not call Success().
	b.Failure("h")
	if _, open := b.OpenUntil("h"); !open {
		t.Fatal("deferred errors must not reset prior breaker failure count")
	}
}

func TestBreakerUTCTimestamps(t *testing.T) {
	b := NewBreaker(2, time.Minute, time.Hour)
	b.Failure("utc.example")
	b.Failure("utc.example")

	until, open := b.OpenUntil("utc.example")
	if !open {
		t.Fatal("expected breaker to be open after reaching threshold")
	}
	if until.Location() != time.UTC {
		t.Fatalf("expected OpenUntil timestamp in UTC, got %v", until.Location())
	}

	b.mu.Lock()
	st := b.state["utc.example"]
	lastFailLoc := st.lastFailure.Location()
	openUntilLoc := st.openUntil.Location()
	b.mu.Unlock()
	if lastFailLoc != time.UTC || openUntilLoc != time.UTC {
		t.Fatalf("expected breaker state timestamps in UTC, got lastFailure=%v openUntil=%v", lastFailLoc, openUntilLoc)
	}
}

func TestPoolRunAndDrainDoNotSpinOnOpenBreaker(t *testing.T) {
	b := NewBreaker(1, time.Minute, time.Hour)
	b.Failure("dead.example")
	if _, open := b.OpenUntil("dead.example"); !open {
		t.Fatal("expected dead.example breaker to be open")
	}

	var drainClaims, drainDeferred, drainHandled int32
	drainPool := &Pool[string]{
		Concurrency: 4,
		PerHost:     2,
		Breaker:     b,
		Claim: func(ctx context.Context, n int) ([]string, error) {
			atomic.AddInt32(&drainClaims, 1)
			out := make([]string, n)
			for i := range out {
				out[i] = "dead.example"
			}
			return out, nil
		},
		Host: func(s string) string { return s },
		Handle: func(ctx context.Context, s string) error {
			atomic.AddInt32(&drainHandled, 1)
			return nil
		},
		Deferred: func(ctx context.Context, s string, until time.Time) {
			if until.Location() != time.UTC {
				t.Errorf("expected UTC deferred timestamp, got %v", until.Location())
			}
			atomic.AddInt32(&drainDeferred, 1)
		},
	}

	doneCh := make(chan struct{})
	var drainCount int
	var drainErr error
	go func() {
		drainCount, drainErr = drainPool.Drain(context.Background())
		close(doneCh)
	}()
	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("Drain spun indefinitely when all claimed items hit an open breaker")
	}
	if drainErr != nil {
		t.Fatalf("Drain returned unexpected error: %v", drainErr)
	}
	wantDrainClaims := int32(maxDrainZeroStartBatches + 1)
	if atomic.LoadInt32(&drainClaims) != wantDrainClaims || drainCount != int(wantDrainClaims)*4 || atomic.LoadInt32(&drainDeferred) != wantDrainClaims*4 || atomic.LoadInt32(&drainHandled) != 0 {
		t.Fatalf("unexpected Drain counts: total=%d claims=%d deferred=%d handled=%d",
			drainCount, drainClaims, drainDeferred, drainHandled)
	}

	// When Deferred == nil, Drain cannot push rows out of the due window so it must stop after 1 claim.
	var noDeferClaims int32
	noDeferPool := &Pool[string]{
		Concurrency: 4,
		PerHost:     2,
		Breaker:     b,
		Claim: func(ctx context.Context, n int) ([]string, error) {
			atomic.AddInt32(&noDeferClaims, 1)
			out := make([]string, n)
			for i := range out {
				out[i] = "dead.example"
			}
			return out, nil
		},
		Host:   func(s string) string { return s },
		Handle: func(ctx context.Context, s string) error { return nil },
	}
	if got, err := noDeferPool.Drain(context.Background()); err != nil || got != 4 || atomic.LoadInt32(&noDeferClaims) != 1 {
		t.Fatalf("expected Deferred==nil Drain to stop after 1 claim (4 items), got total=%d claims=%d err=%v", got, noDeferClaims, err)
	}

	// Verify Pool.Run bounds its inner burst loop to maxRunZeroStartBatches per tick and backs off
	// after maxRunZeroStartTicks consecutive zero-start ticks rather than spinning on a non-mutating mock Claim.
	var runClaims, runDeferred, runHandled int32
	runPool := &Pool[string]{
		Concurrency: 4,
		PerHost:     2,
		Interval:    10 * time.Millisecond,
		MaxInterval: 80 * time.Millisecond,
		Breaker:     b,
		Claim: func(ctx context.Context, n int) ([]string, error) {
			atomic.AddInt32(&runClaims, 1)
			out := make([]string, n)
			for i := range out {
				out[i] = "dead.example"
			}
			return out, nil
		},
		Host: func(s string) string { return s },
		Handle: func(ctx context.Context, s string) error {
			atomic.AddInt32(&runHandled, 1)
			return nil
		},
		Deferred: func(ctx context.Context, s string, until time.Time) {
			atomic.AddInt32(&runDeferred, 1)
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 220*time.Millisecond)
	defer cancel()
	runPool.Run(ctx)

	claims := atomic.LoadInt32(&runClaims)
	// 8 fast ticks at 10ms (80ms) + backed-off ticks (20ms + 40ms + 80ms = 140ms) => ~11 ticks * 8 batches = ~88 claims max.
	if claims == 0 || claims > 120 {
		t.Fatalf("expected Pool.Run to poll with bounded sweeps and backoff on open breaker, got %d claim calls", claims)
	}
	if atomic.LoadInt32(&runHandled) != 0 {
		t.Fatalf("expected 0 handled items for open breaker, got %d", runHandled)
	}
	if atomic.LoadInt32(&runDeferred) != claims*4 {
		t.Fatalf("expected all claimed items deferred (%d), got %d", claims*4, runDeferred)
	}
}

func TestPoolDrainAndRunSweepPastOpenBreakerBacklogToHealthyHosts(t *testing.T) {
	type queuedJob struct {
		id            int
		host          string
		nextAttemptAt time.Time
	}

	newQueue := func(deadCount, healthyCount int) (
		claimFn func(ctx context.Context, n int) ([]int, error),
		deferFn func(ctx context.Context, id int, until time.Time),
		hostFn func(id int) string,
	) {
		var mu sync.Mutex
		now := time.Now().UTC().Add(-time.Minute)
		jobsByID := make(map[int]*queuedJob, deadCount+healthyCount)
		order := make([]int, 0, deadCount+healthyCount)
		nextID := 1
		for i := 0; i < deadCount; i++ {
			id := nextID
			nextID++
			jobsByID[id] = &queuedJob{id: id, host: "dead.example", nextAttemptAt: now.Add(time.Duration(id) * time.Microsecond)}
			order = append(order, id)
		}
		for i := 0; i < healthyCount; i++ {
			id := nextID
			nextID++
			jobsByID[id] = &queuedJob{id: id, host: "healthy.example", nextAttemptAt: now.Add(time.Duration(id) * time.Microsecond)}
			order = append(order, id)
		}
		claimedInFlight := map[int]bool{}

		claimFn = func(ctx context.Context, n int) ([]int, error) {
			mu.Lock()
			defer mu.Unlock()
			cutoff := time.Now().UTC()
			var out []int
			for _, id := range order {
				if len(out) >= n {
					break
				}
				j, ok := jobsByID[id]
				if !ok || claimedInFlight[id] || j.nextAttemptAt.After(cutoff) {
					continue
				}
				claimedInFlight[id] = true
				out = append(out, id)
			}
			return out, nil
		}
		deferFn = func(ctx context.Context, id int, until time.Time) {
			mu.Lock()
			defer mu.Unlock()
			delete(claimedInFlight, id)
			if j, ok := jobsByID[id]; ok {
				j.nextAttemptAt = until
			}
		}
		hostFn = func(id int) string {
			mu.Lock()
			defer mu.Unlock()
			if j, ok := jobsByID[id]; ok {
				return j.host
			}
			return ""
		}
		return claimFn, deferFn, hostFn
	}

	// 1. Pool.Drain: sweep past 64*Concurrency (256) open-breaker dead.example rows to execute healthy.example rows behind them.
	b := NewBreaker(1, time.Minute, time.Hour)
	b.Failure("dead.example")
	if _, open := b.OpenUntil("dead.example"); !open {
		t.Fatal("expected dead.example breaker to be open")
	}

	const conc = 4
	const deadDrainCount = maxDrainZeroStartBatches * conc // 256 >= Concurrency
	const healthyDrainCount = 6

	claimFn, deferFn, hostFn := newQueue(deadDrainCount, healthyDrainCount)
	var drainDeferred, drainHealthyHandled, drainDeadHandled int32
	drainPool := &Pool[int]{
		Concurrency: conc,
		PerHost:     2,
		Breaker:     b,
		Claim:       claimFn,
		Host:        hostFn,
		Handle: func(ctx context.Context, id int) error {
			if hostFn(id) == "dead.example" {
				atomic.AddInt32(&drainDeadHandled, 1)
			} else {
				atomic.AddInt32(&drainHealthyHandled, 1)
			}
			return nil
		},
		Deferred: func(ctx context.Context, id int, until time.Time) {
			deferFn(ctx, id, until)
			atomic.AddInt32(&drainDeferred, 1)
		},
	}

	claimedTotal, err := drainPool.Drain(context.Background())
	if err != nil {
		t.Fatalf("Drain failed: %v", err)
	}
	if atomic.LoadInt32(&drainDeadHandled) != 0 {
		t.Fatalf("expected 0 dead.example jobs handled, got %d", drainDeadHandled)
	}
	if atomic.LoadInt32(&drainDeferred) != deadDrainCount {
		t.Fatalf("expected all %d dead.example jobs deferred, got %d", deadDrainCount, drainDeferred)
	}
	if atomic.LoadInt32(&drainHealthyHandled) != healthyDrainCount {
		t.Fatalf("expected all %d healthy.example jobs behind open-breaker backlog to be drained, got %d (claimedTotal=%d)",
			healthyDrainCount, drainHealthyHandled, claimedTotal)
	}

	// 2. Pool.Run: sweep past 12*Concurrency (48 > maxRunZeroStartBatches*Concurrency) open-breaker dead.example rows
	// across fast burst ticks to execute all healthy.example rows behind them, then go idle cleanly.
	const deadRunCount = 12 * conc
	const healthyRunCount = 5
	runClaimFn, runDeferFn, runHostFn := newQueue(deadRunCount, healthyRunCount)
	var runDeferred, runHealthyHandled, runDeadHandled int32
	allHealthyDone := make(chan struct{})

	runPool := &Pool[int]{
		Concurrency: conc,
		PerHost:     2,
		Interval:    10 * time.Millisecond,
		MaxInterval: 200 * time.Millisecond,
		Breaker:     b,
		Claim:       runClaimFn,
		Host:        runHostFn,
		Handle: func(ctx context.Context, id int) error {
			if runHostFn(id) == "dead.example" {
				atomic.AddInt32(&runDeadHandled, 1)
			} else if atomic.AddInt32(&runHealthyHandled, 1) == healthyRunCount {
				close(allHealthyDone)
			}
			return nil
		},
		Deferred: func(ctx context.Context, id int, until time.Time) {
			runDeferFn(ctx, id, until)
			atomic.AddInt32(&runDeferred, 1)
		},
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		runPool.Run(runCtx)
		close(runDone)
	}()

	select {
	case <-allHealthyDone:
	case <-time.After(2 * time.Second):
		runCancel()
		<-runDone
		t.Fatalf("Pool.Run failed to sweep past open-breaker backlog to healthy hosts: deferred=%d healthyHandled=%d",
			atomic.LoadInt32(&runDeferred), atomic.LoadInt32(&runHealthyHandled))
	}
	runCancel()
	<-runDone

	if atomic.LoadInt32(&runDeadHandled) != 0 {
		t.Fatalf("expected 0 dead.example jobs handled in Run, got %d", runDeadHandled)
	}
	if atomic.LoadInt32(&runDeferred) != deadRunCount {
		t.Fatalf("expected %d dead.example jobs deferred in Run, got %d", deadRunCount, runDeferred)
	}
	if atomic.LoadInt32(&runHealthyHandled) != healthyRunCount {
		t.Fatalf("expected %d healthy.example jobs handled in Run, got %d", healthyRunCount, runHealthyHandled)
	}
}

func TestPoolRunResetsZeroStartTicksAfterIdle(t *testing.T) {
	b := NewBreaker(1, time.Minute, time.Hour)
	b.Failure("dead.example")
	if _, open := b.OpenUntil("dead.example"); !open {
		t.Fatal("expected dead.example breaker to be open")
	}

	const conc = 4
	var mu sync.Mutex
	phase := 1
	phase1Claims := 0
	phase1Exhausted := make(chan struct{})
	phase2IdleSeen := make(chan struct{})
	phase3DeadRemaining := 44 * conc // requires 6 ticks at maxRunZeroStartBatches=8
	phase3HealthyPending := 2
	phase3Done := make(chan struct{})

	p := &Pool[string]{
		Concurrency: conc,
		PerHost:     2,
		Interval:    15 * time.Millisecond,
		MaxInterval: 400 * time.Millisecond,
		Breaker:     b,
		Claim: func(ctx context.Context, n int) ([]string, error) {
			mu.Lock()
			defer mu.Unlock()
			switch phase {
			case 1:
				phase1Claims++
				// Exhaust maxRunZeroStartTicks (8) ticks * maxRunZeroStartBatches (8) batches = 64 claims,
				// plus 1 more tick to exceed maxRunZeroStartTicks.
				if phase1Claims == (maxRunZeroStartTicks+1)*maxRunZeroStartBatches {
					phase = 2
					close(phase1Exhausted)
				}
				out := make([]string, n)
				for i := range out {
					out[i] = "dead.example"
				}
				return out, nil
			case 2:
				select {
				case <-phase2IdleSeen:
				default:
					close(phase2IdleSeen)
				}
				return nil, nil
			case 3:
				var out []string
				for len(out) < n && phase3DeadRemaining > 0 {
					out = append(out, "dead.example")
					phase3DeadRemaining--
				}
				for len(out) < n && phase3HealthyPending > 0 {
					out = append(out, "healthy.example")
					phase3HealthyPending--
				}
				return out, nil
			default:
				return nil, nil
			}
		},
		Host: func(s string) string { return s },
		Handle: func(ctx context.Context, s string) error {
			if s == "healthy.example" {
				mu.Lock()
				if phase == 3 && phase3HealthyPending == 0 {
					select {
					case <-phase3Done:
					default:
						close(phase3Done)
					}
				}
				mu.Unlock()
			}
			return nil
		},
		Deferred: func(ctx context.Context, s string, until time.Time) {},
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		p.Run(ctx)
		close(runDone)
	}()

	select {
	case <-phase1Exhausted:
	case <-time.After(2 * time.Second):
		cancel()
		<-runDone
		t.Fatal("timed out waiting for phase 1 open-breaker sweep to exhaust zeroStartTicks")
	}

	select {
	case <-phase2IdleSeen:
	case <-time.After(2 * time.Second):
		cancel()
		<-runDone
		t.Fatal("timed out waiting for phase 2 idle tick")
	}

	// Give the idle tick a moment to finish updating zeroStartTicks=0 and enter timer wait,
	// then start phase 3 and wake the pool. With zeroStartTicks reset, 6 fast ticks at 15ms take ~75-120ms;
	// without the reset, exponential backoff (15+30+60+120+240ms = 465ms+) would exceed the deadline.
	time.Sleep(10 * time.Millisecond)
	mu.Lock()
	phase = 3
	mu.Unlock()
	start := time.Now()
	p.Wake()

	select {
	case <-phase3Done:
		elapsed := time.Since(start)
		if elapsed > 300*time.Millisecond {
			t.Errorf("phase 3 took %v (>300ms), suggesting zeroStartTicks was not reset after idle", elapsed)
		}
	case <-time.After(350 * time.Millisecond):
		cancel()
		<-runDone
		t.Fatal("phase 3 did not complete within 350ms; zeroStartTicks was likely not reset after idle")
	}

	cancel()
	<-runDone
}
