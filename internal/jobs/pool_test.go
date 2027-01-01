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
