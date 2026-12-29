package jobs

import (
	"context"
	"errors"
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
