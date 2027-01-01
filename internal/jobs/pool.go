// Package jobs runs durable queue work with bounded global and per-host concurrency and a
// per-host circuit breaker, so one slow or dead remote server never stalls the others.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"
)

// PermanentError marks a failure that retrying cannot fix (e.g. HTTP 404/410). It does not
// count against the host's circuit breaker.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// Permanent wraps err as a PermanentError.
func Permanent(err error) error { return &PermanentError{Err: err} }

// IsPermanent reports whether err is (or wraps) a PermanentError.
func IsPermanent(err error) bool {
	var p *PermanentError
	return errors.As(err, &p)
}

// DeferredError marks a job that was deferred locally (e.g. actor paused or agents frozen)
// rather than succeeding or failing against the remote host. It neither closes nor trips
// the host's circuit breaker.
type DeferredError struct{ Err error }

func (e *DeferredError) Error() string { return e.Err.Error() }
func (e *DeferredError) Unwrap() error { return e.Err }

// Deferred wraps err as a DeferredError.
func Deferred(err error) error { return &DeferredError{Err: err} }

// IsDeferred reports whether err is (or wraps) a DeferredError.
func IsDeferred(err error) bool {
	var d *DeferredError
	return errors.As(err, &d)
}

type hostSemaphore struct {
	ch   chan struct{}
	refs int // active + waiting goroutines; guarded by hostMu so sweepIdle never deletes active semaphores
}

// Pool processes items claimed from a durable queue.
type Pool[T any] struct {
	Concurrency int
	PerHost     int
	Interval    time.Duration
	MaxInterval time.Duration

	Claim    func(ctx context.Context, n int) ([]T, error)
	Host     func(T) string
	Handle   func(ctx context.Context, item T) error
	Done     func(ctx context.Context, item T, err error)
	Deferred func(ctx context.Context, item T, until time.Time)

	Breaker *Breaker

	once     sync.Once
	sem      chan struct{} // bounds active Handle() executions globally
	claimSem chan struct{} // bounds total claimed items (active + waiting on per-host slot)
	wake     chan struct{}
	hostMu   sync.Mutex
	hostSem  map[string]*hostSemaphore
	wg       sync.WaitGroup
}

func (p *Pool[T]) init() {
	p.once.Do(func() {
		if p.Concurrency <= 0 {
			p.Concurrency = 32
		}
		if p.PerHost <= 0 {
			p.PerHost = 4
		}
		if p.Interval <= 0 {
			p.Interval = 200 * time.Millisecond
		}
		if p.MaxInterval <= 0 {
			p.MaxInterval = max(p.Interval, 3*time.Second)
		}
		if p.Breaker == nil {
			p.Breaker = NewBreaker(5, time.Minute, time.Hour)
		}
		p.sem = make(chan struct{}, p.Concurrency)
		p.claimSem = make(chan struct{}, max(p.Concurrency*2, p.Concurrency))
		p.wake = make(chan struct{}, 1)
		p.hostSem = map[string]*hostSemaphore{}
	})
}

// Wake nudges a running Pool to claim due work immediately without waiting for its next poll timer.
func (p *Pool[T]) Wake() {
	p.init()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *Pool[T]) acquireHostSem(host string) *hostSemaphore {
	p.hostMu.Lock()
	defer p.hostMu.Unlock()
	hs, ok := p.hostSem[host]
	if !ok {
		hs = &hostSemaphore{ch: make(chan struct{}, p.PerHost)}
		p.hostSem[host] = hs
	}
	hs.refs++
	return hs
}

func (p *Pool[T]) releaseHostSem(hs *hostSemaphore) {
	p.hostMu.Lock()
	hs.refs--
	p.hostMu.Unlock()
}

// sweepIdle removes unused per-host semaphores and expired circuit-breaker entries so memory stays bounded.
func (p *Pool[T]) sweepIdle() {
	p.hostMu.Lock()
	for host, hs := range p.hostSem {
		if hs.refs == 0 && len(hs.ch) == 0 {
			delete(p.hostSem, host)
		}
	}
	p.hostMu.Unlock()
	if p.Breaker != nil {
		p.Breaker.Sweep()
	}
}

func (p *Pool[T]) runHandle(ctx context.Context, item T, host string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.ErrorContext(ctx, "job handler panicked",
				"host", host,
				"panic", r,
				"stack", string(debug.Stack()),
			)
			err = Permanent(fmt.Errorf("job handler panic: %v", r))
		}
	}()
	return p.Handle(ctx, item)
}

// dispatch claims up to the free capacity and starts workers. It returns the number claimed and started.
func (p *Pool[T]) dispatch(ctx context.Context) (claimed int, started int, err error) {
	freeGlobal := cap(p.sem) - len(p.sem)
	freeClaim := cap(p.claimSem) - len(p.claimSem)
	toClaim := min(freeGlobal, freeClaim)
	if toClaim <= 0 {
		return 0, 0, nil
	}
	items, err := p.Claim(ctx, toClaim)
	if err != nil {
		return 0, 0, err
	}
	for _, item := range items {
		host := ""
		if p.Host != nil {
			host = p.Host(item)
		}
		if until, open := p.Breaker.OpenUntil(host); open {
			if p.Deferred != nil {
				p.Deferred(ctx, item, until)
			}
			continue
		}
		p.claimSem <- struct{}{}
		p.wg.Add(1)
		started++
		go func(item T, host string) {
			defer func() {
				<-p.claimSem
				p.wg.Done()
				// A freed slot claims more work immediately instead of waiting for the next tick.
				select {
				case p.wake <- struct{}{}:
				default:
				}
			}()
			defer func() {
				if r := recover(); r != nil {
					slog.ErrorContext(ctx, "job worker panicked",
						"host", host,
						"panic", r,
						"stack", string(debug.Stack()),
					)
				}
			}()
			// Acquire the per-host slot BEFORE occupying a global worker slot so one slow remote
			// host never starves deliveries to healthy hosts.
			hs := p.acquireHostSem(host)
			defer p.releaseHostSem(hs)
			select {
			case hs.ch <- struct{}{}:
			case <-ctx.Done():
				if p.Deferred != nil {
					p.Deferred(ctx, item, time.Now().UTC())
				}
				return
			}
			defer func() { <-hs.ch }()

			if until, open := p.Breaker.OpenUntil(host); open {
				if p.Deferred != nil {
					p.Deferred(ctx, item, until)
				}
				return
			}

			select {
			case p.sem <- struct{}{}:
			case <-ctx.Done():
				if p.Deferred != nil {
					p.Deferred(ctx, item, time.Now().UTC())
				}
				return
			}
			err := p.runHandle(ctx, item, host)
			<-p.sem

			if err == nil {
				p.Breaker.Success(host)
			} else if !IsPermanent(err) && !IsDeferred(err) && ctx.Err() == nil {
				p.Breaker.Failure(host)
			}
			if p.Done != nil {
				p.Done(ctx, item, err)
			}
		}(item, host)
	}
	return len(items), started, nil
}

const (
	maxDrainZeroStartBatches = 64
	maxRunZeroStartBatches   = 8
	maxRunZeroStartTicks     = 8
)

// Run claims and processes items until ctx is cancelled (using adaptive backoff when idle),
// then waits for in-flight work to finish cleanly.
func (p *Pool[T]) Run(ctx context.Context) {
	p.init()
	curInterval := p.Interval
	timer := time.NewTimer(curInterval)
	defer timer.Stop()
	sweepTicker := time.NewTicker(5 * time.Minute)
	defer sweepTicker.Stop()

	var lastClaimErrLog time.Time
	zeroStartTicks := 0
	for {
		woke := false
		select {
		case <-ctx.Done():
			p.wg.Wait()
			return
		case <-sweepTicker.C:
			p.sweepIdle()
			continue
		case <-timer.C:
		case <-p.wake:
			woke = true
		}

		claimedAny := false
		deferredFullBatch := false
		zeroStartBatches := 0
		for {
			free := min(cap(p.sem)-len(p.sem), cap(p.claimSem)-len(p.claimSem))
			if free <= 0 {
				break
			}
			n, started, err := p.dispatch(ctx)
			if err != nil {
				deferredFullBatch = false
				if ctx.Err() == nil && time.Since(lastClaimErrLog) >= 30*time.Second {
					slog.ErrorContext(ctx, "job pool claim failed", "error", err.Error())
					lastClaimErrLog = time.Now()
				}
				break
			}
			if ctx.Err() != nil {
				break
			}
			if started > 0 {
				claimedAny = true
				deferredFullBatch = false
				zeroStartBatches = 0
				if n < free {
					break
				}
				continue
			}
			deferredFullBatch = n == free && p.Deferred != nil
			if deferredFullBatch {
				zeroStartBatches++
				if zeroStartBatches < maxRunZeroStartBatches {
					continue
				}
			}
			break
		}

		keepFastPoll := woke || claimedAny || len(p.claimSem) > 0
		if claimedAny {
			zeroStartTicks = 0
		} else if deferredFullBatch {
			zeroStartTicks++
			if zeroStartTicks <= maxRunZeroStartTicks {
				keepFastPoll = true
			}
		} else {
			zeroStartTicks = 0
		}
		if keepFastPoll {
			curInterval = p.Interval
		} else {
			curInterval = min(curInterval*2, p.MaxInterval)
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(curInterval)
	}
}

// Drain synchronously processes everything currently due and returns how many items were claimed.
// Used by tests and one-shot tools.
func (p *Pool[T]) Drain(ctx context.Context) (int, error) {
	p.init()
	total := 0
	zeroStartBatches := 0
	for {
		n, started, err := p.dispatch(ctx)
		total += n
		if err != nil {
			p.wg.Wait()
			return total, err
		}
		if started > 0 {
			zeroStartBatches = 0
			continue
		}
		p.wg.Wait()
		if n > 0 {
			if p.Deferred != nil && zeroStartBatches < maxDrainZeroStartBatches && ctx.Err() == nil {
				zeroStartBatches++
				continue
			}
			// All claimed items were immediately deferred by an open breaker and either Deferred is nil
			// or we reached the sweep cap; stop instead of spinning.
			return total, nil
		}
		// Work finishing may have enqueued nothing new for this pool; one more look then stop.
		n2, started2, err := p.dispatch(ctx)
		total += n2
		if err != nil || n2 == 0 {
			p.wg.Wait()
			return total, err
		}
		if started2 > 0 {
			zeroStartBatches = 0
			continue
		}
		p.wg.Wait()
		if p.Deferred != nil && zeroStartBatches < maxDrainZeroStartBatches && ctx.Err() == nil {
			zeroStartBatches++
			continue
		}
		return total, nil
	}
}

// Breaker opens a host after `threshold` consecutive failures, for base*2^(extra failures)
// capped at max. Any success closes it.
type Breaker struct {
	mu        sync.Mutex
	threshold int
	base, max time.Duration
	state     map[string]*hostState
}

type hostState struct {
	failures    int
	openUntil   time.Time
	lastFailure time.Time
}

// NewBreaker constructs a Breaker.
func NewBreaker(threshold int, base, max time.Duration) *Breaker {
	return &Breaker{threshold: threshold, base: base, max: max, state: map[string]*hostState{}}
}

// OpenUntil reports whether host is currently open and until when.
func (b *Breaker) OpenUntil(host string) (time.Time, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.state[host]
	if !ok || st.openUntil.IsZero() || time.Now().UTC().After(st.openUntil) {
		return time.Time{}, false
	}
	return st.openUntil, true
}

// Sweep removes expired open-breaker and stale sub-threshold records so host failure tracking stays bounded.
func (b *Breaker) Sweep() {
	now := time.Now().UTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	ttl := max(b.max, 10*time.Minute)
	for host, st := range b.state {
		if !st.openUntil.IsZero() {
			if now.After(st.openUntil.Add(ttl)) {
				delete(b.state, host)
			}
		} else if !st.lastFailure.IsZero() && now.After(st.lastFailure.Add(ttl)) {
			delete(b.state, host)
		}
	}
}

// Success closes the breaker for host.
func (b *Breaker) Success(host string) {
	b.mu.Lock()
	delete(b.state, host)
	b.mu.Unlock()
}

// Failure records a transient failure for host.
func (b *Breaker) Failure(host string) {
	now := time.Now().UTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.state[host]
	if !ok {
		st = &hostState{}
		b.state[host] = st
	}
	st.failures++
	st.lastFailure = now
	if st.failures >= b.threshold {
		d := b.base << min(st.failures-b.threshold, 10)
		if d > b.max || d <= 0 {
			d = b.max
		}
		st.openUntil = now.Add(d)
	}
}
