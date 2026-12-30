// Package ratelimit provides keyed token-bucket limiters (per remote host, per client IP).
package ratelimit

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Keyed holds one token bucket per key. Idle keys are swept so memory stays bounded.
type Keyed struct {
	mu        sync.Mutex
	limit     rate.Limit
	burst     int
	entries   map[string]*entry
	lastSweep time.Time
}

type entry struct {
	lim           *rate.Limiter
	seen          time.Time
	trailingUntil time.Time
}

// NewPerMinute returns a limiter allowing perMinute events per key with the given burst.
// A non-positive perMinute disables limiting (Allow always returns true).
func NewPerMinute(perMinute, burst int) *Keyed {
	if perMinute <= 0 {
		return nil
	}
	if burst <= 0 {
		burst = perMinute
	}
	return &Keyed{limit: rate.Limit(float64(perMinute) / 60.0), burst: burst, entries: map[string]*entry{}, lastSweep: time.Now()}
}

// NewPerHour returns a limiter allowing perHour events per key with the given burst.
// A non-positive perHour disables limiting (Allow always returns true).
func NewPerHour(perHour, burst int) *Keyed {
	if perHour <= 0 {
		return nil
	}
	if burst <= 0 {
		burst = perHour
	}
	return &Keyed{limit: rate.Limit(float64(perHour) / 3600.0), burst: burst, entries: map[string]*entry{}, lastSweep: time.Now()}
}

// maxKeyedEntries bounds in-memory rate-limiter state under distributed IP/host floods.
const maxKeyedEntries = 20000

// HasTokens reports whether key currently has at least 1 token available without consuming it.
// A nil *Keyed always returns true.
func (k *Keyed) HasTokens(key string) bool {
	if k == nil {
		return true
	}
	now := time.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	e, ok := k.entries[key]
	if !ok {
		return true
	}
	return e.lim.TokensAt(now) >= 1
}

func (k *Keyed) getOrCreateLocked(key string, now time.Time) *entry {
	if now.Sub(k.lastSweep) > time.Minute || len(k.entries) >= maxKeyedEntries {
		for existingKey, e := range k.entries {
			if now.Sub(e.seen) > 10*time.Minute {
				delete(k.entries, existingKey)
			}
		}
		k.lastSweep = now
	}
	e, ok := k.entries[key]
	if !ok {
		if len(k.entries) >= maxKeyedEntries {
			// Evict oldest-seen entry among a small probe sample to stay strictly memory-bounded.
			var oldestKey string
			var oldestTime time.Time
			probed := 0
			for existingKey, existing := range k.entries {
				if probed == 0 || existing.seen.Before(oldestTime) {
					oldestKey = existingKey
					oldestTime = existing.seen
				}
				probed++
				if probed >= 16 {
					break
				}
			}
			if oldestKey != "" {
				delete(k.entries, oldestKey)
			}
		}
		e = &entry{lim: rate.NewLimiter(k.limit, k.burst)}
		k.entries[key] = e
	}
	e.seen = now
	return e
}

// Allow reports whether an event for key may happen now. A nil *Keyed allows everything.
func (k *Keyed) Allow(key string) bool {
	if k == nil {
		return true
	}
	now := time.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	e := k.getOrCreateLocked(key, now)
	return e.lim.AllowN(now, 1)
}

// AllowOrDelay consumes a token and returns 0 when key is within rate limits.
// When exhausted, it reserves at most one trailing slot and returns the delay until that slot,
// so rapid bursts coalesce onto a single delayed delivery without pushing the deadline further out.
func (k *Keyed) AllowOrDelay(key string) time.Duration {
	if k == nil {
		return 0
	}
	now := time.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	e := k.getOrCreateLocked(key, now)
	if e.lim.AllowN(now, 1) {
		e.trailingUntil = time.Time{}
		return 0
	}
	if e.trailingUntil.After(now) {
		return e.trailingUntil.Sub(now)
	}
	r := e.lim.ReserveN(now, 1)
	d := r.DelayFrom(now)
	e.trailingUntil = now.Add(d)
	return d
}
