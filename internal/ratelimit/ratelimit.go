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
	lim  *rate.Limiter
	seen time.Time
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

// Allow reports whether an event for key may happen now. A nil *Keyed allows everything.
func (k *Keyed) Allow(key string) bool {
	if k == nil {
		return true
	}
	now := time.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	if now.Sub(k.lastSweep) > time.Minute {
		for key, e := range k.entries {
			if now.Sub(e.seen) > 10*time.Minute {
				delete(k.entries, key)
			}
		}
		k.lastSweep = now
	}
	e, ok := k.entries[key]
	if !ok {
		e = &entry{lim: rate.NewLimiter(k.limit, k.burst)}
		k.entries[key] = e
	}
	e.seen = now
	return e.lim.AllowN(now, 1)
}
