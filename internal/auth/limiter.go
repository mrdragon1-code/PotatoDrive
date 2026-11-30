package auth

import (
	"net/netip"
	"sync"
	"time"
)

// LimiterConfig tunes a Limiter.
type LimiterConfig struct {
	// MaxFailures is how many failures a key may make before it is locked
	// out. It is also how many attempts may run at once.
	MaxFailures int
	// BaseLockout is the first lockout. Each further failure doubles it.
	BaseLockout time.Duration
	// MaxLockout caps the lockout.
	MaxLockout time.Duration
	// Forget is how long a key must stay quiet before its failures are
	// forgotten.
	Forget time.Duration
	// MaxKeys bounds memory. Past it, quiet entries and entries that are idle
	// and not locked out are dropped to make room; entries with an attempt in
	// progress or an active lockout never are. If nothing can be dropped, new
	// keys are refused until something ends.
	MaxKeys int
}

// DefaultLimiterConfig locks a key for 30 seconds after 5 failures, doubling
// up to 15 minutes.
var DefaultLimiterConfig = LimiterConfig{
	MaxFailures: 5,
	BaseLockout: 30 * time.Second,
	MaxLockout:  15 * time.Minute,
	Forget:      time.Hour,
	MaxKeys:     100_000,
}

type attempts struct {
	failures    int
	inflight    int
	lockedUntil time.Time
	last        time.Time
}

// Limiter slows down guessing. It counts failed attempts per key and locks
// the key out for a growing time. The caller picks the keys, and each choice
// has a price. Keyed by client address (see IPKey), a guesser is slowed down
// per address, so a botnet still gets many tries. Keyed by account name, a
// guesser cannot rotate addresses, but anyone can lock that account out for
// up to MaxLockout by failing on purpose. A login handler should use both and
// accept that trade.
//
// An attempt is reserved with Begin before the slow check it protects, not
// counted after it. Counting afterwards would let a burst of concurrent
// requests all pass the limit before the first failure was recorded.
type Limiter struct {
	cfg LimiterConfig
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*attempts
}

// NewLimiter returns a Limiter using cfg.
func NewLimiter(cfg LimiterConfig) *Limiter {
	return &Limiter{cfg: cfg, now: time.Now, entries: make(map[string]*attempts)}
}

// Begin reserves one attempt for key. When it returns ok, the caller must call
// done exactly once when the attempt ends, with failed true if the guess was
// wrong. Calling it again does nothing. Do not call done with failed for
// errors that say nothing about the guess, such as a database error.
//
// Begin refuses, with how long to wait, while the key is locked out. It also
// refuses when the failures already recorded plus the attempts in progress
// would reach MaxFailures, so at most that many guesses can be in flight
// before the first one is judged. Once a lockout has ended the key is on
// probation: one attempt at a time, and a failure locks it out for longer.
//
// An attempt that began before a lockout and fails after it started is not
// counted again.
func (l *Limiter) Begin(key string) (done func(failed bool), ok bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	a := l.entries[key]
	if a != nil && now.Before(a.lockedUntil) {
		return nil, false, a.lockedUntil.Sub(now)
	}
	if a != nil && a.inflight == 0 && now.Sub(a.last) > l.cfg.Forget {
		delete(l.entries, key)
		a = nil
	}
	if a == nil {
		if !l.makeRoom(now) {
			// Every slot holds an active lockout or an attempt in progress.
			// Letting this key through untracked would give a large botnet
			// unlimited guesses, so it waits instead.
			return nil, false, time.Second
		}
		a = &attempts{}
		l.entries[key] = a
	}
	if a.inflight >= max(1, l.cfg.MaxFailures-a.failures) {
		return nil, false, time.Second
	}
	a.inflight++
	var once sync.Once
	return func(failed bool) { once.Do(func() { l.finish(key, a, failed) }) }, true, 0
}

func (l *Limiter) finish(key string, a *attempts, failed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	a.inflight--
	if failed && !now.Before(a.lockedUntil) {
		a.failures++
		a.last = now
		if over := a.failures - l.cfg.MaxFailures; over >= 0 {
			lock := l.cfg.BaseLockout
			for i := 0; i < over && lock < l.cfg.MaxLockout; i++ {
				lock *= 2
			}
			a.lockedUntil = now.Add(min(lock, l.cfg.MaxLockout))
		}
	}
	if a.inflight == 0 && a.failures == 0 && l.entries[key] == a {
		delete(l.entries, key)
	}
}

// Success forgets the failures of key, and lifts its probation.
func (l *Limiter) Success(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.entries[key]
	if a == nil {
		return
	}
	a.failures = 0
	a.lockedUntil = time.Time{}
	if a.inflight == 0 {
		delete(l.entries, key)
	}
}

// makeRoom frees a slot for a new key and reports whether it succeeded. It
// drops entries that have been quiet for Forget, then any idle entry that is
// not locked out, which only costs it its failure count. It never drops an
// active lockout or an attempt in progress: otherwise a guesser could flush a
// lockout by spraying failures from many addresses. The caller holds l.mu.
func (l *Limiter) makeRoom(now time.Time) bool {
	if len(l.entries) < l.cfg.MaxKeys {
		return true
	}
	busy := func(a *attempts) bool { return a.inflight > 0 || now.Before(a.lockedUntil) }
	for k, a := range l.entries {
		if !busy(a) && now.Sub(a.last) > l.cfg.Forget {
			delete(l.entries, k)
		}
	}
	if len(l.entries) < l.cfg.MaxKeys {
		return true
	}
	for k, a := range l.entries {
		if !busy(a) {
			delete(l.entries, k)
			if len(l.entries) < l.cfg.MaxKeys {
				return true
			}
		}
	}
	return false
}

// IPKey returns the limiter key for a client address. IPv4 addresses are used
// whole. IPv6 addresses are cut to their /64, because one subscriber usually
// controls a whole /64 and could otherwise rotate through billions of
// addresses.
func IPKey(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.String()
		}
	}
	return addr.String()
}
