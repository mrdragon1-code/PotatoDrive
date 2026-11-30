package auth

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRecoveryCodes(t *testing.T) {
	codes, hashes, err := NewRecoveryCodes(10)
	if err != nil || len(codes) != 10 || len(hashes) != 10 {
		t.Fatalf("NewRecoveryCodes = %d codes, %d hashes, %v", len(codes), len(hashes), err)
	}
	format := regexp.MustCompile(`^[a-z2-7]{4}(-[a-z2-7]{4}){3}$`)
	seen := map[string]bool{}
	for i, c := range codes {
		if !format.MatchString(c) {
			t.Errorf("code %q has an unexpected format", c)
		}
		if seen[c] {
			t.Errorf("code %q repeated", c)
		}
		seen[c] = true
		if got := MatchRecoveryCode(c, hashes); got != i {
			t.Errorf("code %d matched index %d", i, got)
		}
	}
}

func TestMatchRecoveryCodeIgnoresFormatting(t *testing.T) {
	codes, hashes, _ := NewRecoveryCodes(3)
	c := codes[1]
	variants := []string{
		strings.ToUpper(c),
		strings.ReplaceAll(c, "-", ""),
		strings.ReplaceAll(c, "-", " "),
		strings.ReplaceAll(c, "-", "\t"),
		"  " + c + " ",
		"\n" + c + "\r\n",
		strings.ToUpper(strings.ReplaceAll(c, "-", " - ")),
	}
	for _, v := range variants {
		if got := MatchRecoveryCode(v, hashes); got != 1 {
			t.Errorf("MatchRecoveryCode(%q) = %d, want 1", v, got)
		}
	}
	for _, bad := range []string{"", "aaaa-bbbb-cccc-dddd", c[:len(c)-1], c + "a"} {
		if got := MatchRecoveryCode(bad, hashes); got != -1 {
			t.Errorf("MatchRecoveryCode(%q) = %d, want -1", bad, got)
		}
	}
	if got := MatchRecoveryCode(c, nil); got != -1 {
		t.Errorf("no stored hashes: %d, want -1", got)
	}
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// try runs one attempt through Begin and reports whether it was admitted and,
// if not, how long the key must wait.
func try(l *Limiter, key string, failed bool) (bool, time.Duration) {
	done, ok, wait := l.Begin(key)
	if ok {
		done(failed)
	}
	return ok, wait
}

func fail(l *Limiter, key string) { try(l, key, true) }

func allowed(l *Limiter, key string) (bool, time.Duration) { return try(l, key, false) }

func newTestLimiter(cfg LimiterConfig) (*Limiter, *fakeClock) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	l := NewLimiter(cfg)
	l.now = clk.now
	return l, clk
}

func TestLimiterLocksOutAndDoubles(t *testing.T) {
	cfg := LimiterConfig{MaxFailures: 3, BaseLockout: 10 * time.Second, MaxLockout: time.Minute, Forget: time.Hour, MaxKeys: 100}
	l, clk := newTestLimiter(cfg)

	for i := 0; i < 2; i++ {
		fail(l, "alice")
		if ok, _ := allowed(l, "alice"); !ok {
			t.Fatalf("locked out after %d failures", i+1)
		}
	}
	fail(l, "alice") // third failure starts the first lockout
	ok, wait := allowed(l, "alice")
	if ok || wait != 10*time.Second {
		t.Fatalf("after 3 failures: ok=%v wait=%v, want locked for 10s", ok, wait)
	}
	if ok, _ := allowed(l, "bob"); !ok {
		t.Error("another key must not be affected")
	}

	clk.advance(10 * time.Second)
	if ok, _ := allowed(l, "alice"); !ok {
		t.Fatal("still locked after the lockout ended")
	}
	for i, want := range []time.Duration{20 * time.Second, 40 * time.Second, time.Minute, time.Minute} {
		fail(l, "alice")
		if ok, wait := allowed(l, "alice"); ok || wait != want {
			t.Fatalf("lockout %d: ok=%v wait=%v, want %v", i+2, ok, wait, want)
		}
		clk.advance(want)
	}
}

func TestLimiterSuccessAndForget(t *testing.T) {
	cfg := LimiterConfig{MaxFailures: 2, BaseLockout: time.Minute, MaxLockout: time.Hour, Forget: 10 * time.Minute, MaxKeys: 100}
	l, clk := newTestLimiter(cfg)

	fail(l, "a")
	l.Success("a")
	fail(l, "a") // counts as the first failure again
	if ok, _ := allowed(l, "a"); !ok {
		t.Error("Success did not reset the count")
	}

	fail(l, "b")
	clk.advance(11 * time.Minute) // quiet for longer than Forget
	fail(l, "b")                  // counts as the first failure again
	if ok, _ := allowed(l, "b"); !ok {
		t.Error("old failures were not forgotten")
	}
	fail(l, "b")
	if ok, _ := allowed(l, "b"); ok {
		t.Error("two recent failures must lock out")
	}
}

func TestLimiterBoundsMemory(t *testing.T) {
	cfg := LimiterConfig{MaxFailures: 5, BaseLockout: time.Minute, MaxLockout: time.Hour, Forget: time.Hour, MaxKeys: 50}
	l, _ := newTestLimiter(cfg)
	for i := 0; i < 500; i++ {
		fail(l, string(rune('a'+i%26))+string(rune('A'+i/26)))
	}
	if n := len(l.entries); n > cfg.MaxKeys {
		t.Fatalf("limiter holds %d keys, limit is %d", n, cfg.MaxKeys)
	}
}

// Spraying failures from many keys must not flush a lockout that is active.
func TestLimiterNeverEvictsActiveLockouts(t *testing.T) {
	cfg := LimiterConfig{MaxFailures: 2, BaseLockout: time.Minute, MaxLockout: time.Hour, Forget: time.Hour, MaxKeys: 5}
	l, _ := newTestLimiter(cfg)
	fail(l, "victim")
	fail(l, "victim")
	if ok, _ := allowed(l, "victim"); ok {
		t.Fatal("setup: victim should be locked out")
	}

	for i := 0; i < 200; i++ {
		fail(l, string(rune('a'+i%26))+string(rune('A'+i/26)))
	}
	if ok, _ := allowed(l, "victim"); ok {
		t.Fatal("an active lockout was evicted by a spray of other keys")
	}
	if n := len(l.entries); n > cfg.MaxKeys {
		t.Fatalf("limiter holds %d keys, limit is %d", n, cfg.MaxKeys)
	}
}

// When every slot holds an active lockout, a new key is refused for a moment
// rather than pushing a lockout out or slipping through unlimited.
func TestLimiterFullOfLockoutsKeepsThem(t *testing.T) {
	cfg := LimiterConfig{MaxFailures: 1, BaseLockout: time.Minute, MaxLockout: time.Hour, Forget: time.Hour, MaxKeys: 3}
	l, clk := newTestLimiter(cfg)
	for _, k := range []string{"a", "b", "c"} {
		fail(l, k)
	}
	if ok, wait := allowed(l, "newcomer"); ok || wait <= 0 {
		t.Fatalf("new key with a full table: ok=%v wait=%v, want refused with a wait", ok, wait)
	}
	if len(l.entries) != 3 {
		t.Fatalf("limiter holds %d keys, want 3", len(l.entries))
	}
	for _, k := range []string{"a", "b", "c"} {
		if ok, _ := allowed(l, k); ok {
			t.Errorf("lockout of %q was dropped", k)
		}
	}
	clk.advance(time.Minute) // lockouts end, so there is room again
	fail(l, "newcomer")
	if _, tracked := l.entries["newcomer"]; !tracked {
		t.Error("newcomer still untracked after the lockouts ended")
	}
}

func TestLimiterIgnoresFailuresDuringLockout(t *testing.T) {
	cfg := LimiterConfig{MaxFailures: 2, BaseLockout: 10 * time.Second, MaxLockout: time.Hour, Forget: time.Hour, MaxKeys: 10}
	l, clk := newTestLimiter(cfg)
	fail(l, "a")
	fail(l, "a")
	for i := 0; i < 50; i++ {
		fail(l, "a") // hammering a locked key
	}
	if ok, wait := allowed(l, "a"); ok || wait != 10*time.Second {
		t.Fatalf("hammering changed the lockout: ok=%v wait=%v, want locked for 10s", ok, wait)
	}
	clk.advance(10 * time.Second)
	fail(l, "a")
	if ok, wait := allowed(l, "a"); ok || wait != 20*time.Second {
		t.Fatalf("next lockout: ok=%v wait=%v, want 20s", ok, wait)
	}
}

// A burst of guesses must not all pass the limit before the first failure is
// recorded: at most MaxFailures attempts may be in flight at once.
func TestLimiterBurstIsBoundedByTheBudget(t *testing.T) {
	cfg := LimiterConfig{MaxFailures: 5, BaseLockout: 10 * time.Second, MaxLockout: time.Minute, Forget: time.Hour, MaxKeys: 100}
	l, clk := newTestLimiter(cfg)

	var dones []func(bool)
	for i := 0; i < 50; i++ {
		if done, ok, _ := l.Begin("k"); ok {
			dones = append(dones, done)
		}
	}
	if len(dones) != 5 {
		t.Fatalf("%d attempts admitted at once, want 5", len(dones))
	}
	if ok, wait := allowed(l, "k"); ok || wait <= 0 {
		t.Fatalf("a sixth concurrent attempt: ok=%v wait=%v, want refused with a wait", ok, wait)
	}

	// Finishing one frees exactly one slot, however often done is called.
	dones[0](false)
	dones[0](false)
	dones[0](true)
	if done, ok, _ := l.Begin("k"); !ok {
		t.Fatal("a slot was not freed by finishing an attempt")
	} else {
		dones = append(dones, done)
	}
	if ok, _ := allowed(l, "k"); ok {
		t.Fatal("calling done again freed an extra slot")
	}

	// The remaining attempts all fail: the key is locked out.
	for _, d := range dones[1:] {
		d(true)
	}
	if ok, wait := allowed(l, "k"); ok || wait != 10*time.Second {
		t.Fatalf("after 5 failures: ok=%v wait=%v, want locked for 10s", ok, wait)
	}

	// Once the lockout ends the key is on probation: one attempt at a time.
	clk.advance(10 * time.Second)
	first, ok, _ := l.Begin("k")
	if !ok {
		t.Fatal("no attempt allowed after the lockout ended")
	}
	if ok, _ := allowed(l, "k"); ok {
		t.Fatal("two concurrent attempts allowed on probation")
	}
	first(false)
	if ok, _ := allowed(l, "k"); !ok {
		t.Fatal("no attempt allowed after the probation attempt ended")
	}
}

func TestLimiterNeverEvictsAttemptsInProgress(t *testing.T) {
	cfg := LimiterConfig{MaxFailures: 5, BaseLockout: time.Minute, MaxLockout: time.Hour, Forget: time.Hour, MaxKeys: 3}
	l, _ := newTestLimiter(cfg)
	busy, ok, _ := l.Begin("busy")
	if !ok {
		t.Fatal("setup")
	}
	for i := 0; i < 100; i++ {
		fail(l, string(rune('a'+i%26))+string(rune('A'+i/26)))
	}
	if a := l.entries["busy"]; a == nil || a.inflight != 1 {
		t.Fatalf("an attempt in progress lost its entry: %+v", a)
	}
	busy(true) // must still be accounted for, not panic or leak
	if a := l.entries["busy"]; a == nil || a.failures != 1 || a.inflight != 0 {
		t.Fatalf("after finishing: %+v", a)
	}
}

func TestLimiterSuccessKeepsAttemptsInProgress(t *testing.T) {
	cfg := LimiterConfig{MaxFailures: 5, BaseLockout: time.Minute, MaxLockout: time.Hour, Forget: time.Hour, MaxKeys: 10}
	l, _ := newTestLimiter(cfg)
	fail(l, "k")
	done, _, _ := l.Begin("k")
	l.Success("k") // a login succeeded while another attempt is running
	if a := l.entries["k"]; a == nil || a.failures != 0 || a.inflight != 1 {
		t.Fatalf("after Success with an attempt in progress: %+v", a)
	}
	done(false)
	if _, still := l.entries["k"]; still {
		t.Fatal("a clean, idle entry was not removed")
	}
}

func TestIPKey(t *testing.T) {
	cases := []struct{ in, want string }{
		{"203.0.113.9", "203.0.113.9"},
		{"::ffff:203.0.113.9", "203.0.113.9"},
		{"2001:db8:1:2::1", "2001:db8:1:2::/64"},
		{"2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"},
		{"2001:db8:1:3::1", "2001:db8:1:3::/64"},
	}
	for _, c := range cases {
		if got := IPKey(netip.MustParseAddr(c.in)); got != c.want {
			t.Errorf("IPKey(%s) = %s, want %s", c.in, got, c.want)
		}
	}
}
