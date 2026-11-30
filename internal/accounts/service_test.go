package accounts

import (
	"context"
	"encoding/base32"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"potatodrive/internal/auth"
	"potatodrive/internal/secretbox"
	"potatodrive/internal/store"
)

var (
	ctx        = context.Background()
	cheapHash  = auth.Params{MemoryKiB: 19 * 1024, Iterations: 2, Parallelism: 1, SaltLen: 16, KeyLen: 32}
	clientIP   = netip.MustParseAddr("203.0.113.1")
	otherIP    = netip.MustParseAddr("198.51.100.7")
	b32        = base32.StdEncoding.WithPadding(base32.NoPadding)
	startOfDay = time.Unix(1_700_000_000, 0)
)

const pw = "correct horse battery"

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

type fixture struct {
	svc *Service
	st  *store.Store
	clk *fakeClock
}

// newFixture builds a Service on a temporary database. The failed-login limit
// is 3 unless mutate says otherwise, so tests that fail on purpose stay short.
func newFixture(t *testing.T, mutate func(*Config)) *fixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "potato.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	hasher, err := auth.NewHasher(cheapHash, 2)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, secretbox.KeySize)
	key[0] = 1
	box, err := secretbox.New(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig
	cfg.Limiter = auth.LimiterConfig{MaxFailures: 3, BaseLockout: time.Minute, MaxLockout: time.Hour, Forget: time.Hour, MaxKeys: 100}
	if mutate != nil {
		mutate(&cfg)
	}
	svc, err := New(st, hasher, box, cfg)
	if err != nil {
		t.Fatal(err)
	}
	clk := &fakeClock{t: startOfDay}
	svc.now = clk.now
	return &fixture{svc: svc, st: st, clk: clk}
}

func (f *fixture) user(t *testing.T, name string) Identity {
	t.Helper()
	id, err := f.svc.CreateUser(ctx, name, pw, false)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *fixture) login(name, password, code string, ip netip.Addr) (Login, error) {
	return f.svc.Login(ctx, LoginRequest{Name: name, Password: password, Code: code, IP: ip})
}

func isRateLimited(err error) bool {
	var rl *RateLimitedError
	return errors.As(err, &rl) && rl.RetryAfter > 0
}

func TestLoginAndSessionLifecycle(t *testing.T) {
	f := newFixture(t, nil)
	alice := f.user(t, "alice")

	l, err := f.login("Alice", pw, "", clientIP) // the name is matched ignoring case
	if err != nil {
		t.Fatal(err)
	}
	if l.Token == "" || l.Identity != alice || !l.ExpiresAt.Equal(startOfDay.Add(DefaultConfig.SessionTTL)) {
		t.Fatalf("unexpected login %+v", l)
	}
	who, err := f.svc.Authenticate(ctx, l.Token)
	if err != nil || who != alice {
		t.Fatalf("Authenticate = %+v, %v", who, err)
	}

	if err := f.svc.Logout(ctx, l.Token); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authenticate(ctx, l.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("Authenticate after logout: %v, want ErrSessionInvalid", err)
	}
	if err := f.svc.Logout(ctx, l.Token); err != nil {
		t.Errorf("logging out twice: %v", err)
	}
	if err := f.svc.Logout(ctx, "not a token"); err != nil {
		t.Errorf("logging out a malformed token: %v", err)
	}
	if _, err := f.svc.Authenticate(ctx, "not a token"); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("malformed token: %v, want ErrSessionInvalid", err)
	}
}

// The answer must not tell a wrong password from an unknown or disabled user.
func TestFailedLoginsLookAlike(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Limiter.MaxFailures = 50 })
	alice := f.user(t, "alice")
	f.user(t, "dora")
	if err := f.st.SetUserDisabled(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}

	cases := map[string]LoginRequest{
		"wrong password":       {Name: "dora", Password: "not the password", IP: clientIP},
		"unknown user":         {Name: "nobody", Password: pw, IP: clientIP},
		"disabled, right pass": {Name: "alice", Password: pw, IP: clientIP},
		"empty password":       {Name: "dora", Password: "", IP: clientIP},
		"oversized password":   {Name: "dora", Password: strings.Repeat("x", 5000), IP: clientIP},
		"junk name":            {Name: "../../x\x00", Password: pw, IP: clientIP},
	}
	for name, req := range cases {
		l, err := f.svc.Login(ctx, req)
		if !errors.Is(err, ErrInvalidCredentials) || l.Token != "" {
			t.Errorf("%s: %+v, %v; want ErrInvalidCredentials and no token", name, l, err)
		}
	}
}

func TestLoginRateLimit(t *testing.T) {
	f := newFixture(t, nil) // 3 failures allowed
	f.user(t, "alice")
	f.user(t, "bob")

	for i := 0; i < 3; i++ {
		if _, err := f.login("alice", "wrong password!", "", clientIP); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	// Locked even with the right password: a guesser learns nothing from it.
	if _, err := f.login("alice", pw, "", clientIP); !isRateLimited(err) {
		t.Fatalf("right password while locked out: %v, want a rate limit error", err)
	}
	// The account is locked from every address.
	if _, err := f.login("alice", pw, "", otherIP); !isRateLimited(err) {
		t.Fatalf("locked account from another address: %v, want a rate limit error", err)
	}
	// The address is locked for every account.
	if _, err := f.login("bob", pw, "", clientIP); !isRateLimited(err) {
		t.Fatalf("locked address with another account: %v, want a rate limit error", err)
	}
	// Anyone else is unaffected.
	if _, err := f.login("bob", pw, "", otherIP); err != nil {
		t.Fatalf("unrelated login: %v", err)
	}
}

// A guesser who owns an account must not clear its own address counter by
// logging in to that account between guesses.
func TestSuccessDoesNotResetTheAddressLimiter(t *testing.T) {
	f := newFixture(t, nil) // 3 failures allowed
	f.user(t, "victim")
	f.user(t, "mine")

	for i := 0; i < 2; i++ {
		f.login("victim", "wrong password!", "", clientIP)
	}
	if _, err := f.login("mine", pw, "", clientIP); err != nil {
		t.Fatalf("own login: %v", err)
	}
	f.login("victim", "wrong password!", "", clientIP) // third failure from this address
	if _, err := f.login("mine", pw, "", clientIP); !isRateLimited(err) {
		t.Fatalf("after a login in between, the address must still be locked: %v", err)
	}
}

func enroll(t *testing.T, f *fixture, who Identity) (secret []byte, recovery []string) {
	t.Helper()
	e, err := f.svc.BeginTOTP(ctx, who)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(e.URI, "otpauth://totp/PotatoDrive:"+who.Name+"?") {
		t.Fatalf("unexpected URI %q", e.URI)
	}
	secret, err = b32.DecodeString(e.Secret)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err = f.svc.ConfirmTOTP(ctx, who.ID, auth.TOTPCode(secret, auth.TOTPStep(f.clk.now())))
	if err != nil {
		t.Fatal(err)
	}
	return secret, recovery
}

func TestSecondFactor(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Limiter.MaxFailures = 50 })
	alice := f.user(t, "alice")

	e, err := f.svc.BeginTOTP(ctx, alice)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := b32.DecodeString(e.Secret)
	if len(secret) != auth.TOTPSecretLen {
		t.Fatalf("secret has %d bytes", len(secret))
	}
	if _, err := f.login("alice", pw, "", clientIP); err != nil {
		t.Fatalf("an unconfirmed second factor must not block login: %v", err)
	}
	if _, err := f.svc.ConfirmTOTP(ctx, alice.ID, "000000"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong confirmation code: %v, want ErrInvalidCode", err)
	}
	codes, err := f.svc.ConfirmTOTP(ctx, alice.ID, auth.TOTPCode(secret, auth.TOTPStep(f.clk.now())))
	if err != nil || len(codes) != DefaultConfig.RecoveryCodes {
		t.Fatalf("ConfirmTOTP = %d codes, %v", len(codes), err)
	}
	if _, err := f.svc.BeginTOTP(ctx, alice); !errors.Is(err, store.ErrExists) {
		t.Fatalf("starting over with a confirmed factor: %v, want store.ErrExists", err)
	}
	if _, err := f.svc.ConfirmTOTP(ctx, alice.ID, "123456"); !errors.Is(err, store.ErrExists) {
		t.Fatalf("confirming twice: %v, want store.ErrExists", err)
	}

	// The password alone is no longer enough, and saying so costs nothing.
	for i := 0; i < 10; i++ {
		if _, err := f.login("alice", pw, "", clientIP); !errors.Is(err, ErrSecondFactorRequired) {
			t.Fatalf("login without a code: %v, want ErrSecondFactorRequired", err)
		}
	}

	// The confirmation code used the current step; reusing it is a replay.
	cur := auth.TOTPCode(secret, auth.TOTPStep(f.clk.now()))
	if _, err := f.login("alice", pw, cur, clientIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("replay of the confirmation code: %v, want ErrInvalidCredentials", err)
	}
	f.clk.advance(30 * time.Second)
	next := auth.TOTPCode(secret, auth.TOTPStep(f.clk.now()))
	if _, err := f.login("alice", pw, next, clientIP); err != nil {
		t.Fatalf("login with a fresh code: %v", err)
	}
	if _, err := f.login("alice", pw, next, clientIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("second use of the same code: %v, want ErrInvalidCredentials", err)
	}
	for _, bad := range []string{"000000", "12345", "abcdef", "1234567"} {
		if _, err := f.login("alice", pw, bad, clientIP); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("code %q: %v, want ErrInvalidCredentials", bad, err)
		}
	}
	if _, err := f.login("alice", "wrong password!", next, clientIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("right code, wrong password: %v, want ErrInvalidCredentials", err)
	}

	// Recovery codes work once each, however they are typed.
	if _, err := f.login("alice", pw, codes[0], clientIP); err != nil {
		t.Fatalf("recovery code: %v", err)
	}
	if _, err := f.login("alice", pw, codes[0], clientIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("recovery code reused: %v, want ErrInvalidCredentials", err)
	}
	typed := strings.ToUpper(strings.ReplaceAll(codes[1], "-", " "))
	if _, err := f.login("alice", pw, typed, clientIP); err != nil {
		t.Fatalf("recovery code typed as %q: %v", typed, err)
	}
}

// A request that read the factor's state before another request used the same
// code still sees the old last-used step, so the in-memory check alone would
// accept it. Feeding checkSecondFactor the same stale snapshot twice replays
// that interleaving deterministically: only the store's atomic update stops
// the second use.
func TestStaleSnapshotCannotReplayACode(t *testing.T) {
	f := newFixture(t, nil)
	alice := f.user(t, "alice")
	secret, _ := enroll(t, f, alice)
	f.clk.advance(30 * time.Second) // leave the step the confirmation used

	snapshot, err := f.st.TOTPOf(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	code := auth.TOTPCode(secret, auth.TOTPStep(f.clk.now()))

	first, err := f.svc.checkSecondFactor(ctx, alice.ID, snapshot, code)
	if err != nil || !first {
		t.Fatalf("first use of the code: %v, %v; want accepted", first, err)
	}
	second, err := f.svc.checkSecondFactor(ctx, alice.ID, snapshot, code)
	if err != nil || second {
		t.Fatalf("second use from a stale snapshot: %v, %v; want refused", second, err)
	}
}
func TestTOTPCodeWithSpacesIsAccepted(t *testing.T) {
	f := newFixture(t, nil)
	alice := f.user(t, "alice")
	secret, _ := enroll(t, f, alice)
	f.clk.advance(30 * time.Second)
	code := auth.TOTPCode(secret, auth.TOTPStep(f.clk.now()))
	if _, err := f.login("alice", pw, " "+code[:3]+" "+code[3:]+"\t", clientIP); err != nil {
		t.Fatalf("code typed with spaces: %v", err)
	}
}

func TestLoginNeedsAClientAddress(t *testing.T) {
	f := newFixture(t, nil)
	f.user(t, "alice")
	if _, err := f.login("alice", pw, "", netip.Addr{}); !errors.Is(err, ErrNoClientAddress) {
		t.Fatalf("login without an address: %v, want ErrNoClientAddress", err)
	}
	// The refused attempt must not count against anyone.
	if _, err := f.login("alice", pw, "", clientIP); err != nil {
		t.Fatalf("login with an address: %v", err)
	}
}

func TestSessionErrMapsMissingRows(t *testing.T) {
	if err := sessionErr(store.ErrNotFound); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("sessionErr(ErrNotFound) = %v, want ErrSessionInvalid", err)
	}
	other := errors.New("disk on fire")
	if err := sessionErr(other); err != other {
		t.Errorf("sessionErr changed an unrelated error to %v", err)
	}
}

func TestDisableTOTPNeedsThePassword(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Limiter.MaxFailures = 50 })
	alice := f.user(t, "alice")
	enroll(t, f, alice)

	if err := f.svc.DisableTOTP(ctx, alice.ID, "wrong password!"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v, want ErrInvalidCredentials", err)
	}
	if _, err := f.login("alice", pw, "", clientIP); !errors.Is(err, ErrSecondFactorRequired) {
		t.Fatalf("the factor was removed by a wrong password: %v", err)
	}
	if err := f.svc.DisableTOTP(ctx, alice.ID, pw); err != nil {
		t.Fatal(err)
	}
	if _, err := f.login("alice", pw, "", clientIP); err != nil {
		t.Fatalf("login after removing the factor: %v", err)
	}
	if left, _ := f.st.UnusedRecoveryCodes(ctx, alice.ID); len(left) != 0 {
		t.Fatalf("%d recovery codes survive removing the factor", len(left))
	}
	if _, err := f.svc.BeginTOTP(ctx, alice); err != nil {
		t.Fatalf("enrolling again: %v", err)
	}
}

func TestTOTPSecretIsSealedAndBoundToItsUser(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Limiter.MaxFailures = 50 })
	alice := f.user(t, "alice")
	bob := f.user(t, "bob")
	secret, _ := enroll(t, f, alice)

	stored, err := f.st.TOTPOf(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored.SecretEnc), string(secret)) {
		t.Fatal("the TOTP secret is stored in the clear")
	}

	// Copying alice's sealed secret into bob's row must not open for bob.
	if err := f.st.SetTOTP(ctx, bob.ID, stored.SecretEnc); err != nil {
		t.Fatal(err)
	}
	if err := f.st.ConfirmTOTP(ctx, bob.ID, stored.SecretEnc, 1, nil); err != nil {
		t.Fatal(err)
	}
	code := auth.TOTPCode(secret, auth.TOTPStep(f.clk.now()))
	l, err := f.login("bob", pw, code, clientIP)
	if !errors.Is(err, secretbox.ErrOpen) || l.Token != "" {
		t.Fatalf("login with a copied secret: %+v, %v; want secretbox.ErrOpen and no token", l, err)
	}
}

func TestSignedInAgreesWithAuthenticate(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.SessionTTL = 3 * time.Hour
		c.IdleTTL = time.Hour
	})
	f.user(t, "alice")
	f.user(t, "bob")
	alice, err := f.login("alice", pw, "", clientIP)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := f.login("bob", pw, "", clientIP)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.svc.SignedIn(ctx); err != nil || n != 2 {
		t.Fatalf("right after signing in: %d, %v; want 2", n, err)
	}

	// Alice keeps using her session; Bob does not, and his hour of idleness ends.
	f.clk.advance(50 * time.Minute)
	if _, err := f.svc.Authenticate(ctx, alice.Token); err != nil {
		t.Fatal(err)
	}
	f.clk.advance(11 * time.Minute)
	if n, err := f.svc.SignedIn(ctx); err != nil || n != 1 {
		t.Fatalf("after Bob went idle: %d, %v; want 1", n, err)
	}
	// The count says what Authenticate says.
	if _, err := f.svc.Authenticate(ctx, bob.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("Bob's idle session still authenticates: %v", err)
	}
	if _, err := f.svc.Authenticate(ctx, alice.Token); err != nil {
		t.Errorf("Alice's session was counted but does not authenticate: %v", err)
	}
}

func TestSessionLifetimeAndIdleTimeout(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.SessionTTL = 3 * time.Hour
		c.IdleTTL = time.Hour
	})
	f.user(t, "alice")

	// Active use keeps a session alive past the idle limit but not past the
	// absolute one.
	l, err := f.login("alice", pw, "", clientIP)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, true, true, false} {
		f.clk.advance(50 * time.Minute)
		_, err := f.svc.Authenticate(ctx, l.Token)
		if (err == nil) != want {
			t.Fatalf("after %d minutes: Authenticate = %v, want valid=%v", (i+1)*50, err, want)
		}
	}

	// An unused session dies at the idle limit.
	l, err = f.login("alice", pw, "", clientIP)
	if err != nil {
		t.Fatal(err)
	}
	f.clk.advance(61 * time.Minute)
	if _, err := f.svc.Authenticate(ctx, l.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("idle session: %v, want ErrSessionInvalid", err)
	}
	if _, err := f.st.SessionByHash(ctx, mustHash(t, l.Token), f.clk.now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an idle session is still stored: %v", err)
	}
}

func mustHash(t *testing.T, token string) []byte {
	t.Helper()
	h, ok := auth.SessionTokenHash(token)
	if !ok {
		t.Fatalf("malformed token %q", token)
	}
	return h
}

func TestDisablingAUserEndsTheirSessions(t *testing.T) {
	f := newFixture(t, nil)
	alice := f.user(t, "alice")
	l, err := f.login("alice", pw, "", clientIP)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetUserDisabled(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authenticate(ctx, l.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("session of a disabled user: %v, want ErrSessionInvalid", err)
	}
	if err := f.st.SetUserDisabled(ctx, alice.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authenticate(ctx, l.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("session came back after enabling the user: %v, want ErrSessionInvalid", err)
	}
}

func TestChangePassword(t *testing.T) {
	f := newFixture(t, nil) // 3 failures allowed
	alice := f.user(t, "alice")
	current, _ := f.login("alice", pw, "", clientIP)
	other, _ := f.login("alice", pw, "", otherIP)
	const newPw = "a brand new passphrase"

	if err := f.svc.ChangePassword(ctx, alice.ID, current.Token, "wrong password!", newPw); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong old password: %v, want ErrInvalidCredentials", err)
	}
	if err := f.svc.ChangePassword(ctx, alice.ID, current.Token, pw, "short"); !errors.Is(err, auth.ErrPasswordShort) {
		t.Fatalf("weak new password: %v, want ErrPasswordShort", err)
	}
	if _, err := f.svc.Authenticate(ctx, other.Token); err != nil {
		t.Fatalf("a refused change ended another session: %v", err)
	}

	if err := f.svc.ChangePassword(ctx, alice.ID, current.Token, pw, newPw); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authenticate(ctx, current.Token); err != nil {
		t.Errorf("the session that changed the password was ended: %v", err)
	}
	if _, err := f.svc.Authenticate(ctx, other.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("another session survived the change: %v", err)
	}
	if _, err := f.login("alice", pw, "", otherIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("the old password still works: %v", err)
	}
	if _, err := f.login("alice", newPw, "", otherIP); err != nil {
		t.Errorf("the new password does not work: %v", err)
	}
}

func TestPasswordChecksAreRateLimited(t *testing.T) {
	f := newFixture(t, nil) // 3 failures allowed
	alice := f.user(t, "alice")
	for i := 0; i < 3; i++ {
		f.svc.DisableTOTP(ctx, alice.ID, "wrong password!")
	}
	if err := f.svc.DisableTOTP(ctx, alice.ID, pw); !isRateLimited(err) {
		t.Fatalf("right password after 3 wrong ones: %v, want a rate limit error", err)
	}
	if err := f.svc.ChangePassword(ctx, alice.ID, "", pw, "another good passphrase"); !isRateLimited(err) {
		t.Fatalf("ChangePassword while locked out: %v, want a rate limit error", err)
	}
}

// A hash made with older, weaker settings is replaced by a login that proves
// the password.
// A login that verified the old password must not write a hash of it after
// the password was changed in the meantime.
func TestHashUpgradeDoesNotUndoAPasswordChange(t *testing.T) {
	f := newFixture(t, nil)
	alice := f.user(t, "alice")
	before, _ := f.st.UserByID(ctx, alice.ID)

	const newPw = "a brand new passphrase"
	if err := f.svc.ChangePassword(ctx, alice.ID, "", pw, newPw); err != nil {
		t.Fatal(err)
	}
	f.svc.upgradeHash(ctx, before, pw) // the stale login finishes now

	if _, err := f.login("alice", pw, "", clientIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("the old password works again: %v", err)
	}
	if _, err := f.login("alice", newPw, "", clientIP); err != nil {
		t.Fatalf("the new password stopped working: %v", err)
	}
}

// Many concurrent wrong guesses must not all get past the limit.
func TestConcurrentGuessesAreBounded(t *testing.T) {
	f := newFixture(t, nil) // 3 failures allowed
	f.user(t, "alice")
	const n = 20
	results := make(chan error, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			<-start
			_, err := f.login("alice", "wrong password!", "", clientIP)
			results <- err
		}()
	}
	close(start)
	checked := 0
	for i := 0; i < n; i++ {
		if errors.Is(<-results, ErrInvalidCredentials) {
			checked++
		}
	}
	if checked > 3 {
		t.Fatalf("%d concurrent guesses were checked, the limit is 3", checked)
	}
}

func TestLoginUpgradesAWeakHash(t *testing.T) {
	f := newFixture(t, nil)
	old, err := auth.NewHasher(cheapHash, 1)
	if err != nil {
		t.Fatal(err)
	}
	oldHash, err := old.Hash(ctx, pw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.CreateUser(ctx, "legacy", oldHash, false); err != nil {
		t.Fatal(err)
	}
	// A hasher with higher settings than the one that made the stored hash.
	strong, err := auth.NewHasher(auth.Params{MemoryKiB: 32 * 1024, Iterations: 3, Parallelism: 1, SaltLen: 16, KeyLen: 32}, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.svc.hasher = strong

	if _, err := f.login("legacy", pw, "", clientIP); err != nil {
		t.Fatal(err)
	}
	u, _ := f.st.UserByName(ctx, "legacy")
	if u.PasswordHash == oldHash || !strings.Contains(u.PasswordHash, "m=32768,t=3,") {
		t.Fatalf("hash not upgraded: %q", u.PasswordHash)
	}
	if _, err := f.login("legacy", pw, "", clientIP); err != nil {
		t.Fatalf("login with the upgraded hash: %v", err)
	}
}

func TestCreateUser(t *testing.T) {
	f := newFixture(t, nil)
	if _, err := f.svc.CreateUser(ctx, "alice", "short", false); !errors.Is(err, auth.ErrPasswordShort) {
		t.Errorf("weak password: %v, want ErrPasswordShort", err)
	}
	if _, err := f.svc.CreateUser(ctx, "bad name", pw, false); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("invalid name: %v, want store.ErrInvalid", err)
	}
	admin, err := f.svc.CreateUser(ctx, "root", pw, true)
	if err != nil || !admin.IsAdmin || admin.Name != "root" {
		t.Fatalf("CreateUser = %+v, %v", admin, err)
	}
	if _, err := f.svc.CreateUser(ctx, "ROOT", pw, false); !errors.Is(err, store.ErrExists) {
		t.Errorf("duplicate name: %v, want store.ErrExists", err)
	}
	u, _ := f.st.UserByID(ctx, admin.ID)
	if u.PasswordHash == pw || !strings.HasPrefix(u.PasswordHash, "$argon2id$") {
		t.Errorf("password stored as %q", u.PasswordHash)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	f := newFixture(t, nil)
	bad := map[string]func(*Config){
		"no issuer":      func(c *Config) { c.Issuer = "" },
		"colon issuer":   func(c *Config) { c.Issuer = "a:b" },
		"no session ttl": func(c *Config) { c.SessionTTL = 0 },
		"no idle ttl":    func(c *Config) { c.IdleTTL = -time.Second },
		"no recovery":    func(c *Config) { c.RecoveryCodes = 0 },
	}
	for name, mutate := range bad {
		cfg := DefaultConfig
		mutate(&cfg)
		if _, err := New(f.st, f.svc.hasher, f.svc.box, cfg); err == nil {
			t.Errorf("%s: New accepted the config", name)
		}
	}
}
