package accounts

import (
	"errors"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"potatodrive/internal/store"
)

const (
	rpID   = "drive.example"
	origin = "https://drive.example"
)

func newPasskeyFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixture(t, func(c *Config) {
		c.Limiter.MaxFailures = 50
		c.Passkeys = &PasskeyConfig{RPID: rpID, DisplayName: "PotatoDrive", Origins: []string{origin}}
	})
}

// registerPasskey adds a passkey made by a to the account of who.
func registerPasskey(t *testing.T, f *fixture, who Identity, a *softAuthenticator, name string) PasskeyInfo {
	t.Helper()
	opts, id, err := f.svc.BeginPasskeyRegistration(ctx, who.ID, pw)
	if err != nil {
		t.Fatal(err)
	}
	info, err := f.svc.FinishPasskeyRegistration(ctx, who.ID, id, name, a.register(opts))
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func passkeyLogin(t *testing.T, f *fixture, a *softAuthenticator) (Login, error) {
	t.Helper()
	opts, id, err := f.svc.BeginPasskeyLogin(clientIP)
	if err != nil {
		t.Fatal(err)
	}
	return f.svc.FinishPasskeyLogin(ctx, id, a.login(opts), clientIP)
}

func TestPasskeyRegistrationAndLogin(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	enroll(t, f, alice) // a passkey login must not also ask for the TOTP code

	a := newSoftAuthenticator(t, origin, rpID)
	info := registerPasskey(t, f, alice, a, "Work laptop")
	if info.ID == 0 || info.Name != "Work laptop" || info.Synced {
		t.Fatalf("unexpected passkey %+v", info)
	}

	l, err := passkeyLogin(t, f, a)
	if err != nil {
		t.Fatalf("passkey login: %v", err)
	}
	if who, err := f.svc.Authenticate(ctx, l.Token); err != nil || who != alice {
		t.Fatalf("session from a passkey login = %+v, %v", who, err)
	}

	list, err := f.svc.ListPasskeys(ctx, alice.ID)
	if err != nil || len(list) != 1 || list[0].LastUsedAt.IsZero() {
		t.Fatalf("ListPasskeys = %+v, %v", list, err)
	}

	// The signature counter is stored, so a second login works and moves on.
	if _, err := passkeyLogin(t, f, a); err != nil {
		t.Fatalf("second passkey login: %v", err)
	}
}

func TestSyncedPasskeyIsReported(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	a := newSoftAuthenticator(t, origin, rpID)
	a.synced = true
	if info := registerPasskey(t, f, alice, a, "Phone"); !info.Synced {
		t.Fatalf("a backed-up passkey is not reported as synced: %+v", info)
	}
	if _, err := passkeyLogin(t, f, a); err != nil {
		t.Fatalf("login with a synced passkey: %v", err)
	}
}

func TestPasskeyRegistrationNeedsThePassword(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	if _, _, err := f.svc.BeginPasskeyRegistration(ctx, alice.ID, "wrong password!"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v, want ErrInvalidCredentials", err)
	}
}

func TestPasskeyCeremoniesAreBoundAndSingleUse(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	bob := f.user(t, "bob")
	a := newSoftAuthenticator(t, origin, rpID)

	// A registration begun by alice cannot be finished as bob.
	opts, id, err := f.svc.BeginPasskeyRegistration(ctx, alice.ID, pw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.FinishPasskeyRegistration(ctx, bob.ID, id, "Stolen", a.register(opts)); !errors.Is(err, ErrCeremonyExpired) {
		t.Fatalf("finishing alice's ceremony as bob: %v, want ErrCeremonyExpired", err)
	}

	// A bad name does not spend the ceremony.
	opts, id, _ = f.svc.BeginPasskeyRegistration(ctx, alice.ID, pw)
	resp := a.register(opts)
	if _, err := f.svc.FinishPasskeyRegistration(ctx, alice.ID, id, "  ", resp); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("blank name: %v, want ErrInvalidName", err)
	}
	if _, err := f.svc.FinishPasskeyRegistration(ctx, alice.ID, id, "Laptop", resp); err != nil {
		t.Fatalf("retry with a good name: %v", err)
	}
	if _, err := f.svc.FinishPasskeyRegistration(ctx, alice.ID, id, "Again", resp); !errors.Is(err, ErrCeremonyExpired) {
		t.Fatalf("finishing a ceremony twice: %v, want ErrCeremonyExpired", err)
	}

	// A login ceremony is single use, and a registration id is not a login id.
	opts, id, _ = f.svc.BeginPasskeyLogin(clientIP)
	assertion := a.login(opts)
	if _, err := f.svc.FinishPasskeyLogin(ctx, id, assertion, clientIP); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.FinishPasskeyLogin(ctx, id, assertion, clientIP); !errors.Is(err, ErrCeremonyExpired) {
		t.Fatalf("replaying a login on its ceremony: %v, want ErrCeremonyExpired", err)
	}
	_, regID, _ := f.svc.BeginPasskeyRegistration(ctx, alice.ID, pw)
	if _, err := f.svc.FinishPasskeyLogin(ctx, regID, assertion, clientIP); !errors.Is(err, ErrCeremonyExpired) {
		t.Fatalf("a registration id used for login: %v, want ErrCeremonyExpired", err)
	}

	// An old assertion does not answer a new challenge.
	_, fresh, _ := f.svc.BeginPasskeyLogin(clientIP)
	if _, err := f.svc.FinishPasskeyLogin(ctx, fresh, assertion, clientIP); !errors.Is(err, ErrInvalidPasskey) {
		t.Fatalf("an old assertion on a new ceremony: %v, want ErrInvalidPasskey", err)
	}
}

func TestPasskeyCeremonyExpires(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	a := newSoftAuthenticator(t, origin, rpID)
	registerPasskey(t, f, alice, a, "Laptop")

	opts, id, _ := f.svc.BeginPasskeyLogin(clientIP)
	f.clk.advance(ceremonyTTL + time.Second)
	if _, err := f.svc.FinishPasskeyLogin(ctx, id, a.login(opts), clientIP); !errors.Is(err, ErrCeremonyExpired) {
		t.Fatalf("an expired ceremony: %v, want ErrCeremonyExpired", err)
	}
}

func TestPasskeyVerificationFailures(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	a := newSoftAuthenticator(t, origin, rpID)
	registerPasskey(t, f, alice, a, "Laptop")

	cases := map[string]func(*softAuthenticator){
		"no user verification": func(x *softAuthenticator) { x.skipUV = true },
		"forged signature":     func(x *softAuthenticator) { x.forgeSD = true },
		"phishing origin":      func(x *softAuthenticator) { x.origin = "https://drive.example.evil" },
		"another site":         func(x *softAuthenticator) { x.rpID = "evil.example" },
	}
	for name, mutate := range cases {
		b := *a
		mutate(&b)
		l, err := passkeyLogin(t, f, &b)
		if !errors.Is(err, ErrInvalidPasskey) || l.Token != "" {
			t.Errorf("%s: %+v, %v; want ErrInvalidPasskey and no session", name, l, err)
		}
		a.count = b.count // keep the counter moving forward like a real device
	}

	// A key the server never saw.
	stranger := newSoftAuthenticator(t, origin, rpID)
	stranger.handle = a.handle
	if _, err := passkeyLogin(t, f, stranger); !errors.Is(err, ErrInvalidPasskey) {
		t.Errorf("unknown credential: %v, want ErrInvalidPasskey", err)
	}
	// Garbage instead of a response.
	_, id, _ := f.svc.BeginPasskeyLogin(clientIP)
	if _, err := f.svc.FinishPasskeyLogin(ctx, id, []byte(`{"id":`), clientIP); !errors.Is(err, ErrInvalidPasskey) {
		t.Errorf("malformed response: %v, want ErrInvalidPasskey", err)
	}

	if _, err := passkeyLogin(t, f, a); err != nil {
		t.Fatalf("the real passkey still works after the failures: %v", err)
	}
}

func TestPasskeyRegistrationFromAnotherOriginFails(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	a := newSoftAuthenticator(t, "https://evil.example", rpID)
	opts, id, _ := f.svc.BeginPasskeyRegistration(ctx, alice.ID, pw)
	if _, err := f.svc.FinishPasskeyRegistration(ctx, alice.ID, id, "Laptop", a.register(opts)); !errors.Is(err, ErrInvalidPasskey) {
		t.Fatalf("registration from another origin: %v, want ErrInvalidPasskey", err)
	}
	if list, _ := f.svc.ListPasskeys(ctx, alice.ID); len(list) != 0 {
		t.Fatalf("a refused registration stored a passkey: %+v", list)
	}
}

// A counter that goes backwards means two devices may hold the same key.
func TestClonedPasskeyIsRefused(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	a := newSoftAuthenticator(t, origin, rpID)
	registerPasskey(t, f, alice, a, "Laptop")
	for i := 0; i < 3; i++ {
		if _, err := passkeyLogin(t, f, a); err != nil {
			t.Fatal(err)
		}
	}
	clone := *a
	clone.count = 1 // the copy lags behind the original
	if _, err := passkeyLogin(t, f, &clone); !errors.Is(err, ErrInvalidPasskey) {
		t.Fatalf("a passkey whose counter went back: %v, want ErrInvalidPasskey", err)
	}
}

func TestDisabledUserCannotUseAPasskey(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	a := newSoftAuthenticator(t, origin, rpID)
	registerPasskey(t, f, alice, a, "Laptop")
	if err := f.st.SetUserDisabled(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := passkeyLogin(t, f, a); !errors.Is(err, ErrInvalidPasskey) {
		t.Fatalf("passkey of a disabled user: %v, want ErrInvalidPasskey", err)
	}
}

func TestDeletePasskey(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	bob := f.user(t, "bob")
	a := newSoftAuthenticator(t, origin, rpID)
	info := registerPasskey(t, f, alice, a, "Laptop")

	if err := f.svc.DeletePasskey(ctx, alice.ID, info.ID, "wrong password!"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v, want ErrInvalidCredentials", err)
	}
	if err := f.svc.DeletePasskey(ctx, bob.ID, info.ID, pw); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("bob deleting alice's passkey: %v, want store.ErrNotFound", err)
	}
	if err := f.svc.DeletePasskey(ctx, alice.ID, info.ID, pw); err != nil {
		t.Fatal(err)
	}
	if _, err := passkeyLogin(t, f, a); !errors.Is(err, ErrInvalidPasskey) {
		t.Fatalf("login with a deleted passkey: %v, want ErrInvalidPasskey", err)
	}
}

func TestSamePasskeyCannotBeRegisteredTwice(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	a := newSoftAuthenticator(t, origin, rpID)
	registerPasskey(t, f, alice, a, "Laptop")

	opts, id, _ := f.svc.BeginPasskeyRegistration(ctx, alice.ID, pw)
	_, err := f.svc.FinishPasskeyRegistration(ctx, alice.ID, id, "Again", a.register(opts))
	if !errors.Is(err, store.ErrExists) {
		t.Fatalf("the same credential registered twice: %v, want store.ErrExists", err)
	}
	if list, _ := f.svc.ListPasskeys(ctx, alice.ID); len(list) != 1 {
		t.Fatalf("%d passkeys stored, want 1", len(list))
	}
}

func TestPasskeysDisabled(t *testing.T) {
	f := newFixture(t, nil)
	alice := f.user(t, "alice")
	if _, _, err := f.svc.BeginPasskeyRegistration(ctx, alice.ID, pw); !errors.Is(err, ErrPasskeysDisabled) {
		t.Errorf("BeginPasskeyRegistration: %v", err)
	}
	if _, _, err := f.svc.BeginPasskeyLogin(clientIP); !errors.Is(err, ErrPasskeysDisabled) {
		t.Errorf("BeginPasskeyLogin: %v", err)
	}
	if _, err := f.svc.ListPasskeys(ctx, alice.ID); !errors.Is(err, ErrPasskeysDisabled) {
		t.Errorf("ListPasskeys: %v", err)
	}
	cfg := DefaultConfig
	cfg.Passkeys = &PasskeyConfig{RPID: rpID} // no origin
	if _, err := New(f.st, f.svc.hasher, f.svc.box, cfg); err == nil {
		t.Error("New accepted passkeys without an origin")
	}
}

func TestCeremonyTableIsBounded(t *testing.T) {
	cs := newCeremonies()
	now := time.Unix(1_700_000_000, 0)

	// One owner is capped well below the table size.
	for i := 0; i < maxPerOwner; i++ {
		if _, err := cs.put(ceremony{kind: ceremonyLogin}, "ip:a", now); err != nil {
			t.Fatalf("put %d: %v", i, err)
		}
	}
	if _, err := cs.put(ceremony{kind: ceremonyLogin}, "ip:a", now); !errors.Is(err, ErrBusy) {
		t.Fatalf("one owner past its limit: %v, want ErrBusy", err)
	}
	if _, err := cs.put(ceremony{kind: ceremonyLogin}, "ip:b", now); err != nil {
		t.Fatalf("another owner was blocked: %v", err)
	}

	// Filling every login slot does not block registrations.
	for i := cs.perKind[ceremonyLogin]; i < maxCeremonies; i++ {
		if _, err := cs.put(ceremony{kind: ceremonyLogin}, "ip:"+strconv.Itoa(i), now); err != nil {
			t.Fatalf("login put %d: %v", i, err)
		}
	}
	if _, err := cs.put(ceremony{kind: ceremonyLogin}, "ip:new", now); !errors.Is(err, ErrBusy) {
		t.Fatalf("login past the table limit: %v, want ErrBusy", err)
	}
	if _, err := cs.put(ceremony{kind: ceremonyRegister}, "user:1", now); err != nil {
		t.Fatalf("a login flood blocked registration: %v", err)
	}

	// Once the old ones expire there is room again, and the counts follow.
	if _, err := cs.put(ceremony{kind: ceremonyLogin}, "ip:a", now.Add(ceremonyTTL)); err != nil {
		t.Fatalf("put after expiry: %v", err)
	}
	if len(cs.pending) != 1 || cs.perKind[ceremonyLogin] != 1 || cs.perOwn["ip:a"] != 1 || len(cs.perOwn) != 1 {
		t.Fatalf("after expiry: %d pending, %v per kind, %v per owner", len(cs.pending), cs.perKind, cs.perOwn)
	}
}

// A session opened by a login that raced with disabling the account must not
// work afterwards. The store refuses sessions of disabled users on lookup.
func TestAuthenticateRefusesADisabledUser(t *testing.T) {
	f := newFixture(t, nil)
	alice := f.user(t, "alice")
	l, err := f.login("alice", pw, "", clientIP)
	if err != nil {
		t.Fatal(err)
	}
	// Disable behind the store's back, as if the session row survived the race.
	if err := f.st.SetUserDisabled(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := f.st.CreateSession(ctx, mustHash(t, l.Token), alice.ID, f.clk.now(), f.clk.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authenticate(ctx, l.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("session of a disabled user: %v, want ErrSessionInvalid", err)
	}
}

func TestBeginPasskeyLoginNeedsAnAddress(t *testing.T) {
	f := newPasskeyFixture(t)
	if _, _, err := f.svc.BeginPasskeyLogin(netip.Addr{}); !errors.Is(err, ErrNoClientAddress) {
		t.Fatalf("no address: %v, want ErrNoClientAddress", err)
	}
}

// Bob's real key sent with Alice's user handle must not log in as anyone.
func TestPasskeyOfAnotherUserWithForeignHandle(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	bob := f.user(t, "bob")
	a := newSoftAuthenticator(t, origin, rpID)
	b := newSoftAuthenticator(t, origin, rpID)
	registerPasskey(t, f, alice, a, "Alice laptop")
	registerPasskey(t, f, bob, b, "Bob laptop")

	mixed := *b
	mixed.handle = a.handle
	if l, err := passkeyLogin(t, f, &mixed); !errors.Is(err, ErrInvalidPasskey) || l.Token != "" {
		t.Fatalf("bob's key with alice's handle: %+v, %v; want ErrInvalidPasskey", l, err)
	}
	if l, err := passkeyLogin(t, f, b); err != nil || l.Identity != bob {
		t.Fatalf("bob's own login: %+v, %v", l, err)
	}
}

func TestPasskeyRegistrationNeedsUserVerification(t *testing.T) {
	f := newPasskeyFixture(t)
	alice := f.user(t, "alice")
	a := newSoftAuthenticator(t, origin, rpID)
	a.skipUV = true
	opts, id, _ := f.svc.BeginPasskeyRegistration(ctx, alice.ID, pw)
	if _, err := f.svc.FinishPasskeyRegistration(ctx, alice.ID, id, "No PIN", a.register(opts)); !errors.Is(err, ErrInvalidPasskey) {
		t.Fatalf("registration without user verification: %v, want ErrInvalidPasskey", err)
	}
}

// Failed passkey logins count against the client address like passwords do.
func TestPasskeyFailuresAreRateLimited(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Passkeys = &PasskeyConfig{RPID: rpID, Origins: []string{origin}}
	}) // 3 failures allowed
	alice := f.user(t, "alice")
	a := newSoftAuthenticator(t, origin, rpID)
	registerPasskey(t, f, alice, a, "Laptop")

	forged := *a
	forged.forgeSD = true
	for i := 0; i < 3; i++ {
		if _, err := passkeyLogin(t, f, &forged); !errors.Is(err, ErrInvalidPasskey) {
			t.Fatalf("forged attempt %d: %v", i+1, err)
		}
	}
	a.count = forged.count
	if _, err := passkeyLogin(t, f, a); !isRateLimited(err) {
		t.Fatalf("real passkey after 3 failures from this address: %v, want a rate limit error", err)
	}
	if _, err := f.login("alice", pw, "", clientIP); !isRateLimited(err) {
		t.Fatalf("password login from the same address: %v, want a rate limit error", err)
	}
}
