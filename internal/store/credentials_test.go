package store

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestTOTPLifecycle(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")

	if _, err := s.TOTPOf(ctx, alice.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("TOTPOf before setup: %v, want ErrNotFound", err)
	}
	if err := s.SetTOTP(ctx, alice.ID, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty secret: %v, want ErrInvalid", err)
	}
	if err := s.SetTOTP(ctx, 9999, []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v, want ErrNotFound", err)
	}

	if err := s.SetTOTP(ctx, alice.ID, []byte("first")); err != nil {
		t.Fatal(err)
	}
	// An unconfirmed secret can be replaced, for a user who rescans.
	if err := s.SetTOTP(ctx, alice.ID, []byte("second")); err != nil {
		t.Fatal(err)
	}
	got, err := s.TOTPOf(ctx, alice.ID)
	if err != nil || !bytes.Equal(got.SecretEnc, []byte("second")) || got.Confirmed || got.LastStep != 0 {
		t.Fatalf("TOTPOf = %+v, %v", got, err)
	}
	if ok, err := s.AdvanceTOTPStep(ctx, alice.ID, 5); err != nil || ok {
		t.Fatalf("an unconfirmed factor must not advance: %v, %v", ok, err)
	}

	if err := s.ConfirmTOTP(ctx, alice.ID, []byte("other"), 100, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("confirming a secret that is not the stored one: %v, want ErrNotFound", err)
	}
	if got, _ := s.TOTPOf(ctx, alice.ID); got.Confirmed {
		t.Fatal("a mismatching secret confirmed the factor")
	}
	if err := s.ConfirmTOTP(ctx, alice.ID, []byte("second"), 100, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmTOTP(ctx, alice.ID, []byte("second"), 101, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("confirming twice: %v, want ErrNotFound", err)
	}
	if got, _ := s.TOTPOf(ctx, alice.ID); !got.Confirmed || got.LastStep != 100 {
		t.Fatalf("after confirm: %+v", got)
	}

	// Once confirmed it cannot be replaced without deleting it first.
	if err := s.SetTOTP(ctx, alice.ID, []byte("hijack")); !errors.Is(err, ErrExists) {
		t.Fatalf("replacing a confirmed factor: %v, want ErrExists", err)
	}
	if got, _ := s.TOTPOf(ctx, alice.ID); !bytes.Equal(got.SecretEnc, []byte("second")) {
		t.Fatal("a confirmed secret was overwritten")
	}

	for _, tc := range []struct {
		step int64
		want bool
	}{{101, true}, {101, false}, {100, false}, {50, false}, {105, true}, {104, false}} {
		if ok, err := s.AdvanceTOTPStep(ctx, alice.ID, tc.step); err != nil || ok != tc.want {
			t.Errorf("AdvanceTOTPStep(%d) = %v, %v; want %v", tc.step, ok, err, tc.want)
		}
	}

	if err := s.DeleteTOTP(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTOTP(ctx, alice.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v, want ErrNotFound", err)
	}
	if err := s.SetTOTP(ctx, alice.ID, []byte("fresh")); err != nil {
		t.Errorf("setting up again after delete: %v", err)
	}
}

// Of many concurrent requests carrying the same step, exactly one may win.
// The store has one connection, so the calls are serialized before they reach
// SQLite: this checks the "last_step < ?" condition under concurrent callers,
// not the atomicity of the statement itself.
func TestAdvanceTOTPStepAcceptsEachStepOnce(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	s.SetTOTP(ctx, alice.ID, []byte("secret"))
	s.ConfirmTOTP(ctx, alice.ID, []byte("secret"), 1, nil)

	var wins int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := s.AdvanceTOTPStep(ctx, alice.ID, 7)
			if err != nil {
				t.Error(err)
				return
			}
			if ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d concurrent requests used the same step, want exactly 1", wins)
	}
}

// confirmWithCodes gives a user a confirmed second factor that holds the given
// recovery code hashes.
func confirmWithCodes(t *testing.T, s *Store, userID int64, hashes [][]byte) {
	t.Helper()
	if err := s.SetTOTP(ctx, userID, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmTOTP(ctx, userID, []byte("secret"), 1, hashes); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryCodes(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	bob := mustUser(t, s, "bob")
	confirmWithCodes(t, s, alice.ID, [][]byte{[]byte("h1"), []byte("h2"), []byte("h3")})
	confirmWithCodes(t, s, bob.ID, [][]byte{[]byte("b1")})

	codes, err := s.UnusedRecoveryCodes(ctx, alice.ID)
	if err != nil || len(codes) != 3 || !bytes.Equal(codes[1].Hash, []byte("h2")) {
		t.Fatalf("UnusedRecoveryCodes = %+v, %v", codes, err)
	}
	if ok, err := s.UseRecoveryCode(ctx, alice.ID, codes[1].ID); err != nil || !ok {
		t.Fatalf("first use: %v, %v", ok, err)
	}
	if ok, err := s.UseRecoveryCode(ctx, alice.ID, codes[1].ID); err != nil || ok {
		t.Fatalf("second use of the same code: %v, %v; want false", ok, err)
	}
	if ok, _ := s.UseRecoveryCode(ctx, bob.ID, codes[0].ID); ok {
		t.Fatal("a code was used by a different user")
	}
	if left, _ := s.UnusedRecoveryCodes(ctx, alice.ID); len(left) != 2 {
		t.Fatalf("%d codes left, want 2", len(left))
	}
	if other, _ := s.UnusedRecoveryCodes(ctx, bob.ID); len(other) != 1 {
		t.Fatal("using one user's code touched another's")
	}
}

// Confirming the factor and storing its recovery codes happen together or not
// at all, and only for the secret that was verified.
func TestConfirmTOTPIsAllOrNothing(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	if err := s.SetTOTP(ctx, alice.ID, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	unchanged := func(when string) {
		t.Helper()
		got, err := s.TOTPOf(ctx, alice.ID)
		if err != nil || got.Confirmed || got.LastStep != 0 {
			t.Fatalf("%s: factor is %+v, %v; want untouched and unconfirmed", when, got, err)
		}
		if left, _ := s.UnusedRecoveryCodes(ctx, alice.ID); len(left) != 0 {
			t.Fatalf("%s: %d recovery codes were stored", when, len(left))
		}
	}

	// A recovery code that cannot be stored must undo the confirmation. The
	// trigger makes the second insert fail.
	if _, err := s.db.Exec(`CREATE TRIGGER refuse_marked_code BEFORE INSERT ON recovery_codes
		WHEN NEW.code_hash = x'ff' BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmTOTP(ctx, alice.ID, []byte("secret"), 5, [][]byte{[]byte("ok"), {0xff}}); err == nil {
		t.Fatal("ConfirmTOTP succeeded although a recovery code could not be stored")
	}
	unchanged("failed insert")

	// The secret was replaced after the code was checked against the old one.
	if err := s.SetTOTP(ctx, alice.ID, []byte("replacement")); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmTOTP(ctx, alice.ID, []byte("secret"), 5, [][]byte{[]byte("h")}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("confirming a replaced secret: %v, want ErrNotFound", err)
	}
	unchanged("replaced secret")
	if got, _ := s.TOTPOf(ctx, alice.ID); !bytes.Equal(got.SecretEnc, []byte("replacement")) {
		t.Fatal("the replacement secret was lost")
	}

	// The happy path stores the factor and its codes together.
	if err := s.ConfirmTOTP(ctx, alice.ID, []byte("replacement"), 9, [][]byte{[]byte("h1"), []byte("h2")}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.TOTPOf(ctx, alice.ID)
	left, _ := s.UnusedRecoveryCodes(ctx, alice.ID)
	if !got.Confirmed || got.LastStep != 9 || len(left) != 2 {
		t.Fatalf("after confirming: %+v with %d codes", got, len(left))
	}
}

func TestDeleteTOTPRemovesRecoveryCodes(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	confirmWithCodes(t, s, alice.ID, [][]byte{[]byte("h1")})
	if err := s.DeleteTOTP(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if left, _ := s.UnusedRecoveryCodes(ctx, alice.ID); len(left) != 0 {
		t.Fatalf("%d recovery codes left after removing the second factor", len(left))
	}
}
func hash32(b byte) []byte { return bytes.Repeat([]byte{b}, SessionHashLen) }

func TestSessions(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	now := time.Unix(1_700_000_000, 0)

	if err := s.CreateSession(ctx, []byte("short"), alice.ID, now, now.Add(time.Hour)); !errors.Is(err, ErrInvalid) {
		t.Errorf("short hash: %v, want ErrInvalid", err)
	}
	if err := s.CreateSession(ctx, hash32(1), alice.ID, now, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("session that ends when it starts: %v, want ErrInvalid", err)
	}
	if err := s.CreateSession(ctx, hash32(1), 9999, now, now.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v, want ErrNotFound", err)
	}
	if err := s.CreateSession(ctx, hash32(1), alice.ID, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, hash32(1), alice.ID, now, now.Add(time.Hour)); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate session: %v, want ErrExists", err)
	}

	sess, err := s.SessionByHash(ctx, hash32(1), now.Add(time.Minute))
	if err != nil || sess.UserID != alice.ID || !sess.ExpiresAt.Equal(now.Add(time.Hour)) || !sess.LastSeen.Equal(now) {
		t.Fatalf("SessionByHash = %+v, %v", sess, err)
	}
	if _, err := s.SessionByHash(ctx, hash32(2), now); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown session: %v, want ErrNotFound", err)
	}
	if _, err := s.SessionByHash(ctx, nil, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty hash: %v, want ErrNotFound", err)
	}
	if _, err := s.SessionByHash(ctx, hash32(1), now.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("session at its expiry: %v, want ErrNotFound", err)
	}

	if err := s.TouchSession(ctx, hash32(1), now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if sess, _ := s.SessionByHash(ctx, hash32(1), now); !sess.LastSeen.Equal(now.Add(10 * time.Minute)) {
		t.Errorf("LastSeen = %v after Touch", sess.LastSeen)
	}
	if err := s.TouchSession(ctx, hash32(9), now); !errors.Is(err, ErrNotFound) {
		t.Errorf("touching an unknown session: %v, want ErrNotFound", err)
	}

	if err := s.DeleteSession(ctx, hash32(1)); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSession(ctx, hash32(1)); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v, want ErrNotFound", err)
	}
}

func TestSessionsEndWithTheirUser(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	now := time.Unix(1_700_000_000, 0)
	s.CreateSession(ctx, hash32(1), alice.ID, now, now.Add(time.Hour))

	if err := s.SetUserDisabled(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByHash(ctx, hash32(1), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session of a disabled user: %v, want ErrNotFound", err)
	}
	// Disabling deleted the session, so enabling the account again does not
	// bring back a session that may have been stolen.
	if err := s.SetUserDisabled(ctx, alice.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByHash(ctx, hash32(1), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session after disabling and enabling again: %v, want ErrNotFound", err)
	}

	// SessionByHash also refuses sessions of a disabled user on its own, in
	// case a row survives some other way.
	if err := s.CreateSession(ctx, hash32(2), alice.ID, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET disabled = 1 WHERE id = ?`, alice.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByHash(ctx, hash32(2), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session of a user disabled behind the store's back: %v, want ErrNotFound", err)
	}
	if _, err := s.db.Exec(`UPDATE users SET disabled = 0 WHERE id = ?`, alice.ID); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	s.db.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&n)
	if n != 0 {
		t.Fatalf("%d sessions left after deleting the user", n)
	}
}

// A disable that is refused must not log anyone out.
func TestRefusedDisableKeepsSessions(t *testing.T) {
	s := newStore(t)
	admin, err := s.CreateUser(ctx, "root", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	s.CreateSession(ctx, hash32(1), admin.ID, now, now.Add(time.Hour))
	if err := s.SetUserDisabled(ctx, admin.ID, true); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disabling the only admin: %v, want ErrLastAdmin", err)
	}
	if _, err := s.SessionByHash(ctx, hash32(1), now); err != nil {
		t.Fatalf("a refused disable ended the session: %v", err)
	}
}

func TestDeleteOtherAndExpiredSessions(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	bob := mustUser(t, s, "bob")
	now := time.Unix(1_700_000_000, 0)
	for i, id := range []int64{alice.ID, alice.ID, alice.ID, bob.ID} {
		if err := s.CreateSession(ctx, hash32(byte(i+1)), id, now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	if err := s.DeleteOtherSessions(ctx, alice.ID, hash32(2)); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{false, true, false, true} { // alice keeps #2, bob #4
		_, err := s.SessionByHash(ctx, hash32(byte(i+1)), now)
		if (err == nil) != want {
			t.Errorf("session #%d present = %v, want %v", i+1, err == nil, want)
		}
	}
	if err := s.DeleteOtherSessions(ctx, alice.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByHash(ctx, hash32(2), now); !errors.Is(err, ErrNotFound) {
		t.Errorf("with no session to keep, all of alice's go: %v", err)
	}
	if _, err := s.SessionByHash(ctx, hash32(4), now); err != nil {
		t.Errorf("another user's session was removed: %v", err)
	}

	n, err := s.DeleteExpiredSessions(ctx, now.Add(2*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("DeleteExpiredSessions = %d, %v; want 1", n, err)
	}
}
