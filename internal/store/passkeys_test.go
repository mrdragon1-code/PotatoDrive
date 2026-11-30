package store

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func handle(b byte) []byte { return bytes.Repeat([]byte{b}, 64) }

func TestWebAuthnHandle(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	bob := mustUser(t, s, "bob")

	h, err := s.WebAuthnHandle(ctx, alice.ID, handle(1))
	if err != nil || !bytes.Equal(h, handle(1)) {
		t.Fatalf("first handle = %x, %v", h, err)
	}
	// Later calls keep the first handle.
	if h, err := s.WebAuthnHandle(ctx, alice.ID, handle(2)); err != nil || !bytes.Equal(h, handle(1)) {
		t.Fatalf("handle changed to %x, %v", h, err)
	}
	if _, err := s.WebAuthnHandle(ctx, bob.ID, handle(1)); !errors.Is(err, ErrExists) {
		t.Errorf("a handle shared by two users: %v, want ErrExists", err)
	}
	for _, bad := range [][]byte{nil, make([]byte, 15), make([]byte, 65)} {
		if _, err := s.WebAuthnHandle(ctx, bob.ID, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("handle of %d bytes: %v, want ErrInvalid", len(bad), err)
		}
	}
	if _, err := s.WebAuthnHandle(ctx, 9999, handle(3)); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v, want ErrNotFound", err)
	}

	u, err := s.UserByWebAuthnHandle(ctx, handle(1))
	if err != nil || u.ID != alice.ID || u.Name != "alice" {
		t.Fatalf("UserByWebAuthnHandle = %+v, %v", u, err)
	}
	if _, err := s.UserByWebAuthnHandle(ctx, handle(9)); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown handle: %v, want ErrNotFound", err)
	}
}

func TestPasskeys(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	bob := mustUser(t, s, "bob")
	pk := func(user int64, rp, cred, name string) Passkey {
		return Passkey{UserID: user, RPID: rp, CredentialID: []byte(cred), Name: name, Data: []byte(`{}`)}
	}

	a1, err := s.AddPasskey(ctx, pk(alice.ID, "drive.example", "cred-1", "Laptop"))
	if err != nil || a1.ID == 0 || a1.CreatedAt.IsZero() || !a1.LastUsedAt.IsZero() {
		t.Fatalf("AddPasskey = %+v, %v", a1, err)
	}
	if _, err := s.AddPasskey(ctx, pk(bob.ID, "drive.example", "cred-1", "Copy")); !errors.Is(err, ErrExists) {
		t.Errorf("same credential id twice: %v, want ErrExists", err)
	}
	// The same credential id under another relying party is a different key.
	if _, err := s.AddPasskey(ctx, pk(alice.ID, "other.example", "cred-1", "Other site")); err != nil {
		t.Errorf("same id, other relying party: %v", err)
	}
	if _, err := s.AddPasskey(ctx, pk(9999, "drive.example", "cred-x", "Ghost")); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v, want ErrNotFound", err)
	}
	invalid := []Passkey{
		pk(alice.ID, "", "c", "Name"),
		pk(alice.ID, "drive.example", "", "Name"),
		pk(alice.ID, "drive.example", "c", ""),
		pk(alice.ID, "drive.example", "c", "   "),
		pk(alice.ID, "drive.example", "c", "new\nline"),
		pk(alice.ID, "drive.example", "c", "bidi\U0000202Eoverride"),
		pk(alice.ID, "drive.example", "c", strings.Repeat("x", MaxPasskeyNameRunes+1)),
		pk(alice.ID, "drive.example", strings.Repeat("c", 1024), "Name"),
		{UserID: alice.ID, RPID: "drive.example", CredentialID: []byte("c"), Name: "No data"},
	}
	for _, p := range invalid {
		if _, err := s.AddPasskey(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("AddPasskey(%q, %q, %d byte id) = %v, want ErrInvalid", p.RPID, p.Name, len(p.CredentialID), err)
		}
	}
	a2, _ := s.AddPasskey(ctx, pk(alice.ID, "drive.example", "cred-2", "Phone"))

	list, err := s.PasskeysOf(ctx, alice.ID, "drive.example")
	if err != nil || len(list) != 2 || list[0].Name != "Laptop" || list[1].Name != "Phone" {
		t.Fatalf("PasskeysOf = %+v, %v", list, err)
	}
	if other, _ := s.PasskeysOf(ctx, alice.ID, "other.example"); len(other) != 1 {
		t.Errorf("passkeys are not separated by relying party: %+v", other)
	}

	got, err := s.PasskeyByCredentialID(ctx, "drive.example", []byte("cred-2"))
	if err != nil || got.ID != a2.ID {
		t.Fatalf("PasskeyByCredentialID = %+v, %v", got, err)
	}
	if _, err := s.PasskeyByCredentialID(ctx, "elsewhere.example", []byte("cred-2")); !errors.Is(err, ErrNotFound) {
		t.Errorf("lookup under another relying party: %v, want ErrNotFound", err)
	}

	used := time.Unix(1_700_000_000, 0)
	if ok, err := s.RecordPasskeyUse(ctx, a2.ID, []byte(`{}`), []byte(`{"n":1}`), used); err != nil || !ok {
		t.Fatalf("RecordPasskeyUse = %v, %v", ok, err)
	}
	got, _ = s.PasskeyByCredentialID(ctx, "drive.example", []byte("cred-2"))
	if string(got.Data) != `{"n":1}` || !got.LastUsedAt.Equal(used) {
		t.Errorf("after RecordPasskeyUse: %+v", got)
	}
	// A second login verified against the old record loses: the counter must
	// not move back.
	if ok, err := s.RecordPasskeyUse(ctx, a2.ID, []byte(`{}`), []byte(`{"n":0}`), used); err != nil || ok {
		t.Errorf("stale RecordPasskeyUse = %v, %v; want false", ok, err)
	}
	if got, _ := s.PasskeyByCredentialID(ctx, "drive.example", []byte("cred-2")); string(got.Data) != `{"n":1}` {
		t.Errorf("a stale write changed the record to %s", got.Data)
	}
	if _, err := s.RecordPasskeyUse(ctx, a2.ID, []byte(`{"n":1}`), nil, used); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty data: %v, want ErrInvalid", err)
	}
	if ok, err := s.RecordPasskeyUse(ctx, 9999, []byte("x"), []byte("y"), used); err != nil || ok {
		t.Errorf("unknown passkey: %v, %v; want false", ok, err)
	}

	if err := s.DeletePasskey(ctx, bob.ID, a1.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting another user's passkey: %v, want ErrNotFound", err)
	}
	if err := s.DeletePasskey(ctx, alice.ID, a1.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePasskey(ctx, alice.ID, a1.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v, want ErrNotFound", err)
	}

	// Deleting the user removes the handle and the passkeys.
	s.WebAuthnHandle(ctx, alice.ID, handle(5))
	if err := s.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM passkeys WHERE user_id = ?) + (SELECT COUNT(*) FROM webauthn_users WHERE user_id = ?)`,
		alice.ID, alice.ID).Scan(&n)
	if n != 0 {
		t.Fatalf("%d passkey rows left after deleting the user", n)
	}
}
