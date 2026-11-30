package store

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestSSHKeys(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	bob := mustUser(t, s, "bob")
	k, err := s.AddSSHKey(ctx, alice.ID, "laptop", "SHA256:aaa", "ssh-ed25519 AAAA")
	if err != nil || k.ID == 0 {
		t.Fatalf("AddSSHKey = %+v, %v", k, err)
	}
	if _, err := s.AddSSHKey(ctx, bob.ID, "copy", "SHA256:aaa", "ssh-ed25519 AAAA"); !errors.Is(err, ErrExists) {
		t.Errorf("the same key for a second user: %v, want ErrExists", err)
	}
	for _, bad := range [][3]string{{"", "SHA256:b", "k"}, {"n", "", "k"}, {"n", "SHA256:b", ""}, {"bad\nname", "SHA256:b", "k"}} {
		if _, err := s.AddSSHKey(ctx, alice.ID, bad[0], bad[1], bad[2]); !errors.Is(err, ErrInvalid) {
			t.Errorf("AddSSHKey(%q) = %v, want ErrInvalid", bad, err)
		}
	}
	got, err := s.SSHKeyByFingerprint(ctx, "SHA256:aaa")
	if err != nil || got.UserID != alice.ID || got.Name != "laptop" {
		t.Fatalf("SSHKeyByFingerprint = %+v, %v", got, err)
	}
	if err := s.TouchSSHKey(ctx, k.ID, time.Unix(1_700_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	if keys, _ := s.SSHKeysOf(ctx, alice.ID); len(keys) != 1 || keys[0].LastUsedAt.IsZero() {
		t.Fatalf("SSHKeysOf = %+v", keys)
	}
	if err := s.DeleteSSHKey(ctx, bob.ID, k.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("bob deleting alice's key: %v, want ErrNotFound", err)
	}
	if err := s.DeleteSSHKey(ctx, alice.ID, k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SSHKeyByFingerprint(ctx, "SHA256:aaa"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted key still found: %v", err)
	}
}

func TestAppTokens(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	bob := mustUser(t, s, "bob")
	h := bytes.Repeat([]byte{4}, 32)
	c, err := s.AddAppToken(ctx, alice.ID, "drive", h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAppToken(ctx, alice.ID, "drive", h[:31]); !errors.Is(err, ErrInvalid) {
		t.Errorf("short hash: %v, want ErrInvalid", err)
	}
	if _, err := s.AddAppToken(ctx, bob.ID, "copy", h); !errors.Is(err, ErrExists) {
		t.Errorf("the same token twice: %v, want ErrExists", err)
	}
	got, err := s.AppTokenByHash(ctx, h)
	if err != nil || got.UserID != alice.ID {
		t.Fatalf("AppTokenByHash = %+v, %v", got, err)
	}
	now := time.Unix(1_700_000_000, 0)
	s.TouchAppToken(ctx, c.ID, now)
	s.TouchAppToken(ctx, c.ID, now.Add(10*time.Second)) // within a minute: not written
	if list, _ := s.AppTokensOf(ctx, alice.ID); len(list) != 1 || !list[0].LastUsedAt.Equal(now.UTC()) {
		t.Fatalf("AppTokensOf = %+v", list)
	}
	if err := s.DeleteAppToken(ctx, bob.ID, c.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("bob revoking alice's token: %v, want ErrNotFound", err)
	}
	if err := s.DeleteAppToken(ctx, alice.ID, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppTokenByHash(ctx, h); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoked token still found: %v", err)
	}
}

func TestCredentialLimits(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	bob := mustUser(t, s, "bob")
	for i := 0; i < MaxCredentialsPerUser; i++ {
		if _, err := s.AddSSHKey(ctx, alice.ID, "k", fmt.Sprintf("SHA256:%d", i), "key"); err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
		if _, err := s.AddAppToken(ctx, alice.ID, "t", bytes.Repeat([]byte{byte(i)}, 32)); err != nil {
			t.Fatalf("token %d: %v", i, err)
		}
	}
	if _, err := s.AddSSHKey(ctx, alice.ID, "k", "SHA256:extra", "key"); !errors.Is(err, ErrLimit) {
		t.Errorf("one key too many: %v, want ErrLimit", err)
	}
	if _, err := s.AddAppToken(ctx, alice.ID, "t", bytes.Repeat([]byte{200}, 32)); !errors.Is(err, ErrLimit) {
		t.Errorf("one token too many: %v, want ErrLimit", err)
	}
	if _, err := s.AddSSHKey(ctx, bob.ID, "k", "SHA256:bob", "key"); err != nil {
		t.Errorf("another user is held back: %v", err)
	}
}
