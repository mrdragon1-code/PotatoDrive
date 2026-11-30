package secretbox

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func newBox(t *testing.T) *Box {
	t.Helper()
	key := bytes.Repeat([]byte{7}, KeySize)
	b, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpenRoundTrip(t *testing.T) {
	b := newBox(t)
	secret := []byte("twenty byte secret!!")
	aad := []byte("totp:42")

	sealed, err := b.Seal(secret, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, secret) {
		t.Fatal("the sealed value contains the plaintext")
	}
	got, err := b.Open(sealed, aad)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Open = %q, %v; want %q", got, err, secret)
	}

	again, _ := b.Seal(secret, aad)
	if bytes.Equal(sealed, again) {
		t.Fatal("two seals of one value are identical: the nonce is not random")
	}
}

func TestOpenRefusesWrongContextKeyAndTampering(t *testing.T) {
	b := newBox(t)
	sealed, _ := b.Seal([]byte("secret"), []byte("totp:1"))

	if _, err := b.Open(sealed, []byte("totp:2")); !errors.Is(err, ErrOpen) {
		t.Errorf("another user's context: %v, want ErrOpen", err)
	}
	other, _ := New(bytes.Repeat([]byte{8}, KeySize))
	if _, err := other.Open(sealed, []byte("totp:1")); !errors.Is(err, ErrOpen) {
		t.Errorf("another key: %v, want ErrOpen", err)
	}
	for i := range sealed {
		tampered := bytes.Clone(sealed)
		tampered[i] ^= 1
		if _, err := b.Open(tampered, []byte("totp:1")); !errors.Is(err, ErrOpen) {
			t.Fatalf("flipping byte %d was not detected: %v", i, err)
		}
	}
	for _, short := range [][]byte{nil, {}, sealed[:5], sealed[:len(sealed)-1]} {
		if _, err := b.Open(short, []byte("totp:1")); !errors.Is(err, ErrOpen) {
			t.Errorf("truncated value of %d bytes: %v, want ErrOpen", len(short), err)
		}
	}
}

func TestNewRejectsWrongKeySize(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		if _, err := New(make([]byte, n)); err == nil {
			t.Errorf("New accepted a %d byte key", n)
		}
	}
}

func TestLoadOrCreateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.key")

	first, err := LoadOrCreateKey(path)
	if err != nil || len(first) != KeySize {
		t.Fatalf("first call: %d bytes, %v", len(first), err)
	}
	second, err := LoadOrCreateKey(path)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("second call returned a different key: %v", err)
	}
	if bytes.Equal(first, make([]byte, KeySize)) {
		t.Fatal("the key is all zeros")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode = %v, %v; want 0600", fi.Mode().Perm(), err)
		}
	}
	if _, err := New(first); err != nil {
		t.Fatalf("the created key is not usable: %v", err)
	}
}

func TestLoadOrCreateKeyRejectsBadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.key")
	if err := os.WriteFile(path, []byte("too short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(path); err == nil {
		t.Fatal("accepted a key file of the wrong size")
	}
	// A bad file must be left alone, not overwritten with a new key.
	if b, _ := os.ReadFile(path); string(b) != "too short" {
		t.Fatalf("the bad key file was modified: %q", b)
	}
	if _, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "missing-dir", "x.key")); err == nil {
		t.Fatal("created a key file in a directory that does not exist")
	}
}
