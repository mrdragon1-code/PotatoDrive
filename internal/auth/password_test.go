package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
)

var testParams = Params{MemoryKiB: minMemoryKiB, Iterations: minIterations, Parallelism: 1, SaltLen: 16, KeyLen: 32}

func newTestHasher(t *testing.T) *Hasher {
	t.Helper()
	h, err := NewHasher(testParams, 2)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHashAndVerify(t *testing.T) {
	h := newTestHasher(t)
	ctx := context.Background()
	const pw = "correct horse battery"

	enc, err := h.Hash(ctx, pw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected encoding %q", enc)
	}
	again, _ := h.Hash(ctx, pw)
	if enc == again {
		t.Fatal("two hashes of one password are identical: the salt is not random")
	}

	ok, rehash, err := h.Verify(ctx, pw, enc)
	if err != nil || !ok || rehash {
		t.Fatalf("Verify(right) = %v, %v, %v; want true, false, nil", ok, rehash, err)
	}
	for _, wrong := range []string{"correct horse batterz", "", pw + " ", strings.Repeat("x", MaxPasswordBytes+1)} {
		ok, _, err := h.Verify(ctx, wrong, enc)
		if err != nil || ok {
			t.Errorf("Verify(%.20q) = %v, %v; want false, nil", wrong, ok, err)
		}
	}
}

func TestVerifyFlagsWeakerHashesForRehash(t *testing.T) {
	ctx := context.Background()
	weak := newTestHasher(t)
	strong, err := NewHasher(Params{MemoryKiB: 32 * 1024, Iterations: 3, Parallelism: 1, SaltLen: 16, KeyLen: 32}, 1)
	if err != nil {
		t.Fatal(err)
	}
	const pw = "correct horse battery"
	old, _ := weak.Hash(ctx, pw)
	current, _ := strong.Hash(ctx, pw)

	if ok, rehash, err := strong.Verify(ctx, pw, old); err != nil || !ok || !rehash {
		t.Errorf("old hash under new settings = %v, %v, %v; want true, true, nil", ok, rehash, err)
	}
	if ok, rehash, err := weak.Verify(ctx, pw, current); err != nil || !ok || rehash {
		t.Errorf("stronger hash under old settings = %v, %v, %v; want true, false, nil", ok, rehash, err)
	}
	if ok, rehash, _ := strong.Verify(ctx, "wrong password!!", old); ok || rehash {
		t.Error("a wrong password must not ask for a rehash")
	}
}

func TestRehashOnLowerParallelismOrKeyLength(t *testing.T) {
	ctx := context.Background()
	const pw = "correct horse battery"
	base := Params{MemoryKiB: minMemoryKiB, Iterations: minIterations, Parallelism: 2, SaltLen: 16, KeyLen: 32}
	current, err := NewHasher(base, 1)
	if err != nil {
		t.Fatal(err)
	}
	lowParallelism, shortKey := base, base
	lowParallelism.Parallelism = 1
	shortKey.KeyLen = 16

	for name, p := range map[string]Params{"parallelism": lowParallelism, "key length": shortKey} {
		old, err := NewHasher(p, 1)
		if err != nil {
			t.Fatal(err)
		}
		enc, _ := old.Hash(ctx, pw)
		if ok, rehash, err := current.Verify(ctx, pw, enc); err != nil || !ok || !rehash {
			t.Errorf("lower %s: Verify = %v, %v, %v; want true, true, nil", name, ok, rehash, err)
		}
	}
	enc, _ := current.Hash(ctx, pw)
	if ok, rehash, err := current.Verify(ctx, pw, enc); err != nil || !ok || rehash {
		t.Errorf("hash made with the current settings: %v, %v, %v; want true, false, nil", ok, rehash, err)
	}
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	h := newTestHasher(t)
	const salt, key = "AAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	bad := []string{
		"",
		"plain text",
		"$argon2i$v=19$m=65536,t=3,p=2$" + salt + "$" + key,
		"$argon2id$v=18$m=65536,t=3,p=2$" + salt + "$" + key,
		"$argon2id$v=19$m=65536,t=3,p=2$" + salt,
		"$argon2id$v=19$m=65536,t=3$" + salt + "$" + key,
		"$argon2id$v=19$t=3,m=65536,p=2$" + salt + "$" + key,
		"$argon2id$v=19$m=4294967295,t=3,p=2$" + salt + "$" + key, // would allocate 4 TiB
		"$argon2id$v=19$m=524288,t=3,p=2$" + salt + "$" + key,     // 512 MiB, above the cap
		"$argon2id$v=19$m=65536,t=4000,p=2$" + salt + "$" + key,
		"$argon2id$v=19$m=65536,t=3,p=0$" + salt + "$" + key,
		"$argon2id$v=19$m=65536,t=3,p=300$" + salt + "$" + key,
		"$argon2id$v=19$m=65536,t=0,p=2$" + salt + "$" + key,
		"$argon2id$v=19$m=65536,t=3,p=2$!!!$" + key,
		"$argon2id$v=19$m=65536,t=3,p=2$" + salt + "$short",
	}
	for _, enc := range bad {
		if _, _, err := h.Verify(context.Background(), "whatever password", enc); !errors.Is(err, ErrBadHash) {
			t.Errorf("Verify(%.60q) error = %v, want ErrBadHash", enc, err)
		}
	}
}

func TestPasswordPolicy(t *testing.T) {
	cases := []struct {
		pw   string
		want error
	}{
		{"elevenchars", ErrPasswordShort},
		{"twelve chars", nil},
		{strings.Repeat("é", 12), nil}, // 12 characters, 24 bytes
		{strings.Repeat("é", 11), ErrPasswordShort},
		{strings.Repeat("a", MaxPasswordBytes), nil},
		{strings.Repeat("a", MaxPasswordBytes+1), ErrPasswordLong},
	}
	h := newTestHasher(t)
	for _, c := range cases {
		if err := CheckPassword(c.pw); !errors.Is(err, c.want) {
			t.Errorf("CheckPassword(%.15q) = %v, want %v", c.pw, err, c.want)
		}
	}
	if _, err := h.Hash(context.Background(), "short"); !errors.Is(err, ErrPasswordShort) {
		t.Errorf("Hash must enforce the policy: %v", err)
	}
}

func TestNewHasherRejectsWeakSettings(t *testing.T) {
	weak := []Params{
		{MemoryKiB: 4096, Iterations: 2, Parallelism: 1, SaltLen: 16, KeyLen: 32},
		{MemoryKiB: minMemoryKiB, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32},
		{MemoryKiB: minMemoryKiB, Iterations: 2, Parallelism: 0, SaltLen: 16, KeyLen: 32},
		{MemoryKiB: minMemoryKiB, Iterations: 2, Parallelism: 1, SaltLen: 8, KeyLen: 32},
		{MemoryKiB: minMemoryKiB, Iterations: 2, Parallelism: 1, SaltLen: 16, KeyLen: 8},
	}
	for _, p := range weak {
		if _, err := NewHasher(p, 1); err == nil {
			t.Errorf("NewHasher accepted %+v", p)
		}
	}
	if _, err := NewHasher(testParams, 0); err == nil {
		t.Error("NewHasher accepted a concurrency of 0")
	}
	if _, err := NewHasher(DefaultParams, 1); err != nil {
		t.Errorf("DefaultParams rejected: %v", err)
	}
}

func TestHashWaitsForSlotAndHonoursContext(t *testing.T) {
	h, err := NewHasher(testParams, 1)
	if err != nil {
		t.Fatal(err)
	}
	h.sem <- struct{}{} // another hash is running
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Hash(ctx, "correct horse battery"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Hash with a full queue and a done context = %v, want context.Canceled", err)
	}
	if _, _, err := h.Verify(ctx, "x", h.dummy); !errors.Is(err, context.Canceled) {
		t.Fatalf("Verify with a full queue and a done context = %v, want context.Canceled", err)
	}
	<-h.sem
	if _, err := h.Hash(context.Background(), "correct horse battery"); err != nil {
		t.Fatalf("Hash after the slot was freed: %v", err)
	}
}

func TestVerifyUnknown(t *testing.T) {
	h := newTestHasher(t)
	if err := h.VerifyUnknown(context.Background(), "any password at all"); err != nil {
		t.Fatal(err)
	}
}
