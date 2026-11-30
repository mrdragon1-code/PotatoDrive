// Package auth holds the credential primitives of PotatoDrive: password
// hashing, one-time codes, recovery codes and a login rate limiter. It does
// not touch the database or the network; callers decide where the pieces are
// stored and which request they guard.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	// MinPasswordRunes and MaxPasswordBytes follow NIST SP 800-63B: length
	// matters, composition rules do not. The upper bound keeps a client from
	// making the server hash megabytes.
	MinPasswordRunes = 12
	MaxPasswordBytes = 1024

	// minMemoryKiB and minIterations are the weakest settings New accepts, the
	// first argon2id profile in the OWASP Password Storage Cheat Sheet.
	minMemoryKiB  = 19 * 1024
	minIterations = 2

	// Upper bounds for every setting and for hashes read back from storage,
	// so a corrupted or hostile value cannot make Verify allocate gigabytes.
	// With a few hashes running at once, 256 MiB each still fits a small server.
	maxMemoryKiB   = 256 * 1024
	maxIterations  = 16
	maxParallelism = 64
)

var (
	// ErrPasswordShort and ErrPasswordLong report a password outside the policy.
	ErrPasswordShort = fmt.Errorf("auth: password must have at least %d characters", MinPasswordRunes)
	ErrPasswordLong  = fmt.Errorf("auth: password must not exceed %d bytes", MaxPasswordBytes)
	// ErrBadHash means a stored hash is not a valid argon2id string.
	ErrBadHash = errors.New("auth: malformed password hash")
)

// CheckPassword applies the password policy.
func CheckPassword(password string) error {
	if len(password) > MaxPasswordBytes {
		return ErrPasswordLong
	}
	if utf8.RuneCountInString(password) < MinPasswordRunes {
		return ErrPasswordShort
	}
	return nil
}

// Params are the argon2id cost settings.
type Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
	SaltLen     uint32
	KeyLen      uint32
}

// DefaultParams sit well above the OWASP minimum: 64 MiB, 3 passes.
var DefaultParams = Params{MemoryKiB: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLen: 16, KeyLen: 32}

// weakerThan reports whether p costs less than cur in any setting that
// matters, which is when a stored hash deserves to be replaced.
func (p Params) weakerThan(cur Params) bool {
	return p.MemoryKiB < cur.MemoryKiB || p.Iterations < cur.Iterations ||
		p.Parallelism < cur.Parallelism || p.KeyLen < cur.KeyLen
}

func (p Params) validate() error {
	switch {
	case p.MemoryKiB < minMemoryKiB || p.MemoryKiB > maxMemoryKiB:
		return fmt.Errorf("auth: memory must be between %d and %d KiB", minMemoryKiB, maxMemoryKiB)
	case p.Iterations < minIterations || p.Iterations > maxIterations:
		return fmt.Errorf("auth: iterations must be between %d and %d", minIterations, maxIterations)
	case p.Parallelism < 1 || p.Parallelism > maxParallelism:
		return fmt.Errorf("auth: parallelism must be between 1 and %d", maxParallelism)
	case p.SaltLen < 16 || p.SaltLen > 64:
		return errors.New("auth: salt length must be between 16 and 64 bytes")
	case p.KeyLen < 16 || p.KeyLen > 64:
		return errors.New("auth: key length must be between 16 and 64 bytes")
	}
	return nil
}

// Hasher creates and checks argon2id password hashes. Each hash costs tens of
// megabytes, so it runs at most maxConcurrent at a time; a login flood waits
// in line, or gives up when its context ends, instead of exhausting memory.
type Hasher struct {
	params Params
	sem    chan struct{}
	dummy  string
}

// NewHasher returns a Hasher that creates hashes with p.
func NewHasher(p Params, maxConcurrent int) (*Hasher, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	if maxConcurrent < 1 {
		return nil, errors.New("auth: maxConcurrent must be at least 1")
	}
	h := &Hasher{params: p, sem: make(chan struct{}, maxConcurrent)}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	// A hash of a random password lets Verify spend the same time on a user
	// that does not exist as on one that does.
	d, err := h.hash(context.Background(), base64.RawStdEncoding.EncodeToString(secret))
	if err != nil {
		return nil, err
	}
	h.dummy = d
	return h, nil
}

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hasher) release() { <-h.sem }

// Hash applies the password policy and returns the encoded hash.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := CheckPassword(password); err != nil {
		return "", err
	}
	return h.hash(ctx, password)
}

// Rehash returns a new hash of a password that has just been verified. It
// skips the password policy, because the password already exists and may
// predate a stricter policy; use Hash for a password the user is choosing now.
func (h *Hasher) Rehash(ctx context.Context, password string) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", ErrPasswordLong
	}
	return h.hash(ctx, password)
}

func (h *Hasher) hash(ctx context.Context, password string) (string, error) {
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	salt := make([]byte, h.params.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, h.params.Iterations, h.params.MemoryKiB, h.params.Parallelism, h.params.KeyLen)
	return encode(h.params, salt, key), nil
}

// Verify checks password against an encoded hash. rehash is true when the
// password is right but the stored hash is weaker than the current settings,
// so the caller should store a new one. A wrong password is ok == false with a
// nil error; an error means the hash is unusable or ctx ended.
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (ok, rehash bool, err error) {
	p, salt, want, err := decode(encoded)
	if err != nil {
		return false, false, err
	}
	if len(password) > MaxPasswordBytes {
		return false, false, nil
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer h.release()
	got := argon2.IDKey([]byte(password), salt, p.Iterations, p.MemoryKiB, p.Parallelism, uint32(len(want))) // #nosec G115 -- decode checked the stored key to be 16 to 64 bytes
	ok = subtle.ConstantTimeCompare(got, want) == 1
	return ok, ok && p.weakerThan(h.params), nil
}

// VerifyUnknown spends the time of a real check for a login attempt on an
// account that does not exist, so response time does not reveal which names
// are registered. It checks against a hash made with the current settings, so
// while some stored hashes are older and cheaper the two times differ a
// little, until those users log in and are rehashed.
func (h *Hasher) VerifyUnknown(ctx context.Context, password string) error {
	_, _, err := h.Verify(ctx, password, h.dummy)
	return err
}

func encode(p Params, salt, key []byte) string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.MemoryKiB, p.Iterations, p.Parallelism, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// decode parses the PHC string format written by encode.
func decode(s string) (p Params, salt, key []byte, err error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return p, nil, nil, ErrBadHash
	}
	fields := strings.Split(parts[3], ",")
	if len(fields) != 3 {
		return p, nil, nil, ErrBadHash
	}
	var vals [3]uint64
	for i, prefix := range []string{"m=", "t=", "p="} {
		rest, found := strings.CutPrefix(fields[i], prefix)
		if !found {
			return p, nil, nil, ErrBadHash
		}
		if vals[i], err = strconv.ParseUint(rest, 10, 32); err != nil {
			return p, nil, nil, ErrBadHash
		}
	}
	p.MemoryKiB, p.Iterations = uint32(vals[0]), uint32(vals[1]) // #nosec G115 -- parsed with ParseUint to 32 bits, so the values fit
	if vals[2] > maxParallelism {
		return p, nil, nil, ErrBadHash
	}
	p.Parallelism = uint8(vals[2]) // #nosec G115 -- checked against maxParallelism just above
	if p.MemoryKiB < 8 || p.MemoryKiB > maxMemoryKiB || p.Iterations < 1 || p.Iterations > maxIterations || p.Parallelism < 1 {
		return p, nil, nil, ErrBadHash
	}
	b64 := base64.RawStdEncoding
	if salt, err = b64.DecodeString(parts[4]); err != nil || len(salt) < 8 || len(salt) > 64 {
		return p, nil, nil, ErrBadHash
	}
	if key, err = b64.DecodeString(parts[5]); err != nil || len(key) < 16 || len(key) > 64 {
		return p, nil, nil, ErrBadHash
	}
	p.SaltLen, p.KeyLen = uint32(len(salt)), uint32(len(key)) // #nosec G115 -- salt and key lengths were checked to be 8 to 64 bytes just above
	return p, salt, key, nil
}
