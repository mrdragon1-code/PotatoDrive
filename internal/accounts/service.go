// Package accounts ties the store and the credential primitives into the
// operations the API needs: creating users, logging in with a password and an
// optional second factor, sessions, and managing the second factor.
//
// A user's password hash never leaves this package. Callers get an Identity.
package accounts

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"potatodrive/internal/auth"
	"potatodrive/internal/secretbox"
	"potatodrive/internal/store"
)

var (
	// ErrInvalidCredentials is returned for a wrong password, a wrong second
	// factor, an unknown user and a disabled one alike, so the answer does not
	// say which accounts exist.
	ErrInvalidCredentials = errors.New("accounts: invalid credentials")
	// ErrSecondFactorRequired means the password was right and the account has
	// a second factor, which the request did not carry.
	ErrSecondFactorRequired = errors.New("accounts: second factor required")
	// ErrSessionInvalid means a session token is unknown, expired or revoked.
	ErrSessionInvalid = errors.New("accounts: invalid session")
	// ErrInvalidCode means a one-time code did not match.
	ErrInvalidCode = errors.New("accounts: invalid code")
	// ErrNoClientAddress means a login came without the client's address,
	// which the rate limiter needs. It is a bug in the caller.
	ErrNoClientAddress = errors.New("accounts: login without a client address")
)

// RateLimitedError means too many attempts failed. RetryAfter says how long
// to wait.
type RateLimitedError struct{ RetryAfter time.Duration }

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("accounts: too many attempts, retry in %s", e.RetryAfter.Round(time.Second))
}

// Config sets how sessions and logins behave.
type Config struct {
	// Issuer names the app in authenticator apps.
	Issuer string
	// SessionTTL is the longest a session lives, whatever its activity.
	SessionTTL time.Duration
	// IdleTTL ends a session that has not been used for this long.
	IdleTTL time.Duration
	// RecoveryCodes is how many single-use codes a new second factor gets.
	RecoveryCodes int
	// Limiter tunes the failed-login limiters.
	Limiter auth.LimiterConfig
	// Passkeys enables passkeys. Leave it nil to turn them off.
	Passkeys *PasskeyConfig
}

// DefaultConfig keeps a session up to a week, ends it after 12 idle hours and
// hands out 10 recovery codes.
var DefaultConfig = Config{
	Issuer:        "PotatoDrive",
	SessionTTL:    7 * 24 * time.Hour,
	IdleTTL:       12 * time.Hour,
	RecoveryCodes: 10,
	Limiter:       auth.DefaultLimiterConfig,
}

// touchEvery bounds how often a request writes the session's last-seen time.
const touchEvery = time.Minute

// Identity is who a request acts as.
type Identity struct {
	ID      int64
	Name    string
	IsAdmin bool
}

// Login is the outcome of a successful login.
type Login struct {
	// Token goes in the session cookie. It is shown once; only its hash is kept.
	Token     string
	Identity  Identity
	ExpiresAt time.Time
}

// LoginRequest carries what a login form sends.
type LoginRequest struct {
	Name     string
	Password string
	// Code is a TOTP code or a recovery code. Leave it empty on the first try;
	// ErrSecondFactorRequired says when it is needed.
	Code string
	// IP is the client address, used to limit guessing.
	IP netip.Addr
}

// Enrollment is what a user needs to add the second factor to an app.
type Enrollment struct {
	// Secret is the base32 text for manual entry.
	Secret string
	// URI is the otpauth:// link for a QR code.
	URI string
}

// Service implements the account operations.
type Service struct {
	store  *store.Store
	hasher *auth.Hasher
	box    *secretbox.Box
	cfg    Config
	now    func() time.Time

	byIP   *auth.Limiter
	byUser *auth.Limiter

	// Passkeys; wa is nil when they are turned off.
	wa         *webauthn.WebAuthn
	rpID       string
	ceremonies *ceremonies
}

// New returns a Service. It validates cfg.
func New(st *store.Store, hasher *auth.Hasher, box *secretbox.Box, cfg Config) (*Service, error) {
	switch {
	case cfg.Issuer == "" || strings.Contains(cfg.Issuer, ":"):
		return nil, errors.New("accounts: issuer is required and must not contain a colon")
	case cfg.SessionTTL <= 0 || cfg.IdleTTL <= 0:
		return nil, errors.New("accounts: session and idle lifetimes must be positive")
	case cfg.RecoveryCodes < 1:
		return nil, errors.New("accounts: at least one recovery code is required")
	}
	s := &Service{
		store: st, hasher: hasher, box: box, cfg: cfg, now: time.Now,
		byIP: auth.NewLimiter(cfg.Limiter), byUser: auth.NewLimiter(cfg.Limiter),
		ceremonies: newCeremonies(),
	}
	if cfg.Passkeys != nil {
		wa, err := newWebAuthn(cfg.Passkeys)
		if err != nil {
			return nil, err
		}
		s.wa, s.rpID = wa, cfg.Passkeys.RPID
	}
	return s, nil
}

// CreateUser adds an account after checking the password policy.
func (s *Service) CreateUser(ctx context.Context, name, password string, admin bool) (Identity, error) {
	hash, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return Identity{}, err
	}
	u, err := s.store.CreateUser(ctx, name, hash, admin)
	if err != nil {
		return Identity{}, err
	}
	return identityOf(u), nil
}

func identityOf(u store.User) Identity { return Identity{ID: u.ID, Name: u.Name, IsAdmin: u.IsAdmin} }

// accountKey is the limiter key for an account name. Names are matched
// ignoring case, and the cut keeps a long junk name from filling the table.
func accountKey(name string) string {
	name = strings.ToLower(name)
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}

// Login checks a password and, when the account has one, a second factor, and
// opens a session.
//
// ErrSecondFactorRequired is only returned after the password was verified,
// and does not count as a failure, so it tells the caller the password is
// right. That is the usual two-step login trade; the guesses that reach it
// are still bounded by the limiters, which count every wrong password.
//
// Failures are counted against both the client address and the account name.
// A success clears only the account name: clearing the address would let a
// guesser reset its own counter by logging in to an account it owns.
func (s *Service) Login(ctx context.Context, req LoginRequest) (Login, error) {
	// Without an address every such client would share one limiter key, and
	// a few wrong guesses would lock all of them out.
	if !req.IP.IsValid() {
		return Login{}, ErrNoClientAddress
	}
	ipKey := auth.IPKey(req.IP)
	userKey := accountKey(req.Name)

	// Reserve the attempt before the slow password check. Counting failures
	// only afterwards would let a burst of requests all pass the limit before
	// the first failure was recorded.
	ipDone, ok, wait := s.byIP.Begin(ipKey)
	if !ok {
		return Login{}, &RateLimitedError{RetryAfter: wait}
	}
	userDone, ok, wait := s.byUser.Begin(userKey)
	if !ok {
		ipDone(false)
		return Login{}, &RateLimitedError{RetryAfter: wait}
	}
	failed := false
	defer func() { ipDone(failed); userDone(failed) }()
	fail := func() (Login, error) {
		failed = true
		return Login{}, ErrInvalidCredentials
	}

	user, err := s.store.UserByName(ctx, req.Name)
	if errors.Is(err, store.ErrNotFound) {
		if err := s.hasher.VerifyUnknown(ctx, req.Password); err != nil {
			return Login{}, err
		}
		return fail()
	}
	if err != nil {
		return Login{}, err
	}
	ok, rehash, err := s.hasher.Verify(ctx, req.Password, user.PasswordHash)
	if err != nil {
		return Login{}, err
	}
	if !ok || user.Disabled {
		return fail()
	}

	second, err := s.store.TOTPOf(ctx, user.ID)
	switch {
	case err == nil && second.Confirmed:
		if req.Code == "" {
			return Login{}, ErrSecondFactorRequired
		}
		good, err := s.checkSecondFactor(ctx, user.ID, second, req.Code)
		if err != nil {
			return Login{}, err
		}
		if !good {
			return fail()
		}
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return Login{}, err
	}

	s.byUser.Success(userKey)
	if rehash {
		s.upgradeHash(ctx, user, req.Password)
	}
	return s.openSession(ctx, user)
}

// upgradeHash replaces a hash made with weaker settings, after a login has
// proved the password. The swap only happens if the stored hash is still the
// one that was checked: a password changed in the meantime must not be
// overwritten by a hash of the old one. If it fails the old hash simply stays
// until the next login.
func (s *Service) upgradeHash(ctx context.Context, user store.User, password string) {
	h, err := s.hasher.Rehash(ctx, password)
	if err != nil {
		return
	}
	_, _ = s.store.SetPasswordHashIf(ctx, user.ID, user.PasswordHash, h)
}

func (s *Service) openSession(ctx context.Context, user store.User) (Login, error) {
	token, idHash, err := auth.NewSessionToken()
	if err != nil {
		return Login{}, err
	}
	now := s.now()
	expires := now.Add(s.cfg.SessionTTL)
	if err := s.store.CreateSession(ctx, idHash, user.ID, now, expires); err != nil {
		return Login{}, err
	}
	return Login{Token: token, Identity: identityOf(user), ExpiresAt: expires}, nil
}

// checkSecondFactor accepts a TOTP code or a recovery code. Each can be used
// once: the store records the step or the code in a single atomic statement.
func (s *Service) checkSecondFactor(ctx context.Context, userID int64, t store.TOTP, code string) (bool, error) {
	// Apps show codes as "123 456"; a pasted code may carry spaces.
	if digits := strings.Join(strings.Fields(code), ""); isSixDigits(digits) {
		code = digits
		secret, err := s.box.Open(t.SecretEnc, totpAAD(userID))
		if err != nil {
			return false, err
		}
		step, ok := auth.VerifyTOTP(secret, code, s.now(), t.LastStep)
		if !ok {
			return false, nil
		}
		return s.store.AdvanceTOTPStep(ctx, userID, step)
	}
	stored, err := s.store.UnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return false, err
	}
	hashes := make([][]byte, len(stored))
	for i, c := range stored {
		hashes[i] = c.Hash
	}
	i := auth.MatchRecoveryCode(code, hashes)
	if i < 0 {
		return false, nil
	}
	return s.store.UseRecoveryCode(ctx, userID, stored[i].ID)
}

func isSixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func totpAAD(userID int64) []byte { return []byte("totp:" + strconv.FormatInt(userID, 10)) }

// Authenticate returns who a session token belongs to. It refuses a token that
// is unknown, past its lifetime, idle for too long, or whose user was
// disabled. A valid use refreshes the session's last-seen time.
func (s *Service) Authenticate(ctx context.Context, token string) (Identity, error) {
	hash, ok := auth.SessionTokenHash(token)
	if !ok {
		return Identity{}, ErrSessionInvalid
	}
	now := s.now()
	sess, err := s.store.SessionByHash(ctx, hash, now)
	if errors.Is(err, store.ErrNotFound) {
		return Identity{}, ErrSessionInvalid
	}
	if err != nil {
		return Identity{}, err
	}
	idle := now.Sub(sess.LastSeen)
	if idle > s.cfg.IdleTTL {
		_ = s.store.DeleteSession(ctx, hash)
		return Identity{}, ErrSessionInvalid
	}
	if idle > touchEvery {
		// A logout or a user deletion can remove the session while this
		// request runs; that is an ended session, not a server error.
		if err := s.store.TouchSession(ctx, hash, now); err != nil {
			return Identity{}, sessionErr(err)
		}
	}
	user, err := s.store.UserByID(ctx, sess.UserID)
	if err != nil {
		return Identity{}, sessionErr(err)
	}
	return identityOf(user), nil
}

// SignedIn returns how many different people have a session that has not
// ended, by lifetime or by idleness, the same two tests Authenticate applies.
func (s *Service) SignedIn(ctx context.Context) (int, error) {
	return s.store.CountSignedIn(ctx, s.now(), s.cfg.IdleTTL)
}

func sessionErr(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return ErrSessionInvalid
	}
	return err
}

// Logout ends a session. An unknown token is not an error.
func (s *Service) Logout(ctx context.Context, token string) error {
	hash, ok := auth.SessionTokenHash(token)
	if !ok {
		return nil
	}
	if err := s.store.DeleteSession(ctx, hash); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return nil
}

// checkPassword verifies the password of a user who is already logged in and
// is about to do something sensitive. Wrong tries count against the same
// limiter as logins.
func (s *Service) checkPassword(ctx context.Context, userID int64, password string) (store.User, error) {
	key := "user:" + strconv.FormatInt(userID, 10)
	done, ok, wait := s.byUser.Begin(key)
	if !ok {
		return store.User{}, &RateLimitedError{RetryAfter: wait}
	}
	failed := false
	defer func() { done(failed) }()

	user, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return store.User{}, err
	}
	good, _, err := s.hasher.Verify(ctx, password, user.PasswordHash)
	if err != nil {
		return store.User{}, err
	}
	if !good {
		failed = true
		return store.User{}, ErrInvalidCredentials
	}
	s.byUser.Success(key)
	return user, nil
}

// ChangePassword sets a new password after checking the current one, and ends
// every other session of the user. The session that made the request, named by
// currentToken, stays; if currentToken is empty or malformed every session
// ends, including the caller's.
func (s *Service) ChangePassword(ctx context.Context, userID int64, currentToken, oldPassword, newPassword string) error {
	if _, err := s.checkPassword(ctx, userID, oldPassword); err != nil {
		return err
	}
	hash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}
	if err := s.store.SetPasswordHash(ctx, userID, hash); err != nil {
		return err
	}
	keep, _ := auth.SessionTokenHash(currentToken)
	return s.store.DeleteOtherSessions(ctx, userID, keep)
}

// HashLinkPassword returns the hash to store for a share link's password. The
// usual password policy applies.
func (s *Service) HashLinkPassword(ctx context.Context, password string) (string, error) {
	return s.hasher.Hash(ctx, password)
}

// CheckLinkPassword verifies the password of share link linkID. Wrong
// guesses count against both the client address and the link, as for logins.
func (s *Service) CheckLinkPassword(ctx context.Context, linkID int64, hash, password string, ip netip.Addr) error {
	if !ip.IsValid() {
		return ErrNoClientAddress
	}
	linkKey := "link:" + strconv.FormatInt(linkID, 10)
	ipDone, ok, wait := s.byIP.Begin(auth.IPKey(ip))
	if !ok {
		return &RateLimitedError{RetryAfter: wait}
	}
	linkDone, ok, wait := s.byUser.Begin(linkKey)
	if !ok {
		ipDone(false)
		return &RateLimitedError{RetryAfter: wait}
	}
	failed := false
	defer func() { ipDone(failed); linkDone(failed) }()
	good, _, err := s.hasher.Verify(ctx, password, hash)
	if err != nil {
		return err
	}
	if !good {
		failed = true
		return ErrInvalidCredentials
	}
	s.byUser.Success(linkKey)
	return nil
}

// ResetPassword sets a new password for a user without knowing the old one,
// as an administrator does for someone locked out, and ends all of that
// user's sessions. The second factor and passkeys stay.
func (s *Service) ResetPassword(ctx context.Context, userID int64, newPassword string) error {
	hash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}
	if err := s.store.SetPasswordHash(ctx, userID, hash); err != nil {
		return err
	}
	return s.store.DeleteSessionsOf(ctx, userID)
}

// BeginTOTP starts adding a second factor: it makes a secret, stores it sealed
// and unconfirmed, and returns what the user scans or types into an app. It
// returns store.ErrExists if the user already has a confirmed second factor.
func (s *Service) BeginTOTP(ctx context.Context, who Identity) (Enrollment, error) {
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return Enrollment{}, err
	}
	uri, err := auth.TOTPProvisioningURI(s.cfg.Issuer, who.Name, secret)
	if err != nil {
		return Enrollment{}, err
	}
	sealed, err := s.box.Seal(secret, totpAAD(who.ID))
	if err != nil {
		return Enrollment{}, err
	}
	if err := s.store.SetTOTP(ctx, who.ID, sealed); err != nil {
		return Enrollment{}, err
	}
	return Enrollment{Secret: auth.EncodeTOTPSecret(secret), URI: uri}, nil
}

// ConfirmTOTP finishes adding a second factor once the user shows a valid code
// from their app. It returns the recovery codes, which are shown only now.
func (s *Service) ConfirmTOTP(ctx context.Context, userID int64, code string) ([]string, error) {
	t, err := s.store.TOTPOf(ctx, userID)
	if err != nil {
		return nil, err
	}
	if t.Confirmed {
		return nil, store.ErrExists
	}
	secret, err := s.box.Open(t.SecretEnc, totpAAD(userID))
	if err != nil {
		return nil, err
	}
	step, ok := auth.VerifyTOTP(secret, code, s.now(), 0)
	if !ok {
		return nil, ErrInvalidCode
	}
	codes, hashes, err := auth.NewRecoveryCodes(s.cfg.RecoveryCodes)
	if err != nil {
		return nil, err
	}
	// One transaction confirms the secret that was just verified and stores
	// the recovery codes. If a new enrollment replaced the secret in the
	// meantime nothing changes, and the user starts again.
	err = s.store.ConfirmTOTP(ctx, userID, t.SecretEnc, step, hashes)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrInvalidCode
	}
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// DisableTOTP removes the second factor and its recovery codes after checking
// the user's password.
func (s *Service) DisableTOTP(ctx context.Context, userID int64, password string) error {
	if _, err := s.checkPassword(ctx, userID, password); err != nil {
		return err
	}
	return s.store.DeleteTOTP(ctx, userID)
}
