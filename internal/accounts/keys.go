package accounts

import (
	"context"
	"crypto/rsa"
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/crypto/ssh"

	"potatodrive/internal/auth"
	"potatodrive/internal/store"
)

// ErrBadKey means an SSH public key cannot be read or is of a kind that is
// not accepted.
var ErrBadKey = errors.New("accounts: unsupported SSH key")

// minRSABits is the smallest RSA key accepted; shorter ones are no longer
// considered safe.
const minRSABits = 3072

// acceptedKeyTypes are the SSH key types that can sign in. Certificates are
// not accepted: there is no certificate authority to trust.
var acceptedKeyTypes = map[string]bool{
	ssh.KeyAlgoED25519:    true,
	ssh.KeyAlgoSKED25519:  true,
	ssh.KeyAlgoSKECDSA256: true,
	ssh.KeyAlgoECDSA256:   true,
	ssh.KeyAlgoECDSA384:   true,
	ssh.KeyAlgoECDSA521:   true,
	ssh.KeyAlgoRSA:        true,
}

// ParseSSHKey reads one authorized_keys line and checks that the key is of an
// accepted type and strength. It returns the key and its SHA256 fingerprint.
func ParseSSHKey(line string) (ssh.PublicKey, string, error) {
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(line)))
	if err != nil || len(strings.TrimSpace(string(rest))) > 0 {
		return nil, "", ErrBadKey
	}
	if !acceptedKeyTypes[key.Type()] {
		return nil, "", ErrBadKey
	}
	if key.Type() == ssh.KeyAlgoRSA {
		ck, ok := key.(ssh.CryptoPublicKey)
		if !ok {
			return nil, "", ErrBadKey
		}
		rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || rk.N.BitLen() < minRSABits {
			return nil, "", ErrBadKey
		}
	}
	return key, ssh.FingerprintSHA256(key), nil
}

// AddSSHKey lets a user sign in to SFTP with a public key, after checking the
// account password so a stolen session cannot add a key of its own.
func (s *Service) AddSSHKey(ctx context.Context, userID int64, password, name, authorizedKey string) (store.SSHKey, error) {
	key, fp, err := ParseSSHKey(authorizedKey)
	if err != nil {
		return store.SSHKey{}, err
	}
	if !store.ValidPasskeyName(name) {
		return store.SSHKey{}, ErrInvalidName
	}
	if _, err := s.checkPassword(ctx, userID, password); err != nil {
		return store.SSHKey{}, err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	return s.store.AddSSHKey(ctx, userID, name, fp, line)
}

// SSHKeyIdentity returns who a public key belongs to, for the SSH server. It
// does not prove the client holds the private key; the SSH protocol does that
// before the login is accepted. Unknown keys and disabled users are
// ErrInvalidCredentials.
func (s *Service) SSHKeyIdentity(ctx context.Context, key ssh.PublicKey) (Identity, int64, error) {
	if !acceptedKeyTypes[key.Type()] {
		return Identity{}, 0, ErrInvalidCredentials
	}
	k, err := s.store.SSHKeyByFingerprint(ctx, ssh.FingerprintSHA256(key))
	if errors.Is(err, store.ErrNotFound) {
		return Identity{}, 0, ErrInvalidCredentials
	}
	if err != nil {
		return Identity{}, 0, err
	}
	u, err := s.store.UserByID(ctx, k.UserID)
	if err != nil || u.Disabled {
		return Identity{}, 0, ErrInvalidCredentials
	}
	return identityOf(u), k.ID, nil
}

// SSHKeyValid reports whether a key still exists and its user is enabled,
// for re-checking a connection that is already open.
func (s *Service) SSHKeyValid(ctx context.Context, keyID int64) bool {
	keys, err := s.store.SSHKeyByID(ctx, keyID)
	if err != nil {
		return false
	}
	u, err := s.store.UserByID(ctx, keys.UserID)
	return err == nil && !u.Disabled
}

// TouchSSHKey records a successful sign-in with a key.
func (s *Service) TouchSSHKey(ctx context.Context, keyID int64) error {
	return s.store.TouchSSHKey(ctx, keyID, s.now())
}

// SSHKeys lists a user's SSH keys.
func (s *Service) SSHKeys(ctx context.Context, userID int64) ([]store.SSHKey, error) {
	return s.store.SSHKeysOf(ctx, userID)
}

// DeleteSSHKey removes one of a user's SSH keys.
func (s *Service) DeleteSSHKey(ctx context.Context, userID, keyID int64) error {
	return s.store.DeleteSSHKey(ctx, userID, keyID)
}

// CreateAppToken makes a password for one program, such as a WebDAV drive,
// after checking the account password. The token is returned once; only its
// hash is kept.
func (s *Service) CreateAppToken(ctx context.Context, userID int64, password, name string) (string, store.Credential, error) {
	if !store.ValidPasskeyName(name) {
		return "", store.Credential{}, ErrInvalidName
	}
	if _, err := s.checkPassword(ctx, userID, password); err != nil {
		return "", store.Credential{}, err
	}
	token, hash, err := auth.NewSessionToken()
	if err != nil {
		return "", store.Credential{}, err
	}
	c, err := s.store.AddAppToken(ctx, userID, name, hash)
	return token, c, err
}

// AuthenticateAppToken checks a user name and app token, as sent by a WebDAV
// client. Failures count against the client address and the name, like a
// password login.
func (s *Service) AuthenticateAppToken(ctx context.Context, name, token string, ip netip.Addr) (Identity, error) {
	if !ip.IsValid() {
		return Identity{}, ErrNoClientAddress
	}
	ipKey, userKey := auth.IPKey(ip), accountKey(name)
	ipDone, ok, wait := s.byIP.Begin(ipKey)
	if !ok {
		return Identity{}, &RateLimitedError{RetryAfter: wait}
	}
	userDone, ok, wait := s.byUser.Begin(userKey)
	if !ok {
		ipDone(false)
		return Identity{}, &RateLimitedError{RetryAfter: wait}
	}
	failed := false
	defer func() { ipDone(failed); userDone(failed) }()

	hash, ok := auth.SessionTokenHash(token)
	if !ok {
		failed = true
		return Identity{}, ErrInvalidCredentials
	}
	c, err := s.store.AppTokenByHash(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		failed = true
		return Identity{}, ErrInvalidCredentials
	}
	if err != nil {
		return Identity{}, err
	}
	u, err := s.store.UserByID(ctx, c.UserID)
	if err != nil || u.Disabled || !strings.EqualFold(u.Name, name) {
		failed = true
		return Identity{}, ErrInvalidCredentials
	}
	s.byUser.Success(userKey)
	_ = s.store.TouchAppToken(ctx, c.ID, s.now())
	return identityOf(u), nil
}

// AppTokens lists a user's app tokens.
func (s *Service) AppTokens(ctx context.Context, userID int64) ([]store.Credential, error) {
	return s.store.AppTokensOf(ctx, userID)
}

// DeleteAppToken revokes one of a user's app tokens.
func (s *Service) DeleteAppToken(ctx context.Context, userID, tokenID int64) error {
	return s.store.DeleteAppToken(ctx, userID, tokenID)
}
