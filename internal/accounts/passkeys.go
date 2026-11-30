package accounts

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"potatodrive/internal/auth"
	"potatodrive/internal/store"
)

var (
	// ErrPasskeysDisabled means the server was configured without a relying
	// party, so passkeys cannot be used.
	ErrPasskeysDisabled = errors.New("accounts: passkeys are not configured")
	// ErrCeremonyExpired means a passkey ceremony is unknown, already finished
	// or too old. The user starts it again.
	ErrCeremonyExpired = errors.New("accounts: passkey request expired, start again")
	// ErrInvalidPasskey means a passkey response failed verification.
	ErrInvalidPasskey = errors.New("accounts: passkey could not be verified")
	// ErrInvalidName means a passkey name is blank, too long or has control
	// characters.
	ErrInvalidName = errors.New("accounts: invalid passkey name")
	// ErrBusy means too many passkey ceremonies are unfinished.
	ErrBusy = errors.New("accounts: too many passkey requests in progress, try again shortly")
)

// PasskeyConfig names the relying party passkeys are bound to.
type PasskeyConfig struct {
	// RPID is the domain the passkeys belong to, such as "drive.example.com"
	// or "localhost". Changing it later makes every passkey unusable.
	RPID string
	// DisplayName is shown by the browser when it asks for a passkey.
	DisplayName string
	// Origins lists the full origins the web interface is served from, such
	// as "https://drive.example.com".
	Origins []string
}

// PasskeyInfo describes a passkey for the user's own list.
type PasskeyInfo struct {
	ID         int64
	Name       string
	CreatedAt  time.Time
	LastUsedAt time.Time // zero if never used
	// Synced is true when the passkey is backed up by its provider, so it is
	// on more than one device.
	Synced bool
}

func newWebAuthn(c *PasskeyConfig) (*webauthn.WebAuthn, error) {
	if c.RPID == "" || len(c.Origins) == 0 {
		return nil, errors.New("accounts: passkeys need a relying party id and at least one origin")
	}
	name := c.DisplayName
	if name == "" {
		name = "PotatoDrive"
	}
	return webauthn.New(&webauthn.Config{RPID: c.RPID, RPDisplayName: name, RPOrigins: c.Origins})
}

// passkeyUser is a user as the WebAuthn library sees it.
type passkeyUser struct {
	user    store.User
	handle  []byte
	creds   []webauthn.Credential
	records []store.Passkey // parallel to creds
}

func (u *passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u *passkeyUser) WebAuthnName() string                       { return u.user.Name }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.user.Name }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// loadPasskeyUser gathers a user's handle and passkeys for this relying party.
func (s *Service) loadPasskeyUser(ctx context.Context, user store.User, handle []byte) (*passkeyUser, error) {
	records, err := s.store.PasskeysOf(ctx, user.ID, s.rpID)
	if err != nil {
		return nil, err
	}
	pu := &passkeyUser{user: user, handle: handle, records: records}
	for _, r := range records {
		var c webauthn.Credential
		if err := json.Unmarshal(r.Data, &c); err != nil {
			return nil, fmt.Errorf("accounts: passkey %d is unreadable: %w", r.ID, err)
		}
		pu.creds = append(pu.creds, c)
	}
	return pu, nil
}

// handleOf returns the user's WebAuthn handle, creating it on first use.
func (s *Service) handleOf(ctx context.Context, userID int64) ([]byte, error) {
	fresh := make([]byte, 64)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	return s.store.WebAuthnHandle(ctx, userID, fresh)
}

// BeginPasskeyRegistration starts adding a passkey to the user's account. It
// asks for the account password first, so a stolen session cannot plant a
// passkey of its own. It returns the options to pass to
// navigator.credentials.create and the ceremony id to send back with the
// result.
func (s *Service) BeginPasskeyRegistration(ctx context.Context, userID int64, password string) (options json.RawMessage, ceremonyID string, err error) {
	if s.wa == nil {
		return nil, "", ErrPasskeysDisabled
	}
	user, err := s.checkPassword(ctx, userID, password)
	if err != nil {
		return nil, "", err
	}
	handle, err := s.handleOf(ctx, user.ID)
	if err != nil {
		return nil, "", err
	}
	pu, err := s.loadPasskeyUser(ctx, user, handle)
	if err != nil {
		return nil, "", err
	}
	exclude := make([]protocol.CredentialDescriptor, len(pu.creds))
	for i := range pu.creds {
		exclude[i] = pu.creds[i].Descriptor()
	}
	required := true
	creation, session, err := s.wa.BeginRegistration(pu,
		webauthn.WithExclusions(exclude),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			RequireResidentKey: &required,
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			UserVerification:   protocol.VerificationRequired,
		}))
	if err != nil {
		return nil, "", err
	}
	id, err := s.ceremonies.put(ceremony{kind: ceremonyRegister, userID: user.ID, session: *session},
		"user:"+strconv.FormatInt(user.ID, 10), s.now())
	if err != nil {
		return nil, "", err
	}
	options, err = json.Marshal(creation)
	return options, id, err
}

// FinishPasskeyRegistration verifies the browser's response and stores the
// new passkey under name.
func (s *Service) FinishPasskeyRegistration(ctx context.Context, userID int64, ceremonyID, name string, response []byte) (PasskeyInfo, error) {
	if s.wa == nil {
		return PasskeyInfo{}, ErrPasskeysDisabled
	}
	// Checked before the ceremony is spent, so a bad name costs a retype only.
	if !store.ValidPasskeyName(name) {
		return PasskeyInfo{}, ErrInvalidName
	}
	c, ok := s.ceremonies.take(ceremonyID, ceremonyRegister, s.now())
	if !ok || c.userID != userID {
		return PasskeyInfo{}, ErrCeremonyExpired
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return PasskeyInfo{}, fmt.Errorf("%w: %v", ErrInvalidPasskey, err)
	}
	user, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return PasskeyInfo{}, err
	}
	// The handle comes from the database, not from the ceremony, so the
	// library's check that the response is for this user's handle means
	// something.
	handle, err := s.handleOf(ctx, userID)
	if err != nil {
		return PasskeyInfo{}, err
	}
	pu, err := s.loadPasskeyUser(ctx, user, handle)
	if err != nil {
		return PasskeyInfo{}, err
	}
	cred, err := s.wa.CreateCredential(pu, c.session, parsed)
	if err != nil {
		return PasskeyInfo{}, fmt.Errorf("%w: %v", ErrInvalidPasskey, err)
	}
	data, err := json.Marshal(cred)
	if err != nil {
		return PasskeyInfo{}, err
	}
	rec, err := s.store.AddPasskey(ctx, store.Passkey{
		UserID: userID, RPID: s.rpID, CredentialID: cred.ID, Name: name, Data: data,
	})
	if err != nil {
		return PasskeyInfo{}, err
	}
	return PasskeyInfo{ID: rec.ID, Name: rec.Name, CreatedAt: rec.CreatedAt, Synced: cred.Flags.BackupState}, nil
}

// BeginPasskeyLogin starts a login without a user name: the browser offers the
// passkeys it holds for this site. Each client address may hold only a few
// unfinished logins, so one client cannot crowd out the others.
func (s *Service) BeginPasskeyLogin(ip netip.Addr) (options json.RawMessage, ceremonyID string, err error) {
	if s.wa == nil {
		return nil, "", ErrPasskeysDisabled
	}
	if !ip.IsValid() {
		return nil, "", ErrNoClientAddress
	}
	assertion, session, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	id, err := s.ceremonies.put(ceremony{kind: ceremonyLogin, session: *session}, "ip:"+auth.IPKey(ip), s.now())
	if err != nil {
		return nil, "", err
	}
	options, err = json.Marshal(assertion)
	return options, id, err
}

// FinishPasskeyLogin verifies a passkey and opens a session.
//
// A passkey that required user verification (a PIN or biometric on the
// device) is already two factors, so it does not also ask for a TOTP code.
// A passkey whose signature counter went backwards may have been cloned, and
// is refused.
func (s *Service) FinishPasskeyLogin(ctx context.Context, ceremonyID string, response []byte, ip netip.Addr) (Login, error) {
	if s.wa == nil {
		return Login{}, ErrPasskeysDisabled
	}
	if !ip.IsValid() {
		return Login{}, ErrNoClientAddress
	}
	ipDone, ok, wait := s.byIP.Begin(auth.IPKey(ip))
	if !ok {
		return Login{}, &RateLimitedError{RetryAfter: wait}
	}
	failed := false
	defer func() { ipDone(failed) }()
	fail := func() (Login, error) {
		failed = true
		return Login{}, ErrInvalidPasskey
	}

	c, ok := s.ceremonies.take(ceremonyID, ceremonyLogin, s.now())
	if !ok {
		return Login{}, ErrCeremonyExpired
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return fail()
	}

	var found *passkeyUser
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		user, err := s.store.UserByWebAuthnHandle(ctx, userHandle)
		if err != nil {
			return nil, err
		}
		if user.Disabled {
			return nil, errors.New("account disabled")
		}
		pu, err := s.loadPasskeyUser(ctx, user, userHandle)
		if err != nil {
			return nil, err
		}
		found = pu
		return pu, nil
	}
	_, cred, err := s.wa.ValidatePasskeyLogin(handler, c.session, parsed)
	if err != nil || found == nil {
		return fail()
	}
	if cred.Authenticator.CloneWarning {
		return fail()
	}

	var record *store.Passkey
	for i := range found.records {
		if bytes.Equal(found.records[i].CredentialID, cred.ID) {
			record = &found.records[i]
		}
	}
	if record == nil {
		return fail()
	}
	data, err := json.Marshal(cred)
	if err != nil {
		return Login{}, err
	}
	recorded, err := s.store.RecordPasskeyUse(ctx, record.ID, record.Data, data, s.now())
	if err != nil {
		return Login{}, err
	}
	if !recorded {
		// Another login with this passkey finished first; this one was
		// checked against a counter that is no longer current.
		return fail()
	}
	s.byUser.Success(accountKey(found.user.Name))
	return s.openSession(ctx, found.user)
}

// ListPasskeys returns the user's passkeys, oldest first.
func (s *Service) ListPasskeys(ctx context.Context, userID int64) ([]PasskeyInfo, error) {
	if s.wa == nil {
		return nil, ErrPasskeysDisabled
	}
	records, err := s.store.PasskeysOf(ctx, userID, s.rpID)
	if err != nil {
		return nil, err
	}
	out := make([]PasskeyInfo, 0, len(records))
	for _, r := range records {
		var c webauthn.Credential
		if err := json.Unmarshal(r.Data, &c); err != nil {
			return nil, fmt.Errorf("accounts: passkey %d is unreadable: %w", r.ID, err)
		}
		out = append(out, PasskeyInfo{
			ID: r.ID, Name: r.Name, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt, Synced: c.Flags.BackupState,
		})
	}
	return out, nil
}

// DeletePasskey removes one of the user's passkeys after checking the account
// password. A passkey of another user is store.ErrNotFound.
func (s *Service) DeletePasskey(ctx context.Context, userID, passkeyID int64, password string) error {
	if s.wa == nil {
		return ErrPasskeysDisabled
	}
	if _, err := s.checkPassword(ctx, userID, password); err != nil {
		return err
	}
	return s.store.DeletePasskey(ctx, userID, passkeyID)
}
