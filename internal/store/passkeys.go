package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Passkey is a stored WebAuthn credential.
type Passkey struct {
	ID           int64
	UserID       int64
	RPID         string
	CredentialID []byte
	// Name is what the user called it, such as "Work laptop".
	Name string
	// Data is the library's encoded record of the credential.
	Data       []byte
	CreatedAt  time.Time
	LastUsedAt time.Time // zero if never used
}

// MaxPasskeyNameRunes bounds the name a user gives a passkey.
const MaxPasskeyNameRunes = 64

// ValidPasskeyName reports whether s is acceptable as a passkey name: not
// blank, at most MaxPasskeyNameRunes characters, no control or invisible
// format characters.
func ValidPasskeyName(s string) bool { return validPasskeyName(s) }

func validPasskeyName(s string) bool {
	if strings.TrimSpace(s) == "" || utf8.RuneCountInString(s) > MaxPasskeyNameRunes || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// WebAuthnHandle returns the user handle of a user, storing newHandle as that
// handle if the user has none yet. Once set, a handle never changes, so every
// passkey of the user carries the same one.
func (s *Store) WebAuthnHandle(ctx context.Context, userID int64, newHandle []byte) ([]byte, error) {
	if len(newHandle) < 16 || len(newHandle) > 64 {
		return nil, ErrInvalid
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO webauthn_users (user_id, handle) VALUES (?, ?) ON CONFLICT (user_id) DO NOTHING`,
		userID, newHandle); err != nil {
		return nil, mapErr(err)
	}
	var handle []byte
	err := s.db.QueryRowContext(ctx, `SELECT handle FROM webauthn_users WHERE user_id = ?`, userID).Scan(&handle)
	return handle, oneRow(err)
}

// UserByWebAuthnHandle returns the user a handle belongs to.
func (s *Store) UserByWebAuthnHandle(ctx context.Context, handle []byte) (User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+prefixed("u.", userColumns)+`
		   FROM users u JOIN webauthn_users w ON w.user_id = u.id
		  WHERE w.handle = ?`, handle))
	return u, oneRow(err)
}

// prefixed qualifies each column of a comma separated list with p.
func prefixed(p, columns string) string {
	parts := strings.Split(columns, ", ")
	for i := range parts {
		parts[i] = p + parts[i]
	}
	return strings.Join(parts, ", ")
}

// AddPasskey stores a new passkey. A credential id is unique per relying
// party: registering the same one twice is ErrExists.
func (s *Store) AddPasskey(ctx context.Context, p Passkey) (Passkey, error) {
	if p.RPID == "" || len(p.CredentialID) == 0 || len(p.CredentialID) > 1023 || len(p.Data) == 0 || !validPasskeyName(p.Name) {
		return Passkey{}, ErrInvalid
	}
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO passkeys (user_id, rp_id, credential_id, name, data, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		p.UserID, p.RPID, p.CredentialID, p.Name, p.Data, now)
	if err != nil {
		return Passkey{}, mapErr(err)
	}
	if p.ID, err = res.LastInsertId(); err != nil {
		return Passkey{}, err
	}
	p.CreatedAt = time.Unix(now, 0).UTC()
	p.LastUsedAt = time.Time{}
	return p, nil
}

const passkeyColumns = "id, user_id, rp_id, credential_id, name, data, created_at, last_used_at" // #nosec G101 -- a list of column names, not a credential

func scanPasskey(sc scanner) (Passkey, error) {
	var p Passkey
	var created int64
	var used sql.NullInt64
	if err := sc.Scan(&p.ID, &p.UserID, &p.RPID, &p.CredentialID, &p.Name, &p.Data, &created, &used); err != nil {
		return Passkey{}, err
	}
	p.CreatedAt = time.Unix(created, 0).UTC()
	if used.Valid {
		p.LastUsedAt = time.Unix(used.Int64, 0).UTC()
	}
	return p, nil
}

// PasskeysOf lists a user's passkeys for one relying party, oldest first.
func (s *Store) PasskeysOf(ctx context.Context, userID int64, rpID string) ([]Passkey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+passkeyColumns+` FROM passkeys WHERE user_id = ? AND rp_id = ? ORDER BY id`, userID, rpID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PasskeyByCredentialID finds a passkey by the id its authenticator sends.
func (s *Store) PasskeyByCredentialID(ctx context.Context, rpID string, credentialID []byte) (Passkey, error) {
	p, err := scanPasskey(s.db.QueryRowContext(ctx,
		`SELECT `+passkeyColumns+` FROM passkeys WHERE rp_id = ? AND credential_id = ?`, rpID, credentialID))
	return p, oneRow(err)
}

// RecordPasskeyUse stores the credential record as updated by a login (its
// sign counter and flags) and the time of use, but only if the stored record
// is still oldData, the one the login was verified against. It reports whether
// it did. Of two concurrent logins with the same passkey only one can record
// its counter, so the counter never moves back and clone detection holds.
func (s *Store) RecordPasskeyUse(ctx context.Context, id int64, oldData, data []byte, now time.Time) (bool, error) {
	if len(data) == 0 {
		return false, ErrInvalid
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE passkeys SET data = ?, last_used_at = ? WHERE id = ? AND data = ?`, data, now.Unix(), id, oldData)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// DeletePasskey removes one of a user's passkeys. A passkey of another user is
// ErrNotFound, as if it did not exist.
func (s *Store) DeletePasskey(ctx context.Context, userID, id int64) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM passkeys WHERE id = ? AND user_id = ?`, id, userID))
}
