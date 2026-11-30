package store

import (
	"context"
	"database/sql"
	"time"
)

// Credential is an SSH key or an app token as listed to its owner.
type Credential struct {
	ID         int64
	UserID     int64
	Name       string
	CreatedAt  time.Time
	LastUsedAt time.Time // zero if never used
}

// SSHKey is a stored SSH public key.
type SSHKey struct {
	Credential
	Fingerprint string
	PublicKey   string // authorized_keys line, without comment
}

func scanCredentialTimes(c *Credential, created int64, used sql.NullInt64) {
	c.CreatedAt = time.Unix(created, 0).UTC()
	if used.Valid {
		c.LastUsedAt = time.Unix(used.Int64, 0).UTC()
	}
}

// MaxCredentialsPerUser bounds the SSH keys, and separately the app tokens,
// one user may hold.
const MaxCredentialsPerUser = 50

// AddSSHKey stores a public key for a user. A key already registered, by
// anyone, is ErrExists; a user at MaxCredentialsPerUser keys is ErrLimit.
func (s *Store) AddSSHKey(ctx context.Context, userID int64, name, fingerprint, publicKey string) (SSHKey, error) {
	if !validPasskeyName(name) || fingerprint == "" || publicKey == "" {
		return SSHKey{}, ErrInvalid
	}
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO ssh_keys (user_id, name, fingerprint, public_key, created_at)
		 SELECT ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM ssh_keys WHERE user_id = ?) < ?`,
		userID, name, fingerprint, publicKey, now, userID, MaxCredentialsPerUser)
	if err != nil {
		return SSHKey{}, mapErr(err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return SSHKey{}, err
	} else if n == 0 {
		return SSHKey{}, ErrLimit
	}
	id, err := res.LastInsertId()
	if err != nil {
		return SSHKey{}, err
	}
	return SSHKey{Credential: Credential{ID: id, UserID: userID, Name: name, CreatedAt: time.Unix(now, 0).UTC()},
		Fingerprint: fingerprint, PublicKey: publicKey}, nil
}

func scanSSHKey(sc scanner) (SSHKey, error) {
	var k SSHKey
	var created int64
	var used sql.NullInt64
	if err := sc.Scan(&k.ID, &k.UserID, &k.Name, &k.Fingerprint, &k.PublicKey, &created, &used); err != nil {
		return SSHKey{}, err
	}
	scanCredentialTimes(&k.Credential, created, used)
	return k, nil
}

const sshKeyColumns = "id, user_id, name, fingerprint, public_key, created_at, last_used_at"

// SSHKeyByFingerprint finds the key with a fingerprint.
func (s *Store) SSHKeyByFingerprint(ctx context.Context, fingerprint string) (SSHKey, error) {
	k, err := scanSSHKey(s.db.QueryRowContext(ctx, `SELECT `+sshKeyColumns+` FROM ssh_keys WHERE fingerprint = ?`, fingerprint))
	return k, oneRow(err)
}

// SSHKeyByID returns one stored key.
func (s *Store) SSHKeyByID(ctx context.Context, id int64) (SSHKey, error) {
	k, err := scanSSHKey(s.db.QueryRowContext(ctx, `SELECT `+sshKeyColumns+` FROM ssh_keys WHERE id = ?`, id))
	return k, oneRow(err)
}

// SSHKeysOf lists a user's keys, oldest first.
func (s *Store) SSHKeysOf(ctx context.Context, userID int64) ([]SSHKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sshKeyColumns+` FROM ssh_keys WHERE user_id = ? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SSHKey
	for rows.Next() {
		k, err := scanSSHKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// TouchSSHKey records that a key was used to sign in.
func (s *Store) TouchSSHKey(ctx context.Context, id int64, now time.Time) error {
	return affected(s.db.ExecContext(ctx, `UPDATE ssh_keys SET last_used_at = ? WHERE id = ?`, now.Unix(), id))
}

// DeleteSSHKey removes one of a user's keys; another user's key is ErrNotFound.
func (s *Store) DeleteSSHKey(ctx context.Context, userID, id int64) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM ssh_keys WHERE id = ? AND user_id = ?`, id, userID))
}

// AddAppToken stores the hash of a new app token; a user at
// MaxCredentialsPerUser tokens is ErrLimit.
func (s *Store) AddAppToken(ctx context.Context, userID int64, name string, tokenHash []byte) (Credential, error) {
	if !validPasskeyName(name) || len(tokenHash) != 32 {
		return Credential{}, ErrInvalid
	}
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO app_tokens (user_id, name, token_hash, created_at)
		 SELECT ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM app_tokens WHERE user_id = ?) < ?`,
		userID, name, tokenHash, now, userID, MaxCredentialsPerUser)
	if err != nil {
		return Credential{}, mapErr(err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return Credential{}, err
	} else if n == 0 {
		return Credential{}, ErrLimit
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Credential{}, err
	}
	return Credential{ID: id, UserID: userID, Name: name, CreatedAt: time.Unix(now, 0).UTC()}, nil
}

// AppTokenByHash finds the token with a hash, together with its owner.
func (s *Store) AppTokenByHash(ctx context.Context, tokenHash []byte) (Credential, error) {
	var c Credential
	var created int64
	var used sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, name, created_at, last_used_at FROM app_tokens WHERE token_hash = ?`, tokenHash,
	).Scan(&c.ID, &c.UserID, &c.Name, &created, &used)
	if err != nil {
		return Credential{}, oneRow(err)
	}
	scanCredentialTimes(&c, created, used)
	return c, nil
}

// AppTokensOf lists a user's app tokens, oldest first.
func (s *Store) AppTokensOf(ctx context.Context, userID int64) ([]Credential, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, name, created_at, last_used_at FROM app_tokens WHERE user_id = ? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Credential
	for rows.Next() {
		var c Credential
		var created int64
		var used sql.NullInt64
		if err := rows.Scan(&c.ID, &c.UserID, &c.Name, &created, &used); err != nil {
			return nil, err
		}
		scanCredentialTimes(&c, created, used)
		out = append(out, c)
	}
	return out, rows.Err()
}

// TouchAppToken records that a token was used, at most once a minute.
func (s *Store) TouchAppToken(ctx context.Context, id int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE app_tokens SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)`,
		now.Unix(), id, now.Add(-time.Minute).Unix())
	return err
}

// DeleteAppToken revokes one of a user's tokens; another user's token is
// ErrNotFound.
func (s *Store) DeleteAppToken(ctx context.Context, userID, id int64) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM app_tokens WHERE id = ? AND user_id = ?`, id, userID))
}
