package store

import (
	"context"
	"errors"
	"time"
)

// User is an account. PasswordHash is an encoded argon2id hash and must never
// be sent to a client.
type User struct {
	ID           int64
	Name         string
	PasswordHash string
	IsAdmin      bool
	Disabled     bool
	CreatedAt    time.Time
}

const userColumns = "id, name, password_hash, is_admin, disabled, created_at"

type scanner interface{ Scan(dest ...any) error }

func scanUser(sc scanner) (User, error) {
	var u User
	var admin, disabled, created int64
	if err := sc.Scan(&u.ID, &u.Name, &u.PasswordHash, &admin, &disabled, &created); err != nil {
		return User{}, err
	}
	u.IsAdmin = admin == 1
	u.Disabled = disabled == 1
	u.CreatedAt = time.Unix(created, 0).UTC()
	return u, nil
}

// CreateUser adds an account. Names are unique ignoring case.
func (s *Store) CreateUser(ctx context.Context, name, passwordHash string, isAdmin bool) (User, error) {
	if !validName(name) || passwordHash == "" {
		return User{}, ErrInvalid
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (name, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?)`,
		name, passwordHash, boolInt(isAdmin), time.Now().Unix())
	if err != nil {
		return User{}, mapErr(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, err
	}
	return s.UserByID(ctx, id)
}

// UserByID returns the account with the given id.
func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
	return u, oneRow(err)
}

// UserByName returns the account with the given name, ignoring case.
func (s *Store) UserByName(ctx context.Context, name string) (User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE name = ?`, name))
	return u, oneRow(err)
}

// ListUsers returns every account ordered by name.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userColumns+` FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// lastAdminGuard stops a statement from touching the only enabled
// administrator. It is part of the statement, not a separate check, so two
// concurrent requests cannot each see "another admin exists" and remove both.
const lastAdminGuard = ` AND NOT (is_admin = 1 AND disabled = 0
	AND (SELECT COUNT(*) FROM users WHERE is_admin = 1 AND disabled = 0) = 1)`

// refusedOrMissing tells apart the two reasons a guarded statement changed
// nothing: the user does not exist, or it is the last administrator.
func (s *Store) refusedOrMissing(ctx context.Context, id int64) error {
	var one int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id = ?`, id).Scan(&one); err != nil {
		return oneRow(err)
	}
	return ErrLastAdmin
}

// SetUserDisabled blocks or unblocks an account. Disabling deletes the user's
// sessions in the same transaction, so enabling the account again does not
// bring back a session that may have been stolen. A disabled account has no
// access to any share. The last enabled administrator cannot be disabled:
// ErrLastAdmin, and then nothing changes, sessions included.
func (s *Store) SetUserDisabled(ctx context.Context, id int64, disabled bool) error {
	if !disabled {
		return affected(s.db.ExecContext(ctx, `UPDATE users SET disabled = 0 WHERE id = ?`, id))
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET disabled = 1 WHERE id = ?`+lastAdminGuard, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		// Give back the only connection before looking again.
		_ = tx.Rollback()
		return s.refusedOrMissing(ctx, id)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteUser removes an account together with its memberships, access rules,
// credentials and sessions. The last enabled administrator cannot be deleted:
// ErrLastAdmin.
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	err := affected(s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`+lastAdminGuard, id))
	if errors.Is(err, ErrNotFound) {
		return s.refusedOrMissing(ctx, id)
	}
	return err
}

// SetPasswordHash replaces the stored password hash of a user.
func (s *Store) SetPasswordHash(ctx context.Context, id int64, passwordHash string) error {
	if passwordHash == "" {
		return ErrInvalid
	}
	return affected(s.db.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, id))
}

// SetPasswordHashIf replaces the password hash only if it is still oldHash,
// and reports whether it did. It is for changes made on the strength of a
// hash that was read earlier, such as upgrading it after a login: if the
// password was changed in between, the newer hash is left alone.
func (s *Store) SetPasswordHashIf(ctx context.Context, id int64, oldHash, newHash string) (bool, error) {
	if newHash == "" {
		return false, ErrInvalid
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?`, newHash, id, oldHash)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
