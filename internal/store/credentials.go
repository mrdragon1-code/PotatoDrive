package store

import (
	"context"
	"time"
)

// TOTP is a user's second factor as stored: the secret is sealed, never plain.
type TOTP struct {
	SecretEnc []byte
	// LastStep is the newest 30 second step already accepted.
	LastStep  int64
	Confirmed bool
}

// SetTOTP stores a new, unconfirmed secret for a user. It replaces an earlier
// unconfirmed secret but returns ErrExists once one is confirmed: replacing a
// working second factor must be a deliberate DeleteTOTP first, so a stolen
// session cannot quietly swap it.
func (s *Store) SetTOTP(ctx context.Context, userID int64, secretEnc []byte) error {
	if len(secretEnc) == 0 {
		return ErrInvalid
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO totp (user_id, secret_enc, last_step, confirmed, created_at)
		 VALUES (?, ?, 0, 0, ?)
		 ON CONFLICT (user_id) DO UPDATE
		    SET secret_enc = excluded.secret_enc, last_step = 0, created_at = excluded.created_at
		  WHERE totp.confirmed = 0`,
		userID, secretEnc, time.Now().Unix())
	if err != nil {
		return mapErr(err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrExists
	}
	return nil
}

// TOTPOf returns a user's second factor, or ErrNotFound if none was started.
func (s *Store) TOTPOf(ctx context.Context, userID int64) (TOTP, error) {
	var t TOTP
	var confirmed int
	err := s.db.QueryRowContext(ctx,
		`SELECT secret_enc, last_step, confirmed FROM totp WHERE user_id = ?`, userID,
	).Scan(&t.SecretEnc, &t.LastStep, &confirmed)
	t.Confirmed = confirmed == 1
	return t, oneRow(err)
}

// ConfirmTOTP marks a started second factor as working, records the step of
// the code that proved it, and stores the recovery codes, all in one
// transaction: either the user has a confirmed factor and its codes, or
// nothing changed. secretEnc must be the sealed secret the code was checked
// against. If a new enrollment replaced it in the meantime, or there is
// nothing unconfirmed, it returns ErrNotFound and changes nothing.
func (s *Store) ConfirmTOTP(ctx context.Context, userID int64, secretEnc []byte, step int64, recoveryHashes [][]byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := affected(tx.ExecContext(ctx,
		`UPDATE totp SET confirmed = 1, last_step = ?
		  WHERE user_id = ? AND confirmed = 0 AND secret_enc = ?`,
		step, userID, secretEnc)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, h := range recoveryHashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)`, userID, h); err != nil {
			return mapErr(err)
		}
	}
	return tx.Commit()
}

// AdvanceTOTPStep records step as used, and reports whether it was newer than
// every step used before. It is one atomic statement, so of two concurrent
// requests carrying the same code exactly one gets true.
func (s *Store) AdvanceTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE totp SET last_step = ? WHERE user_id = ? AND confirmed = 1 AND last_step < ?`,
		step, userID, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// DeleteTOTP removes a user's second factor and their recovery codes, which
// only make sense next to it.
func (s *Store) DeleteTOTP(ctx context.Context, userID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if err := affected(tx.ExecContext(ctx, `DELETE FROM totp WHERE user_id = ?`, userID)); err != nil {
		return err
	}
	return tx.Commit()
}

// RecoveryCode is one stored, unused recovery code.
type RecoveryCode struct {
	ID   int64
	Hash []byte
}

// UnusedRecoveryCodes returns the recovery codes of a user that can still be used.
func (s *Store) UnusedRecoveryCodes(ctx context.Context, userID int64) ([]RecoveryCode, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var codes []RecoveryCode
	for rows.Next() {
		var c RecoveryCode
		if err := rows.Scan(&c.ID, &c.Hash); err != nil {
			return nil, err
		}
		codes = append(codes, c)
	}
	return codes, rows.Err()
}

// UseRecoveryCode marks a code as spent and reports whether this call was the
// one that spent it. It is atomic, so a code cannot be used twice.
func (s *Store) UseRecoveryCode(ctx context.Context, userID, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE recovery_codes SET used_at = ? WHERE id = ? AND user_id = ? AND used_at IS NULL`,
		time.Now().Unix(), id, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
