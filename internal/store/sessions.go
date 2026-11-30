package store

import (
	"context"
	"time"
)

// SessionHashLen is the length of a session id hash: a SHA-256 digest.
const SessionHashLen = 32

// Session is a login that has not been revoked. Times have one second of
// resolution.
type Session struct {
	UserID    int64
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time
}

// CreateSession records a login under the hash of its cookie token.
func (s *Store) CreateSession(ctx context.Context, idHash []byte, userID int64, now, expires time.Time) error {
	if len(idHash) != SessionHashLen || !expires.After(now) {
		return ErrInvalid
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (id_hash, user_id, created_at, last_seen, expires_at) VALUES (?, ?, ?, ?, ?)`,
		idHash, userID, now.Unix(), now.Unix(), expires.Unix())
	return mapErr(err)
}

// SessionByHash returns a session that has not expired at now and whose user
// is not disabled, so disabling an account ends its sessions at once. Anything
// else is ErrNotFound.
func (s *Store) SessionByHash(ctx context.Context, idHash []byte, now time.Time) (Session, error) {
	var sess Session
	var created, seen, expires int64
	err := s.db.QueryRowContext(ctx,
		`SELECT s.user_id, s.created_at, s.last_seen, s.expires_at
		   FROM sessions s
		   JOIN users u ON u.id = s.user_id AND u.disabled = 0
		  WHERE s.id_hash = ? AND s.expires_at > ?`,
		idHash, now.Unix(),
	).Scan(&sess.UserID, &created, &seen, &expires)
	if err != nil {
		return Session{}, oneRow(err)
	}
	sess.CreatedAt = time.Unix(created, 0).UTC()
	sess.LastSeen = time.Unix(seen, 0).UTC()
	sess.ExpiresAt = time.Unix(expires, 0).UTC()
	return sess, nil
}

// TouchSession records that the session was used at now.
func (s *Store) TouchSession(ctx context.Context, idHash []byte, now time.Time) error {
	return affected(s.db.ExecContext(ctx, `UPDATE sessions SET last_seen = ? WHERE id_hash = ?`, now.Unix(), idHash))
}

// DeleteSession ends one session. It returns ErrNotFound if it was already gone.
func (s *Store) DeleteSession(ctx context.Context, idHash []byte) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash))
}

// DeleteSessionsOf ends every session of a user.
func (s *Store) DeleteSessionsOf(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

// DeleteOtherSessions ends every session of a user except the one with hash
// keep. With an empty keep it ends them all.
func (s *Store) DeleteOtherSessions(ctx context.Context, userID int64, keep []byte) error {
	if len(keep) == 0 {
		return s.DeleteSessionsOf(ctx, userID)
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?`, userID, keep)
	return err
}

// DeleteExpiredSessions removes sessions that ended before now and returns how
// many there were.
func (s *Store) DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
