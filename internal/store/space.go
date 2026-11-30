package store

import (
	"context"
	"strings"
	"time"
)

// Day returns the start of t's UTC day, the key space history is stored by.
func Day(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// RecordSpace stores a share's size for the UTC day of t, replacing an earlier
// measurement of the same day.
func (s *Store) RecordSpace(ctx context.Context, t time.Time, shareID, bytes, files int64) error {
	if bytes < 0 || files < 0 {
		return ErrInvalid
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO space_history (day, share_id, bytes, files) VALUES (?, ?, ?, ?)
		 ON CONFLICT (day, share_id) DO UPDATE SET bytes = excluded.bytes, files = excluded.files`,
		Day(t).Unix(), shareID, bytes, files)
	return mapErr(err)
}

// Space is what a share held on one day.
type Space struct {
	Bytes int64
	Files int64
}

// SpaceAtOrBefore returns, for each of the given shares that has history, the
// size recorded on the latest day up to and including the UTC day of t.
func (s *Store) SpaceAtOrBefore(ctx context.Context, t time.Time, shareIDs []int64) (map[int64]Space, error) {
	out := make(map[int64]Space, len(shareIDs))
	if len(shareIDs) == 0 {
		return out, nil
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(shareIDs)), ",")
	args := make([]any, 0, len(shareIDs)+1)
	for _, id := range shareIDs {
		args = append(args, id)
	}
	args = append(args, Day(t).Unix())
	rows, err := s.db.QueryContext(ctx,
		`SELECT h.share_id, h.bytes, h.files FROM space_history h
		  WHERE h.share_id IN (`+marks+`)
		    AND h.day = (SELECT MAX(day) FROM space_history WHERE share_id = h.share_id AND day <= ?)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var sp Space
		if err := rows.Scan(&id, &sp.Bytes, &sp.Files); err != nil {
			return nil, err
		}
		out[id] = sp
	}
	return out, rows.Err()
}

// CountSignedIn returns how many different people have a session that is
// valid at now. Someone signed in on two devices counts once.
func (s *Store) CountSignedIn(ctx context.Context, now time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT user_id) FROM sessions WHERE expires_at > ?`, now.Unix()).Scan(&n)
	return n, err
}

// CountSharesCreatedSince returns how many of the given shares were created at
// or after t.
func (s *Store) CountSharesCreatedSince(ctx context.Context, t time.Time, shareIDs []int64) (int, error) {
	if len(shareIDs) == 0 {
		return 0, nil
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(shareIDs)), ",")
	args := []any{t.Unix()}
	for _, id := range shareIDs {
		args = append(args, id)
	}
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM shares WHERE created_at >= ? AND id IN (`+marks+`)`, args...).Scan(&n)
	return n, err
}

// RecentAuditOf returns up to limit of one user's own audit records, newest
// first.
func (s *Store) RecentAuditOf(ctx context.Context, actorID int64, limit int) ([]AuditRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, at, COALESCE(actor_id, 0), actor, ip, action, target, outcome, detail, mac
		   FROM audit_log WHERE actor_id = ? ORDER BY id DESC LIMIT ?`, actorID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var r AuditRow
		var at int64
		if err := rows.Scan(&r.ID, &at, &r.ActorID, &r.Actor, &r.IP, &r.Action, &r.Target, &r.Outcome, &r.Detail, &r.MAC); err != nil {
			return nil, err
		}
		r.At = time.Unix(at, 0).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}
