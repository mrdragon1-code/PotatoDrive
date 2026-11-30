package store

import (
	"context"
	"database/sql"
	"time"
)

// AuditRow is one stored audit record.
type AuditRow struct {
	ID      int64
	At      time.Time
	ActorID int64 // 0 when nobody was signed in
	Actor   string
	IP      string
	Action  string
	Target  string
	Outcome string
	Detail  string
	MAC     []byte
}

// AppendAudit adds a record. mac receives the MAC of the newest record (nil
// for the first) and returns the MAC of the new one; it runs inside the same
// transaction as the insert, so no other record can slip in between.
func (s *Store) AppendAudit(ctx context.Context, row AuditRow, mac func(prev []byte) []byte) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var prev []byte
	err = tx.QueryRowContext(ctx, `SELECT mac FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	var nextID int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) + 1 FROM audit_log`).Scan(&nextID); err != nil {
		return 0, err
	}
	row.ID = nextID
	row.MAC = mac(prev)
	var actor any
	if row.ActorID > 0 {
		actor = row.ActorID
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO audit_log (id, at, actor_id, actor, ip, action, target, outcome, detail, mac)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		row.ID, row.At.Unix(), actor, row.Actor, row.IP, row.Action, row.Target, row.Outcome, row.Detail, row.MAC); err != nil {
		return 0, err
	}
	return row.ID, tx.Commit()
}

// AuditRows returns up to limit records with id greater than afterID, oldest
// first.
func (s *Store) AuditRows(ctx context.Context, afterID int64, limit int) ([]AuditRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, at, COALESCE(actor_id, 0), actor, ip, action, target, outcome, detail, mac
		   FROM audit_log WHERE id > ? ORDER BY id LIMIT ?`, afterID, limit)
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

// RecentAudit returns up to limit records with id lower than beforeID (or the
// newest ones when beforeID is 0), newest first.
func (s *Store) RecentAudit(ctx context.Context, beforeID int64, limit int) ([]AuditRow, error) {
	if beforeID <= 0 {
		beforeID = 1 << 62
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, at, COALESCE(actor_id, 0), actor, ip, action, target, outcome, detail, mac
		   FROM audit_log WHERE id < ? ORDER BY id DESC LIMIT ?`, beforeID, limit)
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
