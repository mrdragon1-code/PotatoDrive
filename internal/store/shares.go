package store

import (
	"context"
	"path/filepath"
	"time"

	"potatodrive/internal/acl"
)

// Share is a directory on the server published under a name.
type Share struct {
	ID        int64
	Name      string
	Root      string
	CreatedAt time.Time
}

// ShareAccess is a share together with the level one user has in it.
type ShareAccess struct {
	Share Share
	Level acl.Level
}

// Principal is who an access rule applies to: exactly one of UserID and
// GroupID is set.
type Principal struct {
	UserID  int64
	GroupID int64
}

func (p Principal) valid() bool { return (p.UserID > 0) != (p.GroupID > 0) }

// CreateShare publishes the directory root under name. Root must be an
// absolute path; checking that it exists and is a directory is up to the
// caller, which can do it with the filesystem.
func (s *Store) CreateShare(ctx context.Context, name, root string) (Share, error) {
	if !validName(name) || !filepath.IsAbs(root) {
		return Share{}, ErrInvalid
	}
	root = filepath.Clean(root)
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO shares (name, root, created_at) VALUES (?, ?, ?)`, name, root, now)
	if err != nil {
		return Share{}, mapErr(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Share{}, err
	}
	return Share{ID: id, Name: name, Root: root, CreatedAt: time.Unix(now, 0).UTC()}, nil
}

func scanShare(sc scanner) (Share, error) {
	var sh Share
	var created int64
	if err := sc.Scan(&sh.ID, &sh.Name, &sh.Root, &created); err != nil {
		return Share{}, err
	}
	sh.CreatedAt = time.Unix(created, 0).UTC()
	return sh, nil
}

// ShareByName returns the share with the given name, ignoring case.
func (s *Store) ShareByName(ctx context.Context, name string) (Share, error) {
	sh, err := scanShare(s.db.QueryRowContext(ctx,
		`SELECT id, name, root, created_at FROM shares WHERE name = ?`, name))
	return sh, oneRow(err)
}

// ListShares returns every share ordered by name.
func (s *Store) ListShares(ctx context.Context) ([]Share, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, root, created_at FROM shares ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var shares []Share
	for rows.Next() {
		sh, err := scanShare(rows)
		if err != nil {
			return nil, err
		}
		shares = append(shares, sh)
	}
	return shares, rows.Err()
}

// DeleteShare unpublishes a share and drops its access rules. The files on
// disk are not touched.
func (s *Store) DeleteShare(ctx context.Context, id int64) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM shares WHERE id = ?`, id))
}

// SetACL sets the rule that applies to one user or group in a share,
// replacing any rule that principal already had there. The rule allows level,
// or denies it and everything above when deny is true.
func (s *Store) SetACL(ctx context.Context, shareID int64, p Principal, level acl.Level, deny bool) error {
	if !p.valid() || level < acl.Read || level > acl.Admin {
		return ErrInvalid
	}
	var err error
	if p.UserID > 0 {
		_, err = s.db.ExecContext(ctx,
			`INSERT INTO share_acl (share_id, user_id, level, deny) VALUES (?, ?, ?, ?)
			 ON CONFLICT (share_id, user_id) WHERE user_id IS NOT NULL
			 DO UPDATE SET level = excluded.level, deny = excluded.deny`,
			shareID, p.UserID, int(level), boolInt(deny))
	} else {
		_, err = s.db.ExecContext(ctx,
			`INSERT INTO share_acl (share_id, group_id, level, deny) VALUES (?, ?, ?, ?)
			 ON CONFLICT (share_id, group_id) WHERE group_id IS NOT NULL
			 DO UPDATE SET level = excluded.level, deny = excluded.deny`,
			shareID, p.GroupID, int(level), boolInt(deny))
	}
	return mapErr(err)
}

// RemoveACL deletes the rule of one user or group in a share.
func (s *Store) RemoveACL(ctx context.Context, shareID int64, p Principal) error {
	if !p.valid() {
		return ErrInvalid
	}
	if p.UserID > 0 {
		return affected(s.db.ExecContext(ctx,
			`DELETE FROM share_acl WHERE share_id = ? AND user_id = ?`, shareID, p.UserID))
	}
	return affected(s.db.ExecContext(ctx,
		`DELETE FROM share_acl WHERE share_id = ? AND group_id = ?`, shareID, p.GroupID))
}

// ShareLevel returns what a user may do in a share, counting rules given to
// the user and to every group the user is in. A disabled or unknown user, and
// a user with no rule, get acl.None.
func (s *Store) ShareLevel(ctx context.Context, userID, shareID int64) (acl.Level, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT a.level, a.deny
		   FROM share_acl a
		   JOIN users u ON u.id = ?1 AND u.disabled = 0
		  WHERE a.share_id = ?2
		    AND (a.user_id = ?1
		         OR a.group_id IN (SELECT group_id FROM memberships WHERE user_id = ?1))`,
		userID, shareID)
	if err != nil {
		return acl.None, err
	}
	defer rows.Close()
	var entries []acl.Entry
	for rows.Next() {
		var level, deny int
		if err := rows.Scan(&level, &deny); err != nil {
			return acl.None, err
		}
		entries = append(entries, acl.Entry{Level: acl.Level(level), Deny: deny == 1})
	}
	if err := rows.Err(); err != nil {
		return acl.None, err
	}
	return acl.Effective(entries), nil
}

// SharesOf lists the shares a user can reach, with the level in each, ordered
// by share name. Shares where the user ends up with no access are left out.
func (s *Store) SharesOf(ctx context.Context, userID int64) ([]ShareAccess, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT s.id, s.name, s.root, s.created_at, a.level, a.deny
		   FROM shares s
		   JOIN share_acl a ON a.share_id = s.id
		   JOIN users u ON u.id = ?1 AND u.disabled = 0
		  WHERE a.user_id = ?1
		     OR a.group_id IN (SELECT group_id FROM memberships WHERE user_id = ?1)
		  ORDER BY s.name, s.id`,
		userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ShareAccess
	var current Share
	var entries []acl.Entry
	flush := func() {
		if current.ID == 0 {
			return
		}
		if level := acl.Effective(entries); level > acl.None {
			out = append(out, ShareAccess{Share: current, Level: level})
		}
	}
	for rows.Next() {
		var sh Share
		var created int64
		var level, deny int
		if err := rows.Scan(&sh.ID, &sh.Name, &sh.Root, &created, &level, &deny); err != nil {
			return nil, err
		}
		if sh.ID != current.ID {
			flush()
			sh.CreatedAt = time.Unix(created, 0).UTC()
			current, entries = sh, nil
		}
		entries = append(entries, acl.Entry{Level: acl.Level(level), Deny: deny == 1})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	flush()
	return out, nil
}
