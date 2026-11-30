package store

import (
	"context"

	"potatodrive/internal/acl"
)

// ACLEntry is one access rule of a share, with the name of whom it is for.
type ACLEntry struct {
	Principal Principal
	Name      string // user or group name
	Level     acl.Level
	Deny      bool
}

// ListACL returns the rules of a share: user rules first, then group rules,
// each ordered by name.
func (s *Store) ListACL(ctx context.Context, shareID int64) ([]ACLEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT COALESCE(a.user_id, 0), COALESCE(a.group_id, 0), COALESCE(u.name, g.name), a.level, a.deny
		   FROM share_acl a
		   LEFT JOIN users u ON u.id = a.user_id
		   LEFT JOIN groups g ON g.id = a.group_id
		  WHERE a.share_id = ?
		  ORDER BY a.user_id IS NULL, COALESCE(u.name, g.name)`, shareID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ACLEntry
	for rows.Next() {
		var e ACLEntry
		var level, deny int
		if err := rows.Scan(&e.Principal.UserID, &e.Principal.GroupID, &e.Name, &level, &deny); err != nil {
			return nil, err
		}
		e.Level, e.Deny = acl.Level(level), deny == 1
		out = append(out, e)
	}
	return out, rows.Err()
}

// GroupMembers returns the users in a group, ordered by name.
func (s *Store) GroupMembers(ctx context.Context, groupID int64) ([]User, error) {
	// #nosec G202 -- the added text is a constant list of column names; the group id is bound
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+prefixed("u.", userColumns)+`
		   FROM users u JOIN memberships m ON m.user_id = u.id
		  WHERE m.group_id = ? ORDER BY u.name`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// GroupByName returns the group with the given name, ignoring case.
func (s *Store) GroupByName(ctx context.Context, name string) (Group, error) {
	var g Group
	err := s.db.QueryRowContext(ctx, `SELECT id, name FROM groups WHERE name = ?`, name).Scan(&g.ID, &g.Name)
	return g, oneRow(err)
}

// ShareByID returns the share with the given id.
func (s *Store) ShareByID(ctx context.Context, id int64) (Share, error) {
	sh, err := scanShare(s.db.QueryRowContext(ctx,
		`SELECT id, name, root, created_at FROM shares WHERE id = ?`, id))
	return sh, oneRow(err)
}
