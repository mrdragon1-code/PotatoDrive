package store

import "context"

// Group is a named set of users that can be given access to shares.
type Group struct {
	ID   int64
	Name string
}

// CreateGroup adds a group. Names are unique ignoring case.
func (s *Store) CreateGroup(ctx context.Context, name string) (Group, error) {
	if !validName(name) {
		return Group{}, ErrInvalid
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO groups (name) VALUES (?)`, name)
	if err != nil {
		return Group{}, mapErr(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Group{}, err
	}
	return Group{ID: id, Name: name}, nil
}

// ListGroups returns every group ordered by name.
func (s *Store) ListGroups(ctx context.Context) ([]Group, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name FROM groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []Group
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.ID, &g.Name); err != nil {
			return nil, err
		}
		groups = append(groups, g)
	}
	return groups, rows.Err()
}

// DeleteGroup removes a group together with its memberships and access rules.
func (s *Store) DeleteGroup(ctx context.Context, id int64) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM groups WHERE id = ?`, id))
}

// AddMember puts a user in a group. It returns ErrExists if the user is
// already a member and ErrNotFound if the user or the group does not exist.
func (s *Store) AddMember(ctx context.Context, userID, groupID int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO memberships (user_id, group_id) VALUES (?, ?)`, userID, groupID)
	return mapErr(err)
}

// RemoveMember takes a user out of a group.
func (s *Store) RemoveMember(ctx context.Context, userID, groupID int64) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM memberships WHERE user_id = ? AND group_id = ?`, userID, groupID))
}
