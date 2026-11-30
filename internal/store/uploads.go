package store

import (
	"context"
	"time"
)

// MaxActiveUploads bounds the resumable uploads one user may have open, so
// unfinished uploads cannot fill the disk.
const MaxActiveUploads = 16

// Upload is a resumable upload in progress.
type Upload struct {
	ID        string
	UserID    int64
	ShareID   int64
	Target    string // canonical vfs path of the file being uploaded
	Tmp       string // canonical vfs path of the temporary file
	Size      int64
	Received  int64
	Overwrite bool
	CreatedAt time.Time
	UpdatedAt time.Time // last time a piece arrived
}

const uploadColumns = "id, user_id, share_id, target, tmp, size, received, overwrite, created_at, updated_at"

func scanUpload(sc scanner) (Upload, error) {
	var u Upload
	var overwrite int
	var created, updated int64
	if err := sc.Scan(&u.ID, &u.UserID, &u.ShareID, &u.Target, &u.Tmp, &u.Size, &u.Received, &overwrite, &created, &updated); err != nil {
		return Upload{}, err
	}
	u.Overwrite = overwrite == 1
	u.CreatedAt = time.Unix(created, 0).UTC()
	u.UpdatedAt = time.Unix(updated, 0).UTC()
	return u, nil
}

// CreateUpload records a new resumable upload. It returns ErrLimit when the
// user already has MaxActiveUploads open; the check and the insert are one
// statement, so concurrent starts cannot pass it together.
func (s *Store) CreateUpload(ctx context.Context, u Upload) (Upload, error) {
	if u.ID == "" || u.Target == "" || u.Tmp == "" || u.Size < 0 {
		return Upload{}, ErrInvalid
	}
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO uploads (id, user_id, share_id, target, tmp, size, received, overwrite, created_at, updated_at)
		 SELECT ?, ?, ?, ?, ?, ?, 0, ?, ?, ?
		  WHERE (SELECT COUNT(*) FROM uploads WHERE user_id = ?) < ?`,
		u.ID, u.UserID, u.ShareID, u.Target, u.Tmp, u.Size, boolInt(u.Overwrite), now, now, u.UserID, MaxActiveUploads)
	if err != nil {
		return Upload{}, mapErr(err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return Upload{}, err
	} else if n == 0 {
		return Upload{}, ErrLimit
	}
	u.Received = 0
	u.CreatedAt, u.UpdatedAt = time.Unix(now, 0).UTC(), time.Unix(now, 0).UTC()
	return u, nil
}

// UploadByID returns an upload in progress.
func (s *Store) UploadByID(ctx context.Context, id string) (Upload, error) {
	u, err := scanUpload(s.db.QueryRowContext(ctx, `SELECT `+uploadColumns+` FROM uploads WHERE id = ?`, id))
	return u, oneRow(err)
}

// SetUploadReceived records how many bytes of an upload are safely stored,
// and that the upload is active. It only moves forward from from, so a stale
// writer cannot rewind it.
func (s *Store) SetUploadReceived(ctx context.Context, id string, from, received int64) error {
	return affected(s.db.ExecContext(ctx,
		`UPDATE uploads SET received = ?, updated_at = ? WHERE id = ? AND received = ? AND ? <= size`,
		received, time.Now().Unix(), id, from, received))
}

// DeleteUpload forgets an upload.
func (s *Store) DeleteUpload(ctx context.Context, id string) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM uploads WHERE id = ?`, id))
}

func (s *Store) listUploads(ctx context.Context, where string, arg any) ([]Upload, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+uploadColumns+` FROM uploads WHERE `+where+` ORDER BY created_at`, arg) // #nosec G202 -- the added text is a constant list of columns and a fixed clause chosen by this file's own callers; the value is bound
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Upload
	for rows.Next() {
		u, err := scanUpload(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// UploadsIdleSince lists uploads that have received nothing since t.
func (s *Store) UploadsIdleSince(ctx context.Context, t time.Time) ([]Upload, error) {
	return s.listUploads(ctx, "updated_at < ?", t.Unix())
}

// UploadsOfUser lists a user's uploads in progress.
func (s *Store) UploadsOfUser(ctx context.Context, userID int64) ([]Upload, error) {
	return s.listUploads(ctx, "user_id = ?", userID)
}

// UploadsInShare lists the uploads in progress into a share.
func (s *Store) UploadsInShare(ctx context.Context, shareID int64) ([]Upload, error) {
	return s.listUploads(ctx, "share_id = ?", shareID)
}
