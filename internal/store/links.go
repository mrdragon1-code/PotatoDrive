package store

import (
	"context"
	"time"
)

// Link kinds.
const (
	LinkDownload = "download"
	LinkUpload   = "upload"
)

// ShareLink is a public link to a file or folder in a share.
type ShareLink struct {
	ID           int64
	TokenHash    []byte
	ShareID      int64
	Path         string // canonical vfs path inside the share, "." for its root
	Kind         string // LinkDownload or LinkUpload
	CreatedBy    int64
	PasswordHash string    // empty when the link has no password
	ExpiresAt    time.Time // zero when it does not expire
	MaxDownloads int64     // 0 when unlimited
	Downloads    int64
	// Upload links only: the quota and what has been used of it.
	MaxUploadBytes int64
	MaxUploadFiles int64
	UploadedBytes  int64
	UploadedFiles  int64
	Revoked        bool
	CreatedAt      time.Time
}

const linkColumns = `id, token_hash, share_id, path, kind, created_by, COALESCE(password_hash, ''),
	COALESCE(expires_at, 0), COALESCE(max_downloads, 0), downloads,
	COALESCE(max_upload_bytes, 0), COALESCE(max_upload_files, 0), uploaded_bytes, uploaded_files,
	revoked, created_at`

func scanLink(sc scanner) (ShareLink, error) {
	var l ShareLink
	var expires, created int64
	var revoked int
	if err := sc.Scan(&l.ID, &l.TokenHash, &l.ShareID, &l.Path, &l.Kind, &l.CreatedBy, &l.PasswordHash,
		&expires, &l.MaxDownloads, &l.Downloads,
		&l.MaxUploadBytes, &l.MaxUploadFiles, &l.UploadedBytes, &l.UploadedFiles, &revoked, &created); err != nil {
		return ShareLink{}, err
	}
	if expires > 0 {
		l.ExpiresAt = time.Unix(expires, 0).UTC()
	}
	l.Revoked = revoked == 1
	l.CreatedAt = time.Unix(created, 0).UTC()
	return l, nil
}

func nullIfZero(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// CreateShareLink stores a new link. An upload link must have a quota of
// bytes and of files; a download link must not.
func (s *Store) CreateShareLink(ctx context.Context, l ShareLink) (ShareLink, error) {
	if len(l.TokenHash) != 32 || l.Path == "" || (l.Kind != LinkDownload && l.Kind != LinkUpload) || l.MaxDownloads < 0 {
		return ShareLink{}, ErrInvalid
	}
	quota := l.MaxUploadBytes > 0 && l.MaxUploadFiles > 0
	noQuota := l.MaxUploadBytes == 0 && l.MaxUploadFiles == 0
	if (l.Kind == LinkUpload && !quota) || (l.Kind == LinkDownload && !noQuota) {
		return ShareLink{}, ErrInvalid
	}
	var pw any
	if l.PasswordHash != "" {
		pw = l.PasswordHash
	}
	var expires int64
	if !l.ExpiresAt.IsZero() {
		expires = l.ExpiresAt.Unix()
	}
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO share_links (token_hash, share_id, path, kind, created_by, password_hash, expires_at, max_downloads,
		                          max_upload_bytes, max_upload_files, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.TokenHash, l.ShareID, l.Path, l.Kind, l.CreatedBy, pw, nullIfZero(expires), nullIfZero(l.MaxDownloads),
		nullIfZero(l.MaxUploadBytes), nullIfZero(l.MaxUploadFiles), now)
	if err != nil {
		return ShareLink{}, mapErr(err)
	}
	if l.ID, err = res.LastInsertId(); err != nil {
		return ShareLink{}, err
	}
	l.CreatedAt = time.Unix(now, 0).UTC()
	return l, nil
}

// ShareLinkByToken returns the link whose token hashes to tokenHash, whatever
// its state; the caller decides whether it may still be used.
func (s *Store) ShareLinkByToken(ctx context.Context, tokenHash []byte) (ShareLink, error) {
	l, err := scanLink(s.db.QueryRowContext(ctx, `SELECT `+linkColumns+` FROM share_links WHERE token_hash = ?`, tokenHash))
	return l, oneRow(err)
}

// ShareLinksOf lists the links of a share, newest first.
func (s *Store) ShareLinksOf(ctx context.Context, shareID int64) ([]ShareLink, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+linkColumns+` FROM share_links WHERE share_id = ? ORDER BY id DESC`, shareID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ShareLink
	for rows.Next() {
		l, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// RevokeShareLink turns off a link of a share for good.
func (s *Store) RevokeShareLink(ctx context.Context, shareID, id int64) error {
	return affected(s.db.ExecContext(ctx,
		`UPDATE share_links SET revoked = 1 WHERE id = ? AND share_id = ? AND revoked = 0`, id, shareID))
}

// CountLinkDownload records one download through a link and reports whether
// it was allowed: the link is not revoked and has downloads left. It is one
// atomic statement, so concurrent downloads cannot exceed the limit.
func (s *Store) CountLinkDownload(ctx context.Context, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE share_links SET downloads = downloads + 1
		  WHERE id = ? AND revoked = 0 AND (max_downloads IS NULL OR downloads < max_downloads)`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReserveLinkUpload books room for one file of size bytes in an upload link's
// quota, and reports whether it fit. The check and the booking are one
// statement, so concurrent uploads cannot overrun the quota together. A failed
// upload gives the room back with ReleaseLinkUpload. If the server stops in
// the middle of an upload the room stays booked: the quota errs on the safe
// side and the link's creator can make a new link.
func (s *Store) ReserveLinkUpload(ctx context.Context, id, size int64) (bool, error) {
	if size < 0 {
		return false, ErrInvalid
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE share_links SET uploaded_bytes = uploaded_bytes + ?1, uploaded_files = uploaded_files + 1
		  WHERE id = ?2 AND revoked = 0 AND kind = 'upload'
		    AND uploaded_bytes + ?1 <= max_upload_bytes AND uploaded_files < max_upload_files`, size, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReleaseLinkUpload returns room booked by ReserveLinkUpload for an upload
// that did not complete.
func (s *Store) ReleaseLinkUpload(ctx context.Context, id, size int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE share_links SET uploaded_bytes = MAX(0, uploaded_bytes - ?), uploaded_files = MAX(0, uploaded_files - 1)
		  WHERE id = ?`, size, id)
	return err
}
