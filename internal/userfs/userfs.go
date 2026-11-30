// Package userfs shows one user a single tree of files for the protocols that
// mount a drive (SFTP and WebDAV): the root lists the shares the user can
// reach, and /<share>/... is the share's content.
//
// The user's level in a share is read from the store on every operation, so
// disabling the user or removing their access takes effect at once, even on a
// connection that is already open. All file access goes through vfs.
package userfs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"

	"potatodrive/internal/acl"
	"potatodrive/internal/store"
	"potatodrive/internal/vfs"
)

// TempPrefix marks the temporary files uploads write into before they are
// renamed into place. No client path may contain a segment with this prefix,
// and listings leave such files out.
const TempPrefix = ".pdupload-"

var (
	// ErrReadOnly means the user may see but not change this place.
	ErrReadOnly = errors.New("userfs: read only")
	// ErrCrossShare means an operation would move something between shares.
	ErrCrossShare = errors.New("userfs: cannot move between shares")
)

// CleanPath validates a path inside a share: a valid vfs name with no segment
// that names a temporary upload file. It returns the canonical form, "." for
// the share root.
func CleanPath(raw string) (string, error) {
	clean, err := vfs.Clean(raw)
	if err != nil {
		return "", err
	}
	for _, seg := range strings.Split(clean, "/") {
		if strings.HasPrefix(seg, TempPrefix) {
			return "", vfs.ErrInvalidPath
		}
	}
	return clean, nil
}

// Visible drops the temporary files of uploads in progress from a listing.
// It reuses the slice.
func Visible(entries []fs.DirEntry) []fs.DirEntry {
	out := entries[:0]
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), TempPrefix) {
			out = append(out, e)
		}
	}
	return out
}

// FS is one user's view. It keeps share folders open for the life of a
// connection; Close releases them.
type FS struct {
	st     *store.Store
	userID int64

	mu   sync.Mutex
	open map[int64]*vfs.FS
}

// New returns the view of the user with the given id.
func New(st *store.Store, userID int64) *FS {
	return &FS{st: st, userID: userID, open: make(map[int64]*vfs.FS)}
}

// Close releases every share folder this view opened.
func (u *FS) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	var errs []error
	for id, f := range u.open {
		errs = append(errs, f.Close())
		delete(u.open, id)
	}
	return errors.Join(errs...)
}

// Place is where a path leads.
type Place struct {
	// Root is true for "/", the list of shares. Everything else is zero then.
	Root  bool
	Share store.Share
	Level acl.Level
	FS    *vfs.FS
	// Path is the canonical path inside the share, "." for its top folder.
	Path string
}

// Resolve finds where a slash-separated path leads, with the user's current
// level in that share. A share the user cannot reach is fs.ErrNotExist, the
// same as one that does not exist.
func (u *FS) Resolve(ctx context.Context, p string) (Place, error) {
	p = strings.Trim(p, "/")
	if p == "" || p == "." {
		return Place{Root: true}, nil
	}
	shareName, rest, _ := strings.Cut(p, "/")
	inner, err := CleanPath(rest)
	if err != nil {
		return Place{}, err
	}
	sh, err := u.st.ShareByName(ctx, shareName)
	if errors.Is(err, store.ErrNotFound) {
		return Place{}, fs.ErrNotExist
	}
	if err != nil {
		return Place{}, err
	}
	level, err := u.st.ShareLevel(ctx, u.userID, sh.ID)
	if err != nil {
		return Place{}, err
	}
	if level == acl.None {
		return Place{}, fs.ErrNotExist
	}
	f, err := u.share(sh)
	if err != nil {
		return Place{}, err
	}
	return Place{Share: sh, Level: level, FS: f, Path: inner}, nil
}

func (u *FS) share(sh store.Share) (*vfs.FS, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if f, ok := u.open[sh.ID]; ok {
		return f, nil
	}
	f, err := vfs.Open(sh.Root)
	if err != nil {
		return nil, err
	}
	u.open[sh.ID] = f
	return f, nil
}

// Writable resolves p and requires the level to change things there. The
// list of shares and the top folder of a share can never be changed.
func (u *FS) Writable(ctx context.Context, p string) (Place, error) {
	pl, err := u.Resolve(ctx, p)
	if err != nil {
		return Place{}, err
	}
	if pl.Root || pl.Path == "." {
		return Place{}, ErrReadOnly
	}
	if !pl.Level.Allows(acl.Write) {
		return Place{}, ErrReadOnly
	}
	return pl, nil
}

// Shares lists the shares the user can reach, with their levels.
func (u *FS) Shares(ctx context.Context) ([]store.ShareAccess, error) {
	return u.st.SharesOf(ctx, u.userID)
}

// ShareInfo describes a share as a folder in the root listing.
type ShareInfo struct{ Share store.Share }

func (i ShareInfo) Name() string       { return i.Share.Name }
func (i ShareInfo) Size() int64        { return 0 }
func (i ShareInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o755 }
func (i ShareInfo) ModTime() time.Time { return i.Share.CreatedAt }
func (i ShareInfo) IsDir() bool        { return true }
func (i ShareInfo) Sys() any           { return nil }

// RootInfo describes "/" itself.
type RootInfo struct{}

func (RootInfo) Name() string       { return "/" }
func (RootInfo) Size() int64        { return 0 }
func (RootInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o555 }
func (RootInfo) ModTime() time.Time { return time.Time{} }
func (RootInfo) IsDir() bool        { return true }
func (RootInfo) Sys() any           { return nil }

// Stat describes what p leads to.
func (u *FS) Stat(ctx context.Context, p string) (fs.FileInfo, error) {
	pl, err := u.Resolve(ctx, p)
	if err != nil {
		return nil, err
	}
	if pl.Root {
		return RootInfo{}, nil
	}
	if pl.Path == "." {
		return ShareInfo{Share: pl.Share}, nil
	}
	return pl.FS.Stat(pl.Path)
}

// List returns the entries of the folder at p: the shares at the root, the
// folder's visible content elsewhere.
func (u *FS) List(ctx context.Context, p string) ([]fs.FileInfo, error) {
	pl, err := u.Resolve(ctx, p)
	if err != nil {
		return nil, err
	}
	if pl.Root {
		shares, err := u.Shares(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]fs.FileInfo, len(shares))
		for i, sa := range shares {
			out[i] = ShareInfo{Share: sa.Share}
		}
		return out, nil
	}
	entries, err := pl.FS.ReadDir(pl.Path)
	if err != nil {
		return nil, err
	}
	entries = Visible(entries)
	out := make([]fs.FileInfo, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue // removed while listing
		}
		out = append(out, info)
	}
	return out, nil
}

// Rename moves within one share, which the user must be able to write.
func (u *FS) Rename(ctx context.Context, from, to string) (Place, Place, error) {
	src, err := u.Writable(ctx, from)
	if err != nil {
		return Place{}, Place{}, err
	}
	dst, err := u.Writable(ctx, to)
	if err != nil {
		return Place{}, Place{}, err
	}
	if src.Share.ID != dst.Share.ID {
		return Place{}, Place{}, ErrCrossShare
	}
	return src, dst, src.FS.Rename(src.Path, dst.Path)
}

// NewTempName returns a fresh name for a temporary file next to target.
func NewTempName(target string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return path.Join(path.Dir(target), TempPrefix+hex.EncodeToString(b))
}

// Replace moves the finished upload tmp to target. When overwriting, the old
// file is first moved aside, and moved back if the upload cannot take its
// place, so a failure never loses both versions. Without overwrite, a file
// that appeared at target in the meantime makes the rename fail with "exists"
// rather than be replaced, since vfs.Rename refuses existing names.
func Replace(fsys *vfs.FS, tmp, target string, overwrite bool) error {
	if !overwrite {
		return fsys.Rename(tmp, target)
	}
	backup := NewTempName(target)
	err := fsys.Rename(target, backup)
	if errors.Is(err, fs.ErrNotExist) {
		return fsys.Rename(tmp, target) // nothing there: nothing to keep
	}
	if err != nil {
		return err
	}
	if err := fsys.Rename(tmp, target); err != nil {
		if rerr := fsys.Rename(backup, target); rerr != nil {
			return errors.Join(err, rerr)
		}
		return err
	}
	_ = fsys.Remove(backup)
	return nil
}
