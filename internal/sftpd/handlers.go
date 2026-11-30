package sftpd

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"

	"github.com/pkg/sftp"

	"potatodrive/internal/audit"
	"potatodrive/internal/userfs"
	"potatodrive/internal/vfs"
)

// handlers serves the SFTP requests of one signed-in user from their userfs
// view. Errors sent to the client are SFTP status codes only, so no server
// path or internal detail leaks through the error text.
type handlers struct {
	ctx     context.Context
	fs      *userfs.FS
	record  func(action, target, outcome string)
	maxFile int64
}

// status maps an error to the SFTP status the client sees.
func status(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrNotExist):
		return sftp.ErrSSHFxNoSuchFile
	case errors.Is(err, userfs.ErrReadOnly), errors.Is(err, fs.ErrPermission), errors.Is(err, vfs.ErrLink),
		errors.Is(err, vfs.ErrRoot), errors.Is(err, vfs.ErrInvalidPath), errors.Is(err, vfs.ErrNotRegular):
		return sftp.ErrSSHFxPermissionDenied
	case errors.Is(err, userfs.ErrCrossShare):
		return sftp.ErrSSHFxOpUnsupported
	}
	return sftp.ErrSSHFxFailure
}

func outcome(err error) string {
	switch {
	case err == nil:
		return audit.OK
	case errors.Is(err, userfs.ErrReadOnly), errors.Is(err, fs.ErrPermission):
		return audit.Denied
	}
	return audit.Failed
}

func target(pl userfs.Place) string { return pl.Share.Name + ":" + pl.Path }

// Fileread opens a file for reading.
func (h *handlers) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	pl, err := h.fs.Resolve(h.ctx, r.Filepath)
	if err != nil {
		return nil, status(err)
	}
	if pl.Root || pl.Path == "." {
		return nil, sftp.ErrSSHFxPermissionDenied // a folder, not a file
	}
	f, err := pl.FS.Open(pl.Path)
	h.record("sftp.read", target(pl), outcome(err))
	if err != nil {
		return nil, status(err)
	}
	return f, nil
}

// openFlags turns SFTP open flags into os flags. Append is left out on
// purpose: the server writes at the offsets the client gives.
func openFlags(p sftp.FileOpenFlags) int {
	flag := os.O_WRONLY
	if p.Read {
		flag = os.O_RDWR
	}
	if p.Creat {
		flag |= os.O_CREATE
	}
	if p.Trunc {
		flag |= os.O_TRUNC
	}
	if p.Excl {
		flag |= os.O_EXCL
	}
	return flag
}

// Filewrite opens a file for writing.
func (h *handlers) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	return h.openWrite(r)
}

// OpenFile opens a file for reading and writing on one handle. The request
// server only calls it for opens that write; plain reads go to Fileread.
func (h *handlers) OpenFile(r *sftp.Request) (sftp.WriterAtReaderAt, error) {
	return h.openWrite(r)
}

// cappedFile refuses writes that would make the file larger than max, so a
// client cannot fill the disk with one huge or sparse file.
type cappedFile struct {
	*os.File
	max int64
}

func (c *cappedFile) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off > c.max || int64(len(p)) > c.max-off {
		return 0, sftp.ErrSSHFxFailure
	}
	return c.File.WriteAt(p, off)
}

func (h *handlers) openWrite(r *sftp.Request) (*cappedFile, error) {
	pl, err := h.fs.Writable(h.ctx, r.Filepath)
	if err != nil {
		h.record("sftp.write", r.Filepath, outcome(err))
		return nil, status(err)
	}
	f, err := pl.FS.OpenFile(pl.Path, openFlags(r.Pflags()), 0o644)
	h.record("sftp.write", target(pl), outcome(err))
	if err != nil {
		return nil, status(err)
	}
	return &cappedFile{File: f, max: h.maxFile}, nil
}

// Filecmd handles changes that are not reads or writes.
func (h *handlers) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Setstat":
		return h.setstat(r)
	case "Rename", "PosixRename":
		src, _, err := h.fs.Rename(h.ctx, r.Filepath, r.Target)
		h.record("sftp.rename", target(src), outcome(err))
		return status(err)
	case "Mkdir":
		pl, err := h.fs.Writable(h.ctx, r.Filepath)
		if err == nil {
			err = pl.FS.Mkdir(pl.Path, 0o755)
		}
		h.record("sftp.mkdir", target(pl), outcome(err))
		return status(err)
	case "Rmdir", "Remove":
		pl, err := h.fs.Writable(h.ctx, r.Filepath)
		if err == nil {
			err = h.remove(pl, r.Method == "Rmdir")
		}
		h.record("sftp.delete", target(pl), outcome(err))
		return status(err)
	}
	// Links could point outside a share, so they are never made.
	return sftp.ErrSSHFxPermissionDenied
}

// remove deletes a file (Remove) or an empty folder (Rmdir), refusing the
// other kind so a client cannot remove a folder through Remove.
func (h *handlers) remove(pl userfs.Place, wantDir bool) error {
	info, err := pl.FS.Stat(pl.Path)
	if err != nil {
		return err
	}
	if info.IsDir() != wantDir {
		return fs.ErrPermission
	}
	return pl.FS.Remove(pl.Path)
}

// setstat only honours a change of size, which clients use to truncate.
// Permissions, owners and times are ignored without error: the server owns
// the files, and refusing would break ordinary clients.
func (h *handlers) setstat(r *sftp.Request) error {
	attrs := r.Attributes()
	if r.AttrFlags().Size {
		// A "truncate" can also grow a file; the same cap applies.
		if attrs.Size > uint64(h.maxFile) { // #nosec G115 -- attrs.Size was just checked not to exceed maxFile, an int64
			return sftp.ErrSSHFxFailure
		}
		pl, err := h.fs.Writable(h.ctx, r.Filepath)
		if err != nil {
			return status(err)
		}
		f, err := pl.FS.OpenFile(pl.Path, os.O_WRONLY, 0)
		if err != nil {
			return status(err)
		}
		err = f.Truncate(int64(attrs.Size)) // #nosec G115 -- attrs.Size was just checked not to exceed maxFile, an int64
		_ = f.Close()
		h.record("sftp.truncate", target(pl), outcome(err))
		return status(err)
	}
	_, err := h.fs.Stat(h.ctx, r.Filepath)
	return status(err)
}

// listerAt serves a fixed list of entries.
type listerAt []fs.FileInfo

func (l listerAt) ListAt(dst []fs.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(dst, l[offset:])
	if n < len(dst) {
		return n, io.EOF
	}
	return n, nil
}

// Filelist lists folders and answers stat requests.
func (h *handlers) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	switch r.Method {
	case "List":
		list, err := h.fs.List(h.ctx, r.Filepath)
		if err != nil {
			return nil, status(err)
		}
		return listerAt(list), nil
	case "Stat":
		info, err := h.fs.Stat(h.ctx, r.Filepath)
		if err != nil {
			return nil, status(err)
		}
		return listerAt{info}, nil
	}
	return nil, sftp.ErrSSHFxOpUnsupported // Readlink: there are no links
}
