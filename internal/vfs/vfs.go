// Package vfs is the only code in PotatoDrive that touches a share's files.
//
// Every network surface (HTTPS API, SFTP, WebDAV) goes through FS, so path
// validation and the traversal guarantees are written once. FS is built on
// os.Root, which stops any name from resolving outside the share directory,
// and adds three rules of its own: names must be portable across Windows and
// Linux (see Clean), symbolic links, junctions and other reparse points are
// refused, and only regular files and directories are exposed.
//
// Names are compared by the operating system, not by this package. On Windows
// a file can be reached under its 8.3 short name ("PROGRA~1") and in any
// letter case, and Unicode normalization forms are distinct names. Code
// above the vfs that decides by name, such as a per-path ACL rule or a deny
// list, must fold case and must not treat a name match as proof of identity.
package vfs

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
)

var (
	// ErrLink is returned when a path crosses a symbolic link or junction.
	ErrLink = errors.New("vfs: symbolic links and junctions are not allowed")
	// ErrNotRegular is returned when a file operation targets something that
	// is not a regular file, such as a device or a named pipe.
	ErrNotRegular = errors.New("vfs: not a regular file")
	// ErrRoot is returned when an operation would remove or replace the share
	// root itself.
	ErrRoot = errors.New("vfs: operation not allowed on the share root")
)

// linkMask selects the file mode bits of anything that redirects a path:
// symbolic links, and on Windows junctions and other reparse points, which Go
// reports as irregular.
const linkMask = fs.ModeSymlink | fs.ModeIrregular

// FS gives access to the files below one share directory. It is safe for
// concurrent use.
type FS struct {
	root *os.Root
}

// Open opens dir as a share root.
func Open(dir string) (*FS, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &FS{root: r}, nil
}

// Close releases the share root.
func (f *FS) Close() error { return f.root.Close() }

// resolve validates name, refuses any link on the way and returns the
// canonical name with the Lstat of its last element, or a nil FileInfo when
// the path does not exist yet.
//
// The check and the later operation are not atomic. That is acceptable
// because os.Root confines the operation to the share even if a component is
// swapped in between; the check keeps links from being used at all.
func (f *FS) resolve(name string) (string, fs.FileInfo, error) {
	clean, err := Clean(name)
	if err != nil {
		return "", nil, err
	}
	if clean == "." {
		fi, err := f.root.Lstat(".")
		return clean, fi, err
	}
	var fi fs.FileInfo
	for i := 0; i <= len(clean); i++ {
		if i != len(clean) && clean[i] != '/' {
			continue
		}
		fi, err = f.root.Lstat(clean[:i])
		// A prefix that is a file makes everything below it nonexistent;
		// Linux reports that as ENOTDIR rather than ENOENT.
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return clean, nil, nil
		}
		if err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return "", nil, err
		}
		if fi.Mode()&linkMask != 0 {
			return "", nil, ErrLink
		}
	}
	return clean, fi, nil
}

func pathErr(op, name string, err error) error {
	return &fs.PathError{Op: op, Path: name, Err: err}
}

// Stat returns information about name.
func (f *FS) Stat(name string) (fs.FileInfo, error) {
	_, fi, err := f.resolve(name)
	if err != nil {
		return nil, pathErr("stat", name, err)
	}
	if fi == nil {
		return nil, pathErr("stat", name, fs.ErrNotExist)
	}
	return fi, nil
}

// ReadDir lists a directory sorted by name. Links and names the vfs would
// refuse to open are left out, so a listing never offers what cannot be used.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	clean, fi, err := f.resolve(name)
	if err != nil {
		return nil, pathErr("readdir", name, err)
	}
	if fi == nil {
		return nil, pathErr("readdir", name, fs.ErrNotExist)
	}
	if !fi.IsDir() {
		return nil, pathErr("readdir", name, errors.New("not a directory"))
	}
	d, err := f.root.Open(clean)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	entries, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	kept := entries[:0]
	for _, e := range entries {
		// Type holds only the type bits, so anything but a plain file or a
		// directory (links, pipes, sockets, devices) is left out.
		if e.Type()&^fs.ModeDir != 0 || !validSegment(e.Name()) {
			continue
		}
		kept = append(kept, e)
	}
	slices.SortFunc(kept, func(a, b fs.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})
	return kept, nil
}

// Open opens an existing regular file for reading.
func (f *FS) Open(name string) (*os.File, error) {
	return f.OpenFile(name, os.O_RDONLY, 0)
}

// Create opens a regular file for writing, creating it or truncating it.
func (f *FS) Create(name string) (*os.File, error) {
	return f.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
}

// OpenFile is the general form of Open and Create. It refuses to open
// anything that exists and is not a regular file. The permission bits are
// limited to read and write, so the vfs never creates executable files.
func (f *FS) OpenFile(name string, flag int, perm fs.FileMode) (*os.File, error) {
	clean, fi, err := f.resolve(name)
	if err != nil {
		return nil, pathErr("open", name, err)
	}
	if fi != nil && !fi.Mode().IsRegular() {
		return nil, pathErr("open", name, ErrNotRegular)
	}
	file, err := f.root.OpenFile(clean, flag|openNoBlock, perm&0o666)
	if err != nil {
		return nil, err
	}
	// The path may have been swapped for a pipe or a device after resolve
	// looked at it, so check what was actually opened.
	st, err := file.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = ErrNotRegular
	}
	if err != nil {
		_ = file.Close()
		return nil, pathErr("open", name, err)
	}
	return file, nil
}

// Mkdir creates one directory.
func (f *FS) Mkdir(name string, perm fs.FileMode) error {
	clean, _, err := f.resolve(name)
	if err != nil {
		return pathErr("mkdir", name, err)
	}
	if clean == "." {
		return pathErr("mkdir", name, fs.ErrExist)
	}
	return f.root.Mkdir(clean, perm&0o777)
}

// MkdirAll creates a directory and any missing parents.
func (f *FS) MkdirAll(name string, perm fs.FileMode) error {
	clean, _, err := f.resolve(name)
	if err != nil {
		return pathErr("mkdir", name, err)
	}
	return f.root.MkdirAll(clean, perm&0o777)
}

// Remove deletes a file or an empty directory.
func (f *FS) Remove(name string) error {
	clean, _, err := f.resolve(name)
	if err != nil {
		return pathErr("remove", name, err)
	}
	if clean == "." {
		return pathErr("remove", name, ErrRoot)
	}
	return f.root.Remove(clean)
}

// RemoveAll deletes a file or a directory and everything below it.
func (f *FS) RemoveAll(name string) error {
	clean, _, err := f.resolve(name)
	if err != nil {
		return pathErr("remove", name, err)
	}
	if clean == "." {
		return pathErr("remove", name, ErrRoot)
	}
	return f.root.RemoveAll(clean)
}

// Rename moves a file or directory inside the share. It refuses to replace an
// existing name, so a caller that wants to overwrite (WebDAV with Overwrite: T)
// must remove the destination first. The check is not atomic: a destination
// created in the meantime can still be replaced.
func (f *FS) Rename(oldName, newName string) error {
	oldClean, oldInfo, err := f.resolve(oldName)
	if err != nil {
		return pathErr("rename", oldName, err)
	}
	if oldInfo == nil {
		return pathErr("rename", oldName, fs.ErrNotExist)
	}
	newClean, newInfo, err := f.resolve(newName)
	if err != nil {
		return pathErr("rename", newName, err)
	}
	if oldClean == "." || newClean == "." {
		return pathErr("rename", oldName, ErrRoot)
	}
	if !oldInfo.Mode().IsRegular() && !oldInfo.IsDir() {
		return pathErr("rename", oldName, ErrNotRegular)
	}
	if newInfo != nil {
		return pathErr("rename", newName, fs.ErrExist)
	}
	return f.root.Rename(oldClean, newClean)
}
