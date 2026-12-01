//go:build linux

package sandbox

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/landlock-lsm/go-landlock/landlock/lltest"
)

// layout makes, outside any confinement:
//
//	data/            read-write (the server's own folder)
//	share/a/, b/     read-write (a share with two folders)
//	other/secret     out of bounds
//	ro/zone          read-only
func layout(t *testing.T) (root string) {
	t.Helper()
	root = lltest.TempDir(t)
	for _, d := range []string{"data", "share/a", "share/b", "other", "ro", "etc"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for f, body := range map[string]string{
		"share/a/file.txt": "in the share",
		"other/secret":     "outside",
		"ro/zone":          "read only",
		"etc/hosts":        "a single file",
		"etc/passwd":       "next to it",
	} {
		if err := os.WriteFile(filepath.Join(root, f), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func confine(t *testing.T, root string) {
	t.Helper()
	rep, err := Confine(Paths{
		ReadWrite: []string{filepath.Join(root, "data"), filepath.Join(root, "share")},
		// A folder, a single file (like /etc/hosts) and a path that does not exist.
		ReadOnly: []string{filepath.Join(root, "ro"), filepath.Join(root, "etc", "hosts"), filepath.Join(root, "missing-is-fine")},
	})
	if err != nil {
		t.Fatalf("Confine: %v", err)
	}
	if rep.ABI < MinABI {
		t.Fatalf("Confine reported ABI %d", rep.ABI)
	}
}

func refused(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, fs.ErrPermission) {
		t.Errorf("%s: want permission denied, got %v", what, err)
	}
}

func allowed(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %v", what, err)
	}
}

// Everything the server does in its own folders and shares keeps working.
func TestTheAllowedFoldersStayUsable(t *testing.T) {
	lltest.RequireABI(t, MinABI)
	lltest.RunInSubprocess(t, func() {
		root := layout(t)
		confine(t, root)
		share := filepath.Join(root, "share")

		_, err := os.ReadFile(filepath.Join(share, "a", "file.txt"))
		allowed(t, "read in the share", err)
		allowed(t, "write in the share", os.WriteFile(filepath.Join(share, "a", "new.txt"), []byte("x"), 0o644))
		allowed(t, "make a folder", os.Mkdir(filepath.Join(share, "a", "sub"), 0o755))
		allowed(t, "rename in a folder", os.Rename(filepath.Join(share, "a", "new.txt"), filepath.Join(share, "a", "renamed.txt")))
		// The right the library leaves out unless asked: moving between folders.
		allowed(t, "move to another folder", os.Rename(filepath.Join(share, "a", "renamed.txt"), filepath.Join(share, "b", "moved.txt")))
		allowed(t, "move a folder", os.Rename(filepath.Join(share, "a", "sub"), filepath.Join(share, "b", "sub")))
		allowed(t, "remove", os.Remove(filepath.Join(share, "b", "moved.txt")))
		allowed(t, "write in the data folder", os.WriteFile(filepath.Join(root, "data", "potato.db"), []byte("x"), 0o600))
		_, err = os.ReadFile(filepath.Join(root, "ro", "zone"))
		allowed(t, "read in a read-only folder", err)
		_, err = os.ReadFile(filepath.Join(root, "etc", "hosts"))
		allowed(t, "read a read-only file", err)
	})
}

// Nothing else can be read, written or moved into.
func TestEverythingElseIsRefused(t *testing.T) {
	lltest.RequireABI(t, MinABI)
	lltest.RunInSubprocess(t, func() {
		root := layout(t)
		confine(t, root)

		_, err := os.ReadFile(filepath.Join(root, "other", "secret"))
		refused(t, "read outside", err)
		_, err = os.ReadDir(filepath.Join(root, "other"))
		refused(t, "list outside", err)
		refused(t, "write outside", os.WriteFile(filepath.Join(root, "other", "new"), []byte("x"), 0o644))
		refused(t, "write in a read-only folder", os.WriteFile(filepath.Join(root, "ro", "zone"), []byte("x"), 0o644))
		refused(t, "write a read-only file", os.WriteFile(filepath.Join(root, "etc", "hosts"), []byte("x"), 0o644))
		// Allowing one file does not open the folder it is in.
		_, err = os.ReadFile(filepath.Join(root, "etc", "passwd"))
		refused(t, "read next to a read-only file", err)
		refused(t, "move out of the share", os.Rename(filepath.Join(root, "share", "a", "file.txt"), filepath.Join(root, "other", "stolen")))
		// A link inside a share that points outside leads nowhere either.
		allowed(t, "make a link", os.Symlink(filepath.Join(root, "other", "secret"), filepath.Join(root, "share", "a", "link")))
		_, err = os.ReadFile(filepath.Join(root, "share", "a", "link"))
		refused(t, "read through a link", err)
		// System files the server has no reason to read.
		for _, p := range []string{"/etc/shadow", "/etc/passwd", "/proc/1/environ", "/root"} {
			_, err := os.ReadFile(p)
			if err == nil {
				t.Errorf("read %s", p)
			}
		}
	})
}

// A path that is not a folder is refused before anything is applied.
func TestAFileIsNotAFolder(t *testing.T) {
	lltest.RequireABI(t, MinABI)
	lltest.RunInSubprocess(t, func() {
		root := layout(t)
		if _, err := Confine(Paths{ReadWrite: []string{filepath.Join(root, "ro", "zone")}}); err == nil {
			t.Fatal("a file was accepted as a read-write folder")
		}
		// Nothing was applied: outside is still readable.
		if _, err := os.ReadFile(filepath.Join(root, "other", "secret")); err != nil {
			t.Fatalf("a refused Confine still confined the process: %v", err)
		}
	})
}
