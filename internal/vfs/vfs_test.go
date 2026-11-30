package vfs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// newShare creates <tmp>/share, opened as a vfs, next to <tmp>/secret.txt,
// a file the share must never reveal.
func newShare(t *testing.T) (share *FS, shareDir, outside string) {
	t.Helper()
	tmp := t.TempDir()
	shareDir = filepath.Join(tmp, "share")
	if err := os.Mkdir(shareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outside = filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(outside, []byte("top secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	share, err := Open(shareDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { share.Close() })
	return share, shareDir, outside
}

func mustRead(t *testing.T, f *FS, name string) string {
	t.Helper()
	file, err := f.Open(name)
	if err != nil {
		t.Fatalf("Open(%q): %v", name, err)
	}
	defer file.Close()
	b, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTraversalNeverReachesOutside(t *testing.T) {
	share, shareDir, outside := newShare(t)
	attempts := []string{
		"../secret.txt",
		"a/../../secret.txt",
		"/../secret.txt",
		`..\secret.txt`,
		"./../secret.txt",
	}
	for _, name := range attempts {
		if file, err := share.Open(name); err == nil {
			b, _ := io.ReadAll(file)
			file.Close()
			t.Errorf("Open(%q) succeeded and read %q", name, b)
		}
		if _, err := share.Stat(name); err == nil {
			t.Errorf("Stat(%q) succeeded", name)
		}
		if err := share.Remove(name); err == nil {
			t.Errorf("Remove(%q) succeeded", name)
		}
		if err := share.Rename(name, "stolen.txt"); err == nil {
			t.Errorf("Rename(%q, ...) succeeded", name)
		}
		if _, err := share.Create(name); err == nil {
			t.Errorf("Create(%q) succeeded", name)
		}
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "top secret" {
		t.Fatalf("file outside the share was changed: %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(shareDir, "stolen.txt")); err == nil {
		t.Fatal("a rename moved something into the share")
	}
}

// An absolute path from a client must be read as a name below the share root,
// never as a location on disk. A decoy at the same relative position proves
// which file was reached.
func TestAbsolutePathIsTreatedAsRelative(t *testing.T) {
	share, shareDir, outside := newShare(t)

	rel := strings.TrimPrefix(filepath.ToSlash(outside), "/")
	if strings.Contains(rel, ":") {
		// Windows drive letter: refused by Clean, nothing to compare.
		if _, err := share.Open(outside); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("Open(%q) = %v, want ErrInvalidPath", outside, err)
		}
		return
	}
	decoy := filepath.Join(shareDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(decoy), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(decoy, []byte("decoy"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := mustRead(t, share, outside); got != "decoy" {
		t.Fatalf("Open(%q) read %q, want the decoy inside the share", outside, got)
	}
	w, err := share.Create(outside)
	if err != nil {
		t.Fatal(err)
	}
	w.WriteString("overwritten")
	w.Close()
	if b, err := os.ReadFile(outside); err != nil || string(b) != "top secret" {
		t.Fatalf("file outside the share was changed: %q, %v", b, err)
	}
}

func TestReadWriteRoundTrip(t *testing.T) {
	share, _, _ := newShare(t)

	if err := share.MkdirAll("docs/2026", 0o755); err != nil {
		t.Fatal(err)
	}
	w, err := share.Create("docs/2026/report.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("hello"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if got := mustRead(t, share, "/docs/2026/report.txt"); got != "hello" {
		t.Fatalf("read %q, want hello", got)
	}

	fi, err := share.Stat("docs/2026/report.txt")
	if err != nil || fi.Size() != 5 || !fi.Mode().IsRegular() {
		t.Fatalf("Stat = %v, %v", fi, err)
	}

	if err := share.Rename("docs/2026/report.txt", "docs/final.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := share.Stat("docs/2026/report.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("old name still exists: %v", err)
	}
	if got := mustRead(t, share, "docs/final.txt"); got != "hello" {
		t.Fatalf("renamed file reads %q", got)
	}

	if err := share.Remove("docs/final.txt"); err != nil {
		t.Fatal(err)
	}
	if err := share.RemoveAll("docs"); err != nil {
		t.Fatal(err)
	}
	if _, err := share.Stat("docs"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("docs still exists: %v", err)
	}
}

func TestReadDirIsSortedAndFiltered(t *testing.T) {
	share, shareDir, _ := newShare(t)
	for _, n := range []string{"b.txt", "a.txt", "c"} {
		p := filepath.Join(shareDir, n)
		if n == "c" {
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Valid on Linux but refused by the vfs, so it must not be listed.
	// Windows strips the dot when the file is created, so skip it there.
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(filepath.Join(shareDir, "trailing."), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	entries, err := share.ReadDir("/")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	want := []string{"a.txt", "b.txt", "c"}
	if len(got) != len(want) {
		t.Fatalf("ReadDir = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ReadDir = %v, want %v", got, want)
		}
	}
}

func TestSymlinksAreRefused(t *testing.T) {
	share, shareDir, outside := newShare(t)
	if err := os.WriteFile(filepath.Join(shareDir, "real.txt"), []byte("inside"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(shareDir, "to-outside")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if err := os.Symlink("real.txt", filepath.Join(shareDir, "to-inside")); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"to-outside", "to-inside"} {
		if _, err := share.Open(name); !errors.Is(err, ErrLink) {
			t.Errorf("Open(%q) error = %v, want ErrLink", name, err)
		}
		if _, err := share.Stat(name); !errors.Is(err, ErrLink) {
			t.Errorf("Stat(%q) error = %v, want ErrLink", name, err)
		}
	}

	entries, err := share.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "real.txt" {
		t.Fatalf("ReadDir lists links: %v", entries)
	}
}

func TestSymlinkedDirectoryIsRefused(t *testing.T) {
	share, shareDir, _ := newShare(t)
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "loot.txt"), []byte("loot"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(shareDir, "escape")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if _, err := share.Open("escape/loot.txt"); err == nil {
		t.Fatal("read a file through a symlinked directory")
	}
	checkLinkedDirRefused(t, share, "escape", outsideDir)
}

// checkLinkedDirRefused runs every operation through link, a directory link
// inside the share that points at target, and checks that each one is refused
// with ErrLink and that target is left as it was: one file, loot.txt.
func checkLinkedDirRefused(t *testing.T, share *FS, link, target string) {
	t.Helper()
	inside, err := share.Create("inside.txt")
	if err != nil {
		t.Fatal(err)
	}
	inside.Close()

	closeIf := func(f *os.File) {
		if f != nil {
			f.Close()
		}
	}
	ops := map[string]func() error{
		"Open": func() error {
			f, err := share.Open(link + "/loot.txt")
			closeIf(f)
			return err
		},
		"Stat":    func() error { _, err := share.Stat(link + "/loot.txt"); return err },
		"ReadDir": func() error { _, err := share.ReadDir(link); return err },
		"Create": func() error {
			f, err := share.Create(link + "/new.txt")
			closeIf(f)
			return err
		},
		"Mkdir":      func() error { return share.Mkdir(link+"/sub", 0o755) },
		"MkdirAll":   func() error { return share.MkdirAll(link+"/a/b", 0o755) },
		"Remove":     func() error { return share.Remove(link + "/loot.txt") },
		"RemoveAll":  func() error { return share.RemoveAll(link + "/loot.txt") },
		"RenameOut":  func() error { return share.Rename(link+"/loot.txt", "moved.txt") },
		"RenameInto": func() error { return share.Rename("inside.txt", link+"/inside.txt") },
	}
	for name, op := range ops {
		if err := op(); !errors.Is(err, ErrLink) {
			t.Errorf("%s through %s = %v, want ErrLink", name, link, err)
		}
	}

	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "loot.txt" {
		t.Fatalf("the linked directory changed: %v", entries)
	}
	if b, err := os.ReadFile(filepath.Join(target, "loot.txt")); err != nil || string(b) != "loot" {
		t.Fatalf("loot.txt = %q, %v", b, err)
	}
	if _, err := share.Stat("moved.txt"); err == nil {
		t.Error("loot.txt was moved into the share")
	}
}

func TestRootIsProtected(t *testing.T) {
	share, _, _ := newShare(t)
	for _, name := range []string{"", ".", "/"} {
		if err := share.Remove(name); !errors.Is(err, ErrRoot) {
			t.Errorf("Remove(%q) = %v, want ErrRoot", name, err)
		}
		if err := share.RemoveAll(name); !errors.Is(err, ErrRoot) {
			t.Errorf("RemoveAll(%q) = %v, want ErrRoot", name, err)
		}
	}
	if err := share.Remove("a/.."); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("Remove(a/..) = %v, want ErrInvalidPath", err)
	}
	if err := share.Rename("/", "x"); !errors.Is(err, ErrRoot) {
		t.Errorf("Rename of the root: %v, want ErrRoot", err)
	}
	f, err := share.Create("x")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := share.Rename("x", "/"); !errors.Is(err, ErrRoot) {
		t.Errorf("Rename onto the root: %v, want ErrRoot", err)
	}
}

func TestRenameDoesNotReplace(t *testing.T) {
	share, _, _ := newShare(t)
	for name, content := range map[string]string{"a.txt": "a", "b.txt": "b"} {
		w, err := share.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.WriteString(content)
		w.Close()
	}
	if err := share.Mkdir("dir", 0o755); err != nil {
		t.Fatal(err)
	}

	for _, dst := range []string{"b.txt", "dir"} {
		if err := share.Rename("a.txt", dst); !errors.Is(err, fs.ErrExist) {
			t.Errorf("Rename onto %q = %v, want ErrExist", dst, err)
		}
	}
	if got := mustRead(t, share, "a.txt"); got != "a" {
		t.Errorf("a.txt = %q after refused renames", got)
	}
	if got := mustRead(t, share, "b.txt"); got != "b" {
		t.Errorf("b.txt = %q after refused renames", got)
	}
	if err := share.Rename("missing", "c.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Rename of a missing file = %v, want ErrNotExist", err)
	}
}

func TestRenameDirectoryIntoItselfFails(t *testing.T) {
	share, _, _ := newShare(t)
	if err := share.Mkdir("d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := share.Rename("d", "d/sub"); err == nil {
		t.Fatal("moved a directory into itself")
	}
	if fi, err := share.Stat("d"); err != nil || !fi.IsDir() {
		t.Fatalf("d after the refused rename: %v, %v", fi, err)
	}
}

func TestDirectoriesAreNotOpenableAsFiles(t *testing.T) {
	share, _, _ := newShare(t)
	if err := share.Mkdir("d", 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := share.Open("d"); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("Open of a directory: %v, want ErrNotRegular", err)
	}
	if _, err := share.ReadDir("missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ReadDir of a missing directory: %v", err)
	}
}

func TestCreatedFilesAreNotExecutable(t *testing.T) {
	share, shareDir, _ := newShare(t)
	f, err := share.OpenFile("run.sh", os.O_WRONLY|os.O_CREATE, 0o777)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	fi, err := os.Stat(filepath.Join(shareDir, "run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no execute bits and reports them all set.
	if fi.Mode().Perm()&0o111 != 0 && runtime.GOOS != "windows" {
		t.Fatalf("created file mode %v has execute bits", fi.Mode())
	}
}
