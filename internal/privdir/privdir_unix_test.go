//go:build !windows

package privdir

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestRestrictMakesTheFolderAndWhatIsInItPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	sub := filepath.Join(dir, "tls")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	files := []string{filepath.Join(dir, "potato.db"), filepath.Join(sub, "key.pem")}
	for _, f := range files {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := Restrict(dir); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, sub} {
		if got := mode(t, d); got != 0o700 {
			t.Errorf("%s is %o, want 700", d, got)
		}
	}
	for _, f := range files {
		if got := mode(t, f); got != 0o600 {
			t.Errorf("%s is %o, want 600", f, got)
		}
	}
}

func TestRestrictDoesNotFollowALinkOutOfTheFolder(t *testing.T) {
	if runtime.GOOS == "plan9" {
		t.Skip("no links here")
	}
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "data")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(tmp, "outside.txt")
	outsideDir := filepath.Join(tmp, "outside")
	if err := os.WriteFile(outsideFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(dir, "to-file")); err != nil {
		t.Skipf("cannot make links here: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(dir, "to-dir")); err != nil {
		t.Fatal(err)
	}

	if err := Restrict(dir); err != nil {
		t.Fatal(err)
	}
	if got := mode(t, outsideFile); got != 0o644 {
		t.Errorf("a file outside the folder was changed to %o through a link", got)
	}
	if got := mode(t, outsideDir); got != 0o755 {
		t.Errorf("a folder outside was changed to %o through a link", got)
	}
}

func TestRestrictRefusesAFolderThatIsNotThere(t *testing.T) {
	if err := Restrict(filepath.Join(t.TempDir(), "nothing")); err == nil {
		t.Fatal("restricting a missing folder reported success")
	}
}
