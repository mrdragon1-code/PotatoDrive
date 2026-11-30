//go:build windows

package vfs

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A junction needs no privilege to create and, unlike a symlink, is the
// reparse point most often used to point a share at another directory.
func TestJunctionIsRefused(t *testing.T) {
	share, shareDir, _ := newShare(t)
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "loot.txt"), []byte("loot"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(shareDir, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, outsideDir).CombinedOutput(); err != nil {
		t.Skipf("cannot create a junction here: %v: %s", err, out)
	}

	checkLinkedDirRefused(t, share, "junction", outsideDir)
	if _, err := share.Stat("junction"); !errors.Is(err, ErrLink) {
		t.Errorf("Stat(junction) = %v, want ErrLink", err)
	}

	entries, err := share.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == "junction" {
			t.Error("ReadDir lists the junction")
		}
	}
}

// Device names and alternate data streams are rejected by Clean before any
// call reaches the OS; this checks that the whole stack agrees on a real path.
func TestDeviceNamesAndStreamsDoNotTouchTheOS(t *testing.T) {
	share, shareDir, _ := newShare(t)
	if err := os.WriteFile(filepath.Join(shareDir, "a.txt"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"NUL", "con.txt", "COM1", "a.txt:hidden", "a.txt::$DATA", "a.txt."} {
		if _, err := share.Create(name); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("Create(%q) = %v, want ErrInvalidPath", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(shareDir, "a.txt:hidden")); err == nil {
		t.Error("an alternate data stream was created")
	}
}
