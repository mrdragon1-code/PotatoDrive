//go:build unix

package vfs

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A named pipe in a share must be invisible and must never block a request.
func TestNamedPipesAreHiddenAndNeverBlock(t *testing.T) {
	share, shareDir, _ := newShare(t)
	if err := syscall.Mkfifo(filepath.Join(shareDir, "pipe"), 0o644); err != nil {
		t.Skipf("cannot create a named pipe here: %v", err)
	}
	if err := os.WriteFile(filepath.Join(shareDir, "plain.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	entries, err := share.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "plain.txt" {
		t.Fatalf("ReadDir lists a named pipe: %v", entries)
	}

	done := make(chan error, 1)
	go func() {
		f, err := share.Open("pipe")
		if err == nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("Open(pipe) = %v, want ErrNotRegular", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Open(pipe) blocked")
	}
}
