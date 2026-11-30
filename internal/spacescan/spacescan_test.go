package spacescan

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"potatodrive/internal/store"
	"potatodrive/internal/userfs"
)

func write(t *testing.T, path string, n int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, n), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMeasureCountsWhatUsersSee(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a.txt"), 100)
	write(t, filepath.Join(root, "sub", "b.txt"), 250)
	write(t, filepath.Join(root, "sub", "deep", "c.txt"), 7)
	write(t, filepath.Join(root, "sub", userfs.TempPrefix+"abc"), 9999) // half an upload
	if err := os.MkdirAll(filepath.Join(root, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}

	bytes, files, err := Measure(context.Background(), root)
	if err != nil || bytes != 357 || files != 3 {
		t.Fatalf("Measure = %d bytes, %d files, %v; want 357, 3, nil", bytes, files, err)
	}
}

func TestMeasureStopsWhenCancelled(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a.txt"), 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Measure(ctx, root); err != context.Canceled {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestMeasureMissingFolder(t *testing.T) {
	if _, _, err := Measure(context.Background(), filepath.Join(t.TempDir(), "gone")); err == nil {
		t.Fatal("a folder that does not exist was measured")
	}
}

func TestScanAllRecordsEachShareAndSurvivesABrokenOne(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "pd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	good := t.TempDir()
	write(t, filepath.Join(good, "x"), 40)
	gone := filepath.Join(t.TempDir(), "gone")
	if err := os.Mkdir(gone, 0o755); err != nil {
		t.Fatal(err)
	}
	a, err := st.CreateShare(ctx, "broken", gone)
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.CreateShare(ctx, "good", good)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(gone)

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	s := New(st, time.Hour, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.clock = func() time.Time { return now }
	s.ScanAll(ctx)

	got, err := st.SpaceBetween(ctx, time.Time{}, now, []int64{a.ID, b.ID})
	if err != nil {
		t.Fatal(err)
	}
	if got[b.ID] != (store.Space{Bytes: 40, Files: 1}) {
		t.Errorf("good share = %v, want 40 bytes in 1 file", got[b.ID])
	}
	if _, ok := got[a.ID]; ok {
		t.Error("a share whose folder is gone was recorded")
	}
}

// failing is a folder tree in which one folder cannot be read.
type failing struct {
	dirReader
	at string
}

func (f failing) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == f.at {
		return nil, errors.New("the disk went away")
	}
	return f.dirReader.ReadDir(name)
}

func TestMeasureFailsWhenTheTopFolderCannotBeRead(t *testing.T) {
	tree := failing{fstest.MapFS{"a.txt": {Data: make([]byte, 100)}}, "."}
	if bytes, files, err := measure(context.Background(), tree); err == nil {
		t.Fatalf("measure = %d bytes, %d files, nil; an unreadable share must not look empty", bytes, files)
	}
}

func TestMeasureSkipsAFolderItCannotReadAndCountsTheRest(t *testing.T) {
	tree := failing{fstest.MapFS{
		"a.txt":   {Data: make([]byte, 100)},
		"sub/b":   {Data: make([]byte, 50)},
		"bad/c":   {Data: make([]byte, 7)},
		"bad/d/e": {Data: make([]byte, 9)},
	}, "bad"}
	bytes, files, err := measure(context.Background(), tree)
	if err != nil || bytes != 150 || files != 2 {
		t.Fatalf("measure = %d bytes, %d files, %v; want 150, 2, nil", bytes, files, err)
	}
}

func TestKickCoalesces(t *testing.T) {
	s := New(nil, time.Hour, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for range 10 {
		s.Kick() // must not block
	}
	if len(s.kick) != 1 {
		t.Fatalf("%d pending scans, want 1", len(s.kick))
	}
}
