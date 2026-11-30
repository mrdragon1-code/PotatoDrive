// Package spacescan measures how many bytes and files each share holds and
// keeps a daily record, which feeds the storage map on the overview.
package spacescan

import (
	"context"
	"io/fs"
	"log/slog"
	"path"
	"time"

	"potatodrive/internal/store"
	"potatodrive/internal/userfs"
	"potatodrive/internal/vfs"
)

// Measure walks the folder root and adds up the size of what users can see in
// it. Links are not followed and temporary upload files are not counted, the
// same rules the file API applies. It stops early with ctx.Err() if ctx ends,
// and fails if the top folder cannot be read, so a disk that went away is not
// recorded as an empty share.
func Measure(ctx context.Context, root string) (bytes, files int64, err error) {
	fsys, err := vfs.Open(root)
	if err != nil {
		return 0, 0, err
	}
	defer fsys.Close()
	return measure(ctx, fsys)
}

// dirReader is what measure needs of a folder tree.
type dirReader interface {
	ReadDir(name string) ([]fs.DirEntry, error)
}

func measure(ctx context.Context, fsys dirReader) (bytes, files int64, err error) {
	dirs := []string{"."}
	for len(dirs) > 0 {
		if err := ctx.Err(); err != nil {
			return 0, 0, err
		}
		dir := dirs[len(dirs)-1]
		dirs = dirs[:len(dirs)-1]
		entries, err := fsys.ReadDir(dir)
		if err != nil {
			if dir == "." {
				return 0, 0, err
			}
			// A folder that vanished or cannot be read counts as empty; it
			// must not stop the measurement of the rest.
			continue
		}
		for _, e := range userfs.Visible(entries) {
			if e.IsDir() {
				dirs = append(dirs, path.Join(dir, e.Name()))
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			bytes += info.Size()
			files++
		}
	}
	return bytes, files, nil
}

// Scanner measures every share now and then.
type Scanner struct {
	st    *store.Store
	log   *slog.Logger
	every time.Duration
	kick  chan struct{}
	clock func() time.Time
}

// New returns a Scanner that measures all shares every interval, and sooner
// when Kick is called.
func New(st *store.Store, every time.Duration, log *slog.Logger) *Scanner {
	return &Scanner{st: st, log: log, every: every, kick: make(chan struct{}, 1), clock: time.Now}
}

// Kick asks for a scan soon. Many calls in a row make one scan.
func (s *Scanner) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Run scans once at start and then on the interval or when kicked, until ctx
// ends.
func (s *Scanner) Run(ctx context.Context) {
	t := time.NewTicker(s.every)
	defer t.Stop()
	for {
		s.ScanAll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}

// ScanAll measures each share one after the other and records the result.
func (s *Scanner) ScanAll(ctx context.Context) {
	shares, err := s.st.ListShares(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("could not list shares to measure", "err", err)
		}
		return
	}
	for _, sh := range shares {
		bytes, files, err := Measure(ctx, sh.Root)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.log.Warn("could not measure share", "share", sh.Name, "err", err)
			continue
		}
		if err := s.st.RecordSpace(ctx, s.clock(), sh.ID, bytes, files); err != nil && ctx.Err() == nil {
			s.log.Warn("could not record share size", "share", sh.Name, "err", err)
		}
	}
}
