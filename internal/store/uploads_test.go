package store

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestUploadsIdleUsesLastActivity(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	docs := mustShare(t, s, "docs")
	u, err := s.CreateUpload(ctx, Upload{ID: "u1", UserID: alice.ID, ShareID: docs.ID, Target: "a", Tmp: ".pdupload-1", Size: 10})
	if err != nil {
		t.Fatal(err)
	}
	// Begun two days ago...
	old := time.Now().Add(-48 * time.Hour).Unix()
	if _, err := s.db.Exec(`UPDATE uploads SET created_at = ?, updated_at = ? WHERE id = ?`, old, old, u.ID); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	if idle, _ := s.UploadsIdleSince(ctx, cutoff); len(idle) != 1 {
		t.Fatalf("an upload idle for two days is not listed: %v", idle)
	}
	// ...but a piece arrives now: it is active again.
	if err := s.SetUploadReceived(ctx, u.ID, 0, 3); err != nil {
		t.Fatal(err)
	}
	if idle, _ := s.UploadsIdleSince(ctx, cutoff); len(idle) != 0 {
		t.Fatalf("an upload that just received a piece is listed as idle: %v", idle)
	}
	// A stale writer cannot rewind it.
	if err := s.SetUploadReceived(ctx, u.ID, 0, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rewind from a stale offset: %v, want ErrNotFound", err)
	}
	if err := s.SetUploadReceived(ctx, u.ID, 3, 11); !errors.Is(err, ErrNotFound) {
		t.Fatalf("past the declared size: %v, want ErrNotFound", err)
	}
}

func TestActiveUploadLimit(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	bob := mustUser(t, s, "bob")
	docs := mustShare(t, s, "docs")
	mk := func(user int64, i int) error {
		_, err := s.CreateUpload(ctx, Upload{ID: fmt.Sprintf("%d-%d", user, i), UserID: user, ShareID: docs.ID,
			Target: "t", Tmp: "x", Size: 1})
		return err
	}
	for i := 0; i < MaxActiveUploads; i++ {
		if err := mk(alice.ID, i); err != nil {
			t.Fatal(err)
		}
	}
	if err := mk(alice.ID, 99); !errors.Is(err, ErrLimit) {
		t.Fatalf("one upload past the limit: %v, want ErrLimit", err)
	}
	if err := mk(bob.ID, 0); err != nil {
		t.Fatalf("another user is held back: %v", err)
	}
	if ups, _ := s.UploadsOfUser(ctx, alice.ID); len(ups) != MaxActiveUploads {
		t.Fatalf("UploadsOfUser = %d", len(ups))
	}
	if ups, _ := s.UploadsInShare(ctx, docs.ID); len(ups) != MaxActiveUploads+1 {
		t.Fatalf("UploadsInShare = %d", len(ups))
	}
}
