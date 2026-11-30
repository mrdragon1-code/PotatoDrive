package store

import (
	"errors"
	"testing"
	"time"
)

func TestSpaceHistory(t *testing.T) {
	s := newStore(t)
	docs := mustShare(t, s, "docs")
	photos := mustShare(t, s, "photos")
	day := func(n int) time.Time { return time.Date(2026, 11, n, 15, 30, 0, 0, time.UTC) }

	for _, r := range []struct {
		d, id, bytes int64
	}{{1, docs.ID, 100}, {8, docs.ID, 160}, {8, photos.ID, 900}} {
		if err := s.RecordSpace(ctx, day(int(r.d)), r.id, r.bytes, 3); err != nil {
			t.Fatal(err)
		}
	}
	// A second measurement the same day replaces the first.
	if err := s.RecordSpace(ctx, day(8).Add(2*time.Hour), docs.ID, 170, 4); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSpace(ctx, day(9), docs.ID, -1, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("negative size: %v, want ErrInvalid", err)
	}

	got, err := s.SpaceAtOrBefore(ctx, day(8), []int64{docs.ID, photos.ID})
	if err != nil || got[docs.ID] != (Space{170, 4}) || got[photos.ID] != (Space{900, 3}) {
		t.Fatalf("on day 8: %v, %v", got, err)
	}
	// Between measurements, the latest one before the day counts.
	got, _ = s.SpaceAtOrBefore(ctx, day(5), []int64{docs.ID, photos.ID})
	if got[docs.ID] != (Space{100, 3}) {
		t.Errorf("day 5 docs = %v, want 100 bytes in 3 files (day 1)", got[docs.ID])
	}
	if _, ok := got[photos.ID]; ok {
		t.Error("a share with no history before the day was reported")
	}
	if got, _ := s.SpaceAtOrBefore(ctx, day(30), nil); len(got) != 0 {
		t.Errorf("no shares asked: %v", got)
	}
	s.DeleteShare(ctx, docs.ID)
	if got, _ := s.SpaceAtOrBefore(ctx, day(30), []int64{docs.ID}); len(got) != 0 {
		t.Error("history outlived its share")
	}
}

func TestCountsForTheOverview(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	bob := mustUser(t, s, "bob")
	carol := mustUser(t, s, "carol")
	now := time.Now()
	s.CreateSession(ctx, hash32(1), alice.ID, now, now.Add(time.Hour))
	s.CreateSession(ctx, hash32(4), alice.ID, now, now.Add(time.Hour)) // second device
	s.CreateSession(ctx, hash32(2), bob.ID, now, now.Add(time.Hour))
	s.CreateSession(ctx, hash32(3), carol.ID, now.Add(-2*time.Hour), now.Add(-time.Hour)) // expired, her only one
	if n, err := s.CountSignedIn(ctx, now); err != nil || n != 2 {
		t.Fatalf("CountSignedIn = %d, %v; want 2 people", n, err)
	}
	s.SetUserDisabled(ctx, bob.ID, true)
	if n, _ := s.CountSignedIn(ctx, now); n != 1 {
		t.Fatalf("CountSignedIn with bob disabled = %d, want 1", n)
	}

	old := mustShare(t, s, "old")
	fresh := mustShare(t, s, "fresh")
	s.db.Exec(`UPDATE shares SET created_at = ? WHERE id = ?`, now.AddDate(0, 0, -90).Unix(), old.ID)
	if n, err := s.CountSharesCreatedSince(ctx, now.AddDate(0, 0, -30), []int64{old.ID, fresh.ID}); err != nil || n != 1 {
		t.Fatalf("CountSharesCreatedSince = %d, %v; want 1", n, err)
	}
	if n, _ := s.CountSharesCreatedSince(ctx, now.AddDate(0, 0, -30), nil); n != 0 {
		t.Errorf("no shares asked: %d", n)
	}

	for _, who := range []int64{alice.ID, bob.ID, alice.ID} {
		name := "alice"
		if who == bob.ID {
			name = "bob"
		}
		s.AppendAudit(ctx, AuditRow{At: now, ActorID: who, Actor: name, Action: "login", Outcome: "ok"}, func([]byte) []byte { return make([]byte, 32) })
	}
	rows, err := s.RecentAuditOf(ctx, alice.ID, 10)
	if err != nil || len(rows) != 2 || rows[0].ID < rows[1].ID {
		t.Fatalf("RecentAuditOf = %+v, %v; want alice's two records, newest first", rows, err)
	}
	for _, r := range rows {
		if r.Actor != "alice" {
			t.Errorf("another user's record: %+v", r)
		}
	}
}
