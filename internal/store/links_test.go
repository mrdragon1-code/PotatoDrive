package store

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestShareLinks(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	docs := mustShare(t, s, "docs")
	other := mustShare(t, s, "other")
	tok := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

	exp := time.Unix(1_800_000_000, 0).UTC()
	l, err := s.CreateShareLink(ctx, ShareLink{TokenHash: tok(1), ShareID: docs.ID, Path: "reports", Kind: LinkDownload,
		CreatedBy: alice.ID, PasswordHash: "hash", ExpiresAt: exp, MaxDownloads: 2})
	if err != nil || l.ID == 0 {
		t.Fatalf("CreateShareLink = %+v, %v", l, err)
	}
	plain, err := s.CreateShareLink(ctx, ShareLink{TokenHash: tok(2), ShareID: docs.ID, Path: ".", Kind: LinkUpload, CreatedBy: alice.ID,
		MaxUploadBytes: 10, MaxUploadFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []ShareLink{
		{TokenHash: tok(3)[:31], ShareID: docs.ID, Path: ".", Kind: LinkDownload, CreatedBy: alice.ID},
		{TokenHash: tok(3), ShareID: docs.ID, Path: "", Kind: LinkDownload, CreatedBy: alice.ID},
		{TokenHash: tok(3), ShareID: docs.ID, Path: ".", Kind: "edit", CreatedBy: alice.ID},
		{TokenHash: tok(3), ShareID: docs.ID, Path: ".", Kind: LinkDownload, CreatedBy: alice.ID, MaxDownloads: -1},
		{TokenHash: tok(3), ShareID: docs.ID, Path: ".", Kind: LinkUpload, CreatedBy: alice.ID}, // no quota
		{TokenHash: tok(3), ShareID: docs.ID, Path: ".", Kind: LinkUpload, CreatedBy: alice.ID, MaxUploadBytes: 10},
		{TokenHash: tok(3), ShareID: docs.ID, Path: ".", Kind: LinkDownload, CreatedBy: alice.ID, MaxUploadBytes: 10, MaxUploadFiles: 1},
	} {
		if _, err := s.CreateShareLink(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("CreateShareLink(%+v) = %v, want ErrInvalid", bad, err)
		}
	}
	if _, err := s.CreateShareLink(ctx, ShareLink{TokenHash: tok(1), ShareID: docs.ID, Path: ".", Kind: LinkDownload, CreatedBy: alice.ID}); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate token: %v, want ErrExists", err)
	}

	got, err := s.ShareLinkByToken(ctx, tok(1))
	if err != nil || got.Path != "reports" || got.PasswordHash != "hash" || !got.ExpiresAt.Equal(exp) || got.MaxDownloads != 2 {
		t.Fatalf("ShareLinkByToken = %+v, %v", got, err)
	}
	if got, _ := s.ShareLinkByToken(ctx, tok(2)); got.PasswordHash != "" || !got.ExpiresAt.IsZero() || got.MaxDownloads != 0 ||
		got.MaxUploadBytes != 10 || got.MaxUploadFiles != 2 {
		t.Fatalf("the upload link reads back as %+v", got)
	}

	// Upload quota: 10 bytes and 2 files.
	for i, c := range []struct {
		size int64
		want bool
	}{{6, true}, {5, false}, {4, true}, {0, false}} {
		if ok, err := s.ReserveLinkUpload(ctx, plain.ID, c.size); err != nil || ok != c.want {
			t.Errorf("reservation %d of %d bytes = %v, %v; want %v", i, c.size, ok, err, c.want)
		}
	}
	if err := s.ReleaseLinkUpload(ctx, plain.ID, 4); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.ReserveLinkUpload(ctx, plain.ID, 4); !ok {
		t.Error("released room could not be booked again")
	}
	if ok, _ := s.ReserveLinkUpload(ctx, l.ID, 1); ok {
		t.Error("a download link took an upload")
	}
	if _, err := s.ShareLinkByToken(ctx, tok(9)); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown token: %v", err)
	}

	for i, want := range []bool{true, true, false} {
		if ok, err := s.CountLinkDownload(ctx, l.ID); err != nil || ok != want {
			t.Errorf("download %d: %v, %v; want %v", i+1, ok, err, want)
		}
	}

	if list, _ := s.ShareLinksOf(ctx, docs.ID); len(list) != 2 || list[0].ID != plain.ID {
		t.Fatalf("ShareLinksOf = %+v", list)
	}
	if err := s.RevokeShareLink(ctx, other.ID, plain.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoking through another share: %v, want ErrNotFound", err)
	}
	if err := s.RevokeShareLink(ctx, docs.ID, plain.ID); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.CountLinkDownload(ctx, plain.ID); ok {
		t.Error("a revoked link still counts downloads")
	}
	if err := s.RevokeShareLink(ctx, docs.ID, plain.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoking twice: %v, want ErrNotFound", err)
	}
}

func TestLinkDownloadLimitHoldsUnderConcurrency(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	docs := mustShare(t, s, "docs")
	l, _ := s.CreateShareLink(ctx, ShareLink{TokenHash: bytes.Repeat([]byte{7}, 32), ShareID: docs.ID, Path: ".",
		Kind: LinkDownload, CreatedBy: alice.ID, MaxDownloads: 3})
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := s.CountLinkDownload(ctx, l.ID); ok {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if allowed != 3 {
		t.Fatalf("%d downloads allowed, limit is 3", allowed)
	}
}

func TestLinksGoWithTheirShareAndCreator(t *testing.T) {
	s := newStore(t)
	alice := mustUser(t, s, "alice")
	docs := mustShare(t, s, "docs")
	s.CreateShareLink(ctx, ShareLink{TokenHash: bytes.Repeat([]byte{1}, 32), ShareID: docs.ID, Path: ".", Kind: LinkDownload, CreatedBy: alice.ID})
	s.DeleteUser(ctx, alice.ID)
	if _, err := s.ShareLinkByToken(ctx, bytes.Repeat([]byte{1}, 32)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a link outlived its creator: %v", err)
	}
}
