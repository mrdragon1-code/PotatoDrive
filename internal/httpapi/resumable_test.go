package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"potatodrive/internal/acl"
	"potatodrive/internal/store"
)

func (c *client) chunk(id string, offset int64, data string) (*http.Response, []byte) {
	c.e.t.Helper()
	return c.do("PATCH", "/api/uploads/"+id, strings.NewReader(data), map[string]string{"Upload-Offset": fmt.Sprint(offset)})
}

func startUpload(t *testing.T, c *client, path string, size int64) uploadJSON {
	t.Helper()
	var u uploadJSON
	c.json("POST", "/api/shares/docs/uploads", map[string]any{"path": path, "size": size}, 201, &u)
	return u
}

func TestResumableUploadInPieces(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.client().login("alice")
	u := startUpload(t, alice, "big.bin", 15)

	resp, body := alice.chunk(u.ID, 0, "hello")
	expect(t, resp, body, 204, "")
	if resp.Header.Get("Upload-Offset") != "5" {
		t.Fatalf("offset after first piece = %q", resp.Header.Get("Upload-Offset"))
	}
	// A client that lost track sends the wrong offset and is told the right one.
	resp, body = alice.chunk(u.ID, 0, "hello")
	expect(t, resp, body, 409, "offset_mismatch")
	if resp.Header.Get("Upload-Offset") != "5" {
		t.Fatalf("mismatch reports offset %q", resp.Header.Get("Upload-Offset"))
	}
	var st uploadJSON
	alice.json("GET", "/api/uploads/"+u.ID, nil, 200, &st)
	if st.Offset != 5 || st.Size != 15 {
		t.Fatalf("status = %+v", st)
	}
	// Not in place until complete.
	if _, err := os.Stat(filepath.Join(e.shareDir, "big.bin")); err == nil {
		t.Fatal("the file appeared before the upload finished")
	}
	resp, body = alice.chunk(u.ID, 5, " worl")
	expect(t, resp, body, 204, "")
	resp, body = alice.chunk(u.ID, 10, "d!!!!") // exactly the rest
	expect(t, resp, body, 201, "")
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "big.bin")); string(b) != "hello world!!!!" {
		t.Fatalf("assembled file = %q", b)
	}
	resp, body = alice.do("GET", "/api/uploads/"+u.ID, nil, nil)
	expect(t, resp, body, 404, "upload_not_found")
	entries, _ := os.ReadDir(e.shareDir)
	if len(entries) != 1 {
		t.Fatalf("leftovers in the share: %d entries", len(entries))
	}
}

func TestResumableUploadRules(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MaxUploadBytes = 100 })
	alice := e.client().login("alice")
	os.WriteFile(filepath.Join(e.shareDir, "taken.txt"), []byte("old"), 0o644)

	resp, body := alice.do("POST", "/api/shares/docs/uploads", map[string]any{"path": "huge", "size": 101}, nil)
	expect(t, resp, body, 413, "file_too_large")
	resp, body = alice.do("POST", "/api/shares/docs/uploads", map[string]any{"path": "taken.txt", "size": 3}, nil)
	expect(t, resp, body, 409, "exists")
	resp, body = alice.do("POST", "/api/shares/docs/uploads", map[string]any{"path": "../escape", "size": 3}, nil)
	expect(t, resp, body, 400, "invalid_name")
	resp, body = e.client().login("bob").do("POST", "/api/shares/docs/uploads", map[string]any{"path": "b", "size": 1}, nil)
	expect(t, resp, body, 403, "read_only")

	// A piece may not go past the declared size.
	u := startUpload(t, alice, "five.txt", 5)
	resp, body = alice.chunk(u.ID, 0, "123456789")
	expect(t, resp, body, 413, "piece_too_large")
	var st uploadJSON
	alice.json("GET", "/api/uploads/"+u.ID, nil, 200, &st)
	if st.Offset != 5 {
		t.Fatalf("offset after an oversized piece = %d", st.Offset)
	}
	resp, body = alice.chunk(u.ID, 5, "")
	expect(t, resp, body, 201, "")
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "five.txt")); string(b) != "12345" {
		t.Fatalf("file = %q", b)
	}

	// Overwriting replaces the old file only at the end.
	var ow uploadJSON
	alice.json("POST", "/api/shares/docs/uploads", map[string]any{"path": "taken.txt", "size": 3, "overwrite": true}, 201, &ow)
	alice.chunk(ow.ID, 0, "ne")
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "taken.txt")); string(b) != "old" {
		t.Fatal("the old file changed before the upload finished")
	}
	resp, body = alice.chunk(ow.ID, 2, "w")
	expect(t, resp, body, 201, "")
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "taken.txt")); string(b) != "new" {
		t.Fatalf("overwritten file = %q", b)
	}

	resp, body = alice.do("PATCH", "/api/uploads/"+u.ID, strings.NewReader("x"), nil)
	expect(t, resp, body, 400, "bad_offset")
}

func TestResumableUploadBelongsToItsOwner(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.client().login("alice")
	u := startUpload(t, alice, "mine.txt", 4)
	// carol can write in the same share, so only ownership stops her.
	ctx := context.Background()
	docs, _ := e.st.ShareByName(ctx, "docs")
	carolUser, _ := e.st.UserByName(ctx, "carol")
	e.st.SetACL(ctx, docs.ID, store.Principal{UserID: carolUser.ID}, acl.Write, false)
	for _, other := range []*client{e.client().login("carol"), e.client().login("root")} {
		for _, try := range []func() (*http.Response, []byte){
			func() (*http.Response, []byte) { return other.chunk(u.ID, 0, "evil") },
			func() (*http.Response, []byte) { return other.do("GET", "/api/uploads/"+u.ID, nil, nil) },
			func() (*http.Response, []byte) { return other.do("DELETE", "/api/uploads/"+u.ID, nil, nil) },
		} {
			resp, body := try()
			expect(t, resp, body, 404, "upload_not_found")
		}
	}

	// Losing write access stops the upload.
	aliceUser, _ := e.st.UserByName(ctx, "alice")
	e.st.RemoveACL(ctx, docs.ID, store.Principal{UserID: aliceUser.ID})
	resp, body := alice.chunk(u.ID, 0, "data")
	expect(t, resp, body, 404, "upload_not_found")
}

func TestCancelAndSweepUploads(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.client().login("alice")
	u := startUpload(t, alice, "c.txt", 10)
	alice.chunk(u.ID, 0, "abc")
	alice.json("DELETE", "/api/uploads/"+u.ID, nil, 204, nil)
	if entries, _ := os.ReadDir(e.shareDir); len(entries) != 0 {
		t.Fatalf("cancel left %d entries", len(entries))
	}

	old := startUpload(t, alice, "old.txt", 10)
	fresh := startUpload(t, alice, "fresh.txt", 10)
	if err := e.api.SweepUploads(context.Background(), time.Now().Add(staleUploadAfter+time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{old.ID, fresh.ID} {
		resp, body := alice.do("GET", "/api/uploads/"+id, nil, nil)
		expect(t, resp, body, 404, "upload_not_found")
	}
	if entries, _ := os.ReadDir(e.shareDir); len(entries) != 0 {
		t.Fatalf("sweep left %d temporary files", len(entries))
	}
}

// While one piece is being written, another for the same upload is refused
// instead of writing into the same bytes.
func TestPieceWhileBusyIsRefused(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.client().login("alice")
	u := startUpload(t, alice, "busy.bin", 4)
	if !e.api.uploads.take(u.ID) {
		t.Fatal("setup: could not hold the upload")
	}
	resp, body := alice.chunk(u.ID, 0, "abcd")
	expect(t, resp, body, 409, "upload_busy")
	resp, body = alice.do("DELETE", "/api/uploads/"+u.ID, nil, nil)
	expect(t, resp, body, 409, "upload_busy")
	e.api.uploads.release(u.ID)
	resp, body = alice.chunk(u.ID, 0, "abcd")
	expect(t, resp, body, 201, "")
}

// Two pieces sent at once for the same upload must not both be written.
func TestConcurrentPiecesAreRefused(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.client().login("alice")
	u := startUpload(t, alice, "race.bin", 4)
	var wg sync.WaitGroup
	results := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, _ := alice.chunk(u.ID, 0, "abcd")
			results <- resp.StatusCode
		}()
	}
	wg.Wait()
	close(results)
	done := 0
	for code := range results {
		switch code {
		case 201:
			done++
		case 409, 404:
		default:
			t.Errorf("unexpected status %d", code)
		}
	}
	if done != 1 {
		t.Fatalf("%d pieces completed the upload, want exactly 1", done)
	}
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "race.bin")); string(b) != "abcd" {
		t.Fatalf("file = %q", b)
	}
}

func TestActiveUploadsPerUserAreCapped(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.client().login("alice")
	for i := 0; i < store.MaxActiveUploads; i++ {
		startUpload(t, alice, fmt.Sprintf("f%d.bin", i), 10)
	}
	resp, body := alice.do("POST", "/api/shares/docs/uploads", map[string]any{"path": "one-more.bin", "size": 10}, nil)
	expect(t, resp, body, 429, "too_many_uploads")
	entries, _ := os.ReadDir(e.shareDir)
	if len(entries) != store.MaxActiveUploads {
		t.Fatalf("%d temporary files, want %d (the refused one must leave none)", len(entries), store.MaxActiveUploads)
	}
}

func TestDeletingUserOrShareRemovesTheirUploads(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.client().login("alice")
	root := e.client().login("root")
	startUpload(t, alice, "pending.bin", 10)

	aliceUser, _ := e.st.UserByName(context.Background(), "alice")
	root.json("DELETE", fmt.Sprintf("/api/admin/users/%d", aliceUser.ID), nil, 204, nil)
	if entries, _ := os.ReadDir(e.shareDir); len(entries) != 0 {
		t.Fatalf("deleting the user left %d temporary files", len(entries))
	}

	bob := e.client().login("bob")
	docs, _ := e.st.ShareByName(context.Background(), "docs")
	bobUser, _ := e.st.UserByName(context.Background(), "bob")
	e.st.SetACL(context.Background(), docs.ID, store.Principal{UserID: bobUser.ID}, acl.Write, false)
	startUpload(t, bob, "pending2.bin", 10)
	root.json("DELETE", fmt.Sprintf("/api/admin/shares/%d", docs.ID), nil, 204, nil)
	if entries, _ := os.ReadDir(e.shareDir); len(entries) != 0 {
		t.Fatalf("deleting the share left %d temporary files", len(entries))
	}
}

// A delete that is refused, here of the only administrator, must not cost
// that user's uploads in progress.
func TestRefusedDeleteKeepsUploads(t *testing.T) {
	e := newEnv(t, nil)
	ctx := context.Background()
	docs, _ := e.st.ShareByName(ctx, "docs")
	rootUser, _ := e.st.UserByName(ctx, "root")
	e.st.SetACL(ctx, docs.ID, store.Principal{UserID: rootUser.ID}, acl.Write, false)
	root := e.client().login("root")
	u := startUpload(t, root, "keep.bin", 4)

	resp, body := root.do("DELETE", fmt.Sprintf("/api/admin/users/%d", rootUser.ID), nil, nil)
	expect(t, resp, body, 409, "last_admin")
	resp, body = root.chunk(u.ID, 0, "data")
	expect(t, resp, body, 201, "")
}

func TestExpiredGrantsAreSwept(t *testing.T) {
	var g linkGrants
	now := time.Unix(1_700_000_000, 0)
	old, _ := g.add(1, now)
	fresh, _ := g.add(2, now.Add(grantTTL/2))
	g.sweep(now.Add(grantTTL))
	if _, ok := g.m[old]; ok {
		t.Error("an expired grant survived the sweep")
	}
	if !g.valid(fresh, 2, now.Add(grantTTL)) {
		t.Error("a live grant was swept")
	}
}
