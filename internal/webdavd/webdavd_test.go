package webdavd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/webdav"

	"potatodrive/internal/accounts"
	"potatodrive/internal/acl"
	"potatodrive/internal/audit"
	"potatodrive/internal/auth"
	"potatodrive/internal/secretbox"
	"potatodrive/internal/store"
)

const pw = "correct horse battery"

var ctx = context.Background()

type env struct {
	t        *testing.T
	url      string
	st       *store.Store
	shareDir string
	outside  string
	tokens   map[string]string
}

// newEnv serves WebDAV with "docs" (alice writes, bob reads, carol nothing)
// and "other" (alice writes). Each user has an app token.
func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "potato.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	hasher, _ := auth.NewHasher(auth.Params{MemoryKiB: 19 * 1024, Iterations: 2, Parallelism: 1, SaltLen: 16, KeyLen: 32}, 4)
	box, _ := secretbox.New(bytes.Repeat([]byte{1}, secretbox.KeySize))
	cfg := accounts.DefaultConfig
	cfg.Limiter = auth.LimiterConfig{MaxFailures: 3, BaseLockout: time.Minute, MaxLockout: time.Hour, Forget: time.Hour, MaxKeys: 100}
	acc, _ := accounts.New(st, hasher, box, cfg)
	e := &env{t: t, st: st, tokens: map[string]string{},
		shareDir: filepath.Join(dir, "docs"), outside: filepath.Join(dir, "secret.txt")}
	os.Mkdir(e.shareDir, 0o755)
	os.Mkdir(filepath.Join(dir, "other"), 0o755)
	os.WriteFile(e.outside, []byte("top secret"), 0o644)
	os.WriteFile(filepath.Join(e.shareDir, "readme.txt"), []byte("hello"), 0o644)
	docs, _ := st.CreateShare(ctx, "docs", e.shareDir)
	other, _ := st.CreateShare(ctx, "other", filepath.Join(dir, "other"))
	for name, level := range map[string]acl.Level{"alice": acl.Write, "bob": acl.Read, "carol": acl.None} {
		u, _ := acc.CreateUser(ctx, name, pw, false)
		if level != acl.None {
			st.SetACL(ctx, docs.ID, store.Principal{UserID: u.ID}, level, false)
		}
		if name == "alice" {
			st.SetACL(ctx, other.ID, store.Principal{UserID: u.ID}, acl.Write, false)
		}
		tok, _, err := acc.CreateAppToken(ctx, u.ID, pw, "drive")
		if err != nil {
			t.Fatal(err)
		}
		e.tokens[name] = tok
	}
	h := New(acc, st, audit.New(st, []byte("k")), 64, slog.New(slog.NewTextHandler(io.Discard, nil)))
	mux := http.NewServeMux()
	mux.Handle("/dav/", h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	e.url = srv.URL
	return e
}

func (e *env) do(user, method, path string, body string, hdr map[string]string) (*http.Response, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.url+path, strings.NewReader(body))
	if user != "" {
		req.SetBasicAuth(user, e.tokens[user])
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (e *env) status(user, method, path, body string, hdr map[string]string, want int) string {
	e.t.Helper()
	resp, b := e.do(user, method, path, body, hdr)
	if resp.StatusCode != want {
		e.t.Fatalf("%s %s as %s: %d, want %d: %s", method, path, user, resp.StatusCode, want, b)
	}
	return b
}

var depth1 = map[string]string{"Depth": "1"}

func TestSignIn(t *testing.T) {
	e := newEnv(t)
	resp, _ := e.do("", "PROPFIND", "/dav/", "", depth1)
	if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("no credentials: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	// The account password is not an app token.
	req, _ := http.NewRequest("PROPFIND", e.url+"/dav/", nil)
	req.SetBasicAuth("alice", pw)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("account password: %d, want 401", resp.StatusCode)
	}
	// Bob's token does not work under alice's name.
	req, _ = http.NewRequest("PROPFIND", e.url+"/dav/", nil)
	req.SetBasicAuth("alice", e.tokens["bob"])
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("another user's token: %d, want 401", resp.StatusCode)
	}
	// Guessing is rate limited (the env allows 3 failures).
	resp, _ = e.do("alice", "PROPFIND", "/dav/", "", depth1)
	for i := 0; i < 3; i++ {
		req, _ = http.NewRequest("PROPFIND", e.url+"/dav/", nil)
		req.SetBasicAuth("dave", "guess")
		r2, _ := http.DefaultClient.Do(req)
		r2.Body.Close()
	}
	resp, _ = e.do("alice", "PROPFIND", "/dav/", "", depth1)
	if resp.StatusCode != 429 {
		t.Fatalf("after failed guesses from this address: %d, want 429", resp.StatusCode)
	}
}

func TestListingFollowsAccess(t *testing.T) {
	e := newEnv(t)
	body := e.status("alice", "PROPFIND", "/dav/", "", depth1, 207)
	if !strings.Contains(body, "/dav/docs/") || !strings.Contains(body, "/dav/other/") {
		t.Fatalf("alice's root: %s", body)
	}
	body = e.status("carol", "PROPFIND", "/dav/", "", depth1, 207)
	if strings.Contains(body, "docs") {
		t.Fatalf("carol sees docs: %s", body)
	}
	e.status("carol", "PROPFIND", "/dav/docs/", "", depth1, 404)
	body = e.status("bob", "PROPFIND", "/dav/docs/", "", depth1, 207)
	if !strings.Contains(body, "readme.txt") {
		t.Fatalf("bob's listing of docs: %s", body)
	}
}

func TestWritesFollowTheACL(t *testing.T) {
	e := newEnv(t)
	e.status("alice", "PUT", "/dav/docs/new.txt", "fresh", nil, 201)
	e.status("alice", "MKCOL", "/dav/docs/folder/", "", nil, 201)
	e.status("alice", "MOVE", "/dav/docs/new.txt", "", map[string]string{"Destination": e.url + "/dav/docs/folder/new.txt"}, 201)
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "folder", "new.txt")); string(b) != "fresh" {
		t.Fatalf("moved file reads %q", b)
	}

	for _, c := range []struct{ method, path string }{
		{"PUT", "/dav/docs/bob.txt"}, {"DELETE", "/dav/docs/readme.txt"}, {"MKCOL", "/dav/docs/b/"},
		{"LOCK", "/dav/docs/readme.txt"}, {"PROPPATCH", "/dav/docs/readme.txt"},
	} {
		resp, b := e.do("bob", c.method, c.path, "", nil)
		if resp.StatusCode < 400 {
			t.Errorf("read-only bob %s %s: %d %s", c.method, c.path, resp.StatusCode, b)
		}
	}
	resp, _ := e.do("bob", "MOVE", "/dav/docs/readme.txt", "", map[string]string{"Destination": e.url + "/dav/docs/x.txt"})
	if resp.StatusCode < 400 {
		t.Errorf("read-only bob moved a file: %d", resp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(e.shareDir, "readme.txt")); err != nil {
		t.Fatal("bob removed readme.txt")
	}
	// Shares themselves cannot be made, removed or moved, nor files moved
	// between shares.
	for _, c := range []struct {
		method, path string
		hdr          map[string]string
	}{
		{"MKCOL", "/dav/newshare/", nil},
		{"DELETE", "/dav/docs/", nil},
		{"MOVE", "/dav/docs/readme.txt", map[string]string{"Destination": e.url + "/dav/other/readme.txt"}},
		{"MOVE", "/dav/docs/", map[string]string{"Destination": e.url + "/dav/renamed/"}},
	} {
		resp, b := e.do("alice", c.method, c.path, "", c.hdr)
		if resp.StatusCode < 400 {
			t.Errorf("%s %s: %d %s", c.method, c.path, resp.StatusCode, b)
		}
	}
	if _, err := os.Stat(e.shareDir); err != nil {
		t.Fatal("the share folder is gone")
	}
}

const lockBody = `<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype>
<D:owner>test</D:owner></D:lockinfo>`

// Taking a lock stops others from writing, so a reader may not take one.
func TestOnlyWritersCanLock(t *testing.T) {
	e := newEnv(t)
	hdr := map[string]string{"Content-Type": "application/xml", "Timeout": "Second-600"}
	resp, b := e.do("bob", "LOCK", "/dav/docs/readme.txt", lockBody, hdr)
	if resp.StatusCode != 403 {
		t.Fatalf("read-only bob LOCK: %d %s, want 403", resp.StatusCode, b)
	}
	resp, b = e.do("carol", "LOCK", "/dav/docs/readme.txt", lockBody, hdr)
	if resp.StatusCode != 403 {
		t.Fatalf("carol LOCK on a share she cannot see: %d %s, want 403", resp.StatusCode, b)
	}
	resp, b = e.do("alice", "LOCK", "/dav/docs/readme.txt", lockBody, hdr)
	if resp.StatusCode != 200 || resp.Header.Get("Lock-Token") == "" {
		t.Fatalf("alice LOCK: %d %s", resp.StatusCode, b)
	}
}

func TestDownloadsAreInert(t *testing.T) {
	e := newEnv(t)
	e.status("alice", "PUT", "/dav/docs/page.html", "<script>alert(1)</script>", nil, 201)
	resp, body := e.do("alice", "GET", "/dav/docs/page.html", "", nil)
	if resp.StatusCode != 200 || body != "<script>alert(1)</script>" {
		t.Fatalf("GET: %d %q", resp.StatusCode, body)
	}
	h := resp.Header
	if h.Get("Content-Type") != "application/octet-stream" || h.Get("Content-Disposition") != "attachment" ||
		!strings.Contains(h.Get("Content-Security-Policy"), "sandbox") || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("an uploaded page is served as %q, %q, csp %q", h.Get("Content-Type"), h.Get("Content-Disposition"), h.Get("Content-Security-Policy"))
	}
}

func TestNothingOutsideAndNoTemporaries(t *testing.T) {
	e := newEnv(t)
	os.WriteFile(filepath.Join(e.shareDir, ".pdupload-x"), []byte("partial"), 0o644)
	for _, p := range []string{"/dav/docs/..%2f..%2fsecret.txt", "/dav/docs/..%5csecret.txt", "/dav/docs/.pdupload-x"} {
		resp, b := e.do("alice", "GET", p, "", nil)
		if resp.StatusCode == 200 || strings.Contains(b, "secret") || strings.Contains(b, "partial") {
			t.Errorf("GET %s: %d %q", p, resp.StatusCode, b)
		}
	}
	resp, _ := e.do("alice", "PUT", "/dav/docs/.pdupload-new", "x", nil)
	if resp.StatusCode < 400 {
		t.Error("created a file with the temporary prefix")
	}
	body := e.status("alice", "PROPFIND", "/dav/docs/", "", depth1, 207)
	if strings.Contains(body, ".pdupload") {
		t.Fatal("a temporary upload file is listed")
	}
	if b, _ := os.ReadFile(e.outside); string(b) != "top secret" {
		t.Fatal("the file outside the shares changed")
	}
}

func TestUploadSizeLimit(t *testing.T) {
	e := newEnv(t) // the env allows 64 bytes
	resp, _ := e.do("alice", "PUT", "/dav/docs/big.bin", strings.Repeat("x", 65), nil)
	if resp.StatusCode < 400 {
		t.Fatalf("an upload over the limit: %d", resp.StatusCode)
	}
}

func TestDisabledUserIsLockedOut(t *testing.T) {
	e := newEnv(t)
	e.status("alice", "PROPFIND", "/dav/", "", depth1, 207)
	u, _ := e.st.UserByName(ctx, "alice")
	e.st.SetUserDisabled(ctx, u.ID, true)
	e.status("alice", "PROPFIND", "/dav/", "", depth1, 401)
}

func TestLockTableIsBounded(t *testing.T) {
	b := newBoundedLocks(webdav.NewMemLS())
	now := time.Unix(1_700_000_000, 0)
	for i := 0; i < maxLocks; i++ {
		if _, err := b.Create(now, webdav.LockDetails{Root: "/f" + string(rune('a'+i%26)) + strings.Repeat("x", i/26), Duration: -1}); err != nil {
			t.Fatalf("lock %d: %v", i, err)
		}
	}
	if _, err := b.Create(now, webdav.LockDetails{Root: "/one-more", Duration: time.Minute}); err == nil {
		t.Fatal("a lock past the limit was created")
	}
	// Infinite locks were capped, so they expire.
	if _, err := b.Create(now.Add(maxLockDuration), webdav.LockDetails{Root: "/later", Duration: time.Minute}); err != nil {
		t.Fatalf("after the capped locks expired: %v", err)
	}
}

// failingBody sends part of what it promised, then fails.
type failingBody struct{ sent bool }

func (f *failingBody) Read(p []byte) (int, error) {
	if f.sent {
		return 0, io.ErrUnexpectedEOF
	}
	f.sent = true
	return copy(p, "partial"), nil
}

func TestInterruptedPutKeepsTheOldFile(t *testing.T) {
	e := newEnv(t)
	req, _ := http.NewRequest("PUT", e.url+"/dav/docs/readme.txt", &failingBody{})
	req.ContentLength = 40
	req.SetBasicAuth("alice", e.tokens["alice"])
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
	time.Sleep(200 * time.Millisecond)
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "readme.txt")); string(b) != "hello" {
		t.Fatalf("an interrupted PUT changed the file to %q", b)
	}
	entries, _ := os.ReadDir(e.shareDir)
	if len(entries) != 1 {
		t.Fatalf("an interrupted PUT left %d entries", len(entries))
	}
	// A complete PUT replaces it.
	e.status("alice", "PUT", "/dav/docs/readme.txt", "replaced", nil, 201)
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "readme.txt")); string(b) != "replaced" {
		t.Fatalf("a complete PUT left %q", b)
	}
}

func TestPutNeedsALength(t *testing.T) {
	e := newEnv(t)
	req, _ := http.NewRequest("PUT", e.url+"/dav/docs/chunked.txt", io.MultiReader(strings.NewReader("x")))
	req.SetBasicAuth("alice", e.tokens["alice"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusLengthRequired {
		t.Fatalf("PUT without a length: %d, want 411", resp.StatusCode)
	}
}

func TestInfiniteDepthListingIsRefused(t *testing.T) {
	e := newEnv(t)
	for _, d := range []string{"", "infinity", "2"} {
		hdr := map[string]string{}
		if d != "" {
			hdr["Depth"] = d
		}
		resp, _ := e.do("alice", "PROPFIND", "/dav/docs/", "", hdr)
		if resp.StatusCode != 403 {
			t.Errorf("PROPFIND with Depth %q: %d, want 403", d, resp.StatusCode)
		}
	}
	e.status("alice", "PROPFIND", "/dav/docs/", "", map[string]string{"Depth": "0"}, 207)
}

// A refused move or copy must not cost the file at its destination, and
// copying needs read access to the source and write access to the target.
func TestMoveAndCopyAreCheckedFirst(t *testing.T) {
	e := newEnv(t)
	other := filepath.Join(filepath.Dir(e.shareDir), "other")
	os.WriteFile(filepath.Join(other, "keep.txt"), []byte("keep me"), 0o644)
	dest := func(p string) map[string]string {
		return map[string]string{"Destination": e.url + p, "Overwrite": "T"}
	}

	// Moving between shares would fail; the destination must survive.
	resp, b := e.do("alice", "MOVE", "/dav/docs/readme.txt", "", dest("/dav/other/keep.txt"))
	if resp.StatusCode != 403 {
		t.Fatalf("MOVE across shares: %d %s, want 403", resp.StatusCode, b)
	}
	if got, _ := os.ReadFile(filepath.Join(other, "keep.txt")); string(got) != "keep me" {
		t.Fatalf("a refused MOVE destroyed the destination: %q", got)
	}
	for _, d := range []string{"https://elsewhere.example/x", "/not-dav/x", ""} {
		resp, _ := e.do("alice", "MOVE", "/dav/docs/readme.txt", "", map[string]string{"Destination": d})
		if resp.StatusCode < 400 {
			t.Errorf("MOVE to %q: %d", d, resp.StatusCode)
		}
	}

	// Copying from a readable share into a writable one is fine.
	e.status("alice", "COPY", "/dav/docs/readme.txt", "", dest("/dav/other/copy.txt"), 201)
	if got, _ := os.ReadFile(filepath.Join(other, "copy.txt")); string(got) != "hello" {
		t.Fatalf("copied file reads %q", got)
	}
	// Bob may read docs but not write anywhere.
	resp, _ = e.do("bob", "COPY", "/dav/docs/readme.txt", "", dest("/dav/docs/bob.txt"))
	if resp.StatusCode != 403 {
		t.Errorf("read-only bob COPY: %d, want 403", resp.StatusCode)
	}
	// Carol cannot read docs, so cannot copy out of it.
	resp, _ = e.do("carol", "COPY", "/dav/docs/readme.txt", "", dest("/dav/docs/c.txt"))
	if resp.StatusCode != 403 {
		t.Errorf("carol COPY from a share she cannot see: %d, want 403", resp.StatusCode)
	}
}
