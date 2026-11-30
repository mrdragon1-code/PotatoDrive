package httpapi

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"potatodrive/internal/accounts"
	"potatodrive/internal/acl"
	"potatodrive/internal/audit"
	"potatodrive/internal/auth"
	"potatodrive/internal/secretbox"
	"potatodrive/internal/store"
	"potatodrive/internal/userfs"
	"potatodrive/internal/vfs"
)

const pw = "correct horse battery"

type env struct {
	t        *testing.T
	srv      *httptest.Server
	st       *store.Store
	audit    *audit.Log
	api      *Server
	dir      string
	shareDir string
	outside  string
}

type client struct {
	e *env
	c *http.Client
}

// newEnv starts the API over TLS with one share, "docs", where alice may
// write, bob may read and carol has no access, plus root, an administrator
// with no access to any share. Next to the share directory lies secret.txt,
// which must never be reachable.
func newEnv(t *testing.T, mutate func(*Config)) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "potato.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	hasher, err := auth.NewHasher(auth.Params{MemoryKiB: 19 * 1024, Iterations: 2, Parallelism: 1, SaltLen: 16, KeyLen: 32}, 4)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := secretbox.New(bytes.Repeat([]byte{1}, secretbox.KeySize))
	acfg := accounts.DefaultConfig
	acfg.Limiter = auth.LimiterConfig{MaxFailures: 3, BaseLockout: time.Minute, MaxLockout: time.Hour, Forget: time.Hour, MaxKeys: 100}
	acc, err := accounts.New(st, hasher, box, acfg)
	if err != nil {
		t.Fatal(err)
	}

	shareDir := filepath.Join(dir, "share")
	os.Mkdir(shareDir, 0o755)
	outside := filepath.Join(dir, "secret.txt")
	os.WriteFile(outside, []byte("top secret"), 0o644)

	ctx := context.Background()
	docs, err := st.CreateShare(ctx, "docs", shareDir)
	if err != nil {
		t.Fatal(err)
	}
	for name, level := range map[string]acl.Level{"alice": acl.Write, "bob": acl.Read, "carol": acl.None} {
		u, err := acc.CreateUser(ctx, name, pw, false)
		if err != nil {
			t.Fatal(err)
		}
		if level != acl.None {
			if err := st.SetACL(ctx, docs.ID, store.Principal{UserID: u.ID}, level, false); err != nil {
				t.Fatal(err)
			}
		}
	}

	if _, err := acc.CreateUser(ctx, "root", pw, true); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig
	if mutate != nil {
		mutate(&cfg)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	auditLog := audit.New(st, []byte("audit key for tests"))
	api := New(acc, st, auditLog, cfg, log)
	srv := httptest.NewTLSServer(api.Handler())
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, st: st, audit: auditLog, api: api, dir: dir, shareDir: shareDir, outside: outside}
}

func (e *env) client() *client {
	// srv.Client() returns one shared client; each user needs its own jar.
	jar, _ := cookiejar.New(nil)
	c := &http.Client{
		Transport:     e.srv.Client().Transport,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &client{e: e, c: c}
}

// do sends a request. A body that is not an io.Reader is sent as JSON.
func (c *client) do(method, path string, body any, header map[string]string) (*http.Response, []byte) {
	c.e.t.Helper()
	var rd io.Reader
	isJSON := false
	switch b := body.(type) {
	case nil:
	case io.Reader:
		rd = b
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			c.e.t.Fatal(err)
		}
		rd, isJSON = bytes.NewReader(raw), true
	}
	req, err := http.NewRequest(method, c.e.srv.URL+path, rd)
	if err != nil {
		c.e.t.Fatal(err)
	}
	if isJSON {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.c.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

func (c *client) login(name string) *client {
	c.e.t.Helper()
	resp, body := c.do("POST", "/api/login", map[string]string{"name": name, "password": pw}, nil)
	if resp.StatusCode != 200 {
		c.e.t.Fatalf("login %s: %d %s", name, resp.StatusCode, body)
	}
	return c
}

func secretEncoding() *base32.Encoding { return base32.StdEncoding.WithPadding(base32.NoPadding) }

func errorCode(t *testing.T, body []byte) string {
	t.Helper()
	var e errorBody
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("not an error body: %s", body)
	}
	return e.Error
}

func expect(t *testing.T, resp *http.Response, body []byte, status int, code string) {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("%s %s: status %d, want %d: %s", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, status, body)
	}
	if code != "" {
		if got := errorCode(t, body); got != code {
			t.Fatalf("%s %s: error %q, want %q", resp.Request.Method, resp.Request.URL.Path, got, code)
		}
	}
}

func TestLoginSessionAndLogout(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()

	resp, body := c.do("GET", "/api/me", nil, nil)
	expect(t, resp, body, 401, "unauthenticated")

	resp, body = c.do("POST", "/api/login", map[string]string{"name": "alice", "password": "wrong password!"}, nil)
	expect(t, resp, body, 401, "invalid_credentials")
	resp, body = c.do("POST", "/api/login", map[string]string{"name": "nobody", "password": pw}, nil)
	expect(t, resp, body, 401, "invalid_credentials")

	resp, body = c.do("POST", "/api/login", map[string]string{"name": "alice", "password": pw}, nil)
	expect(t, resp, body, 200, "")
	var cookie *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == sessionCookie {
			cookie = ck
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Fatalf("session cookie %+v lacks Secure, HttpOnly, SameSite=Strict or Path=/", cookie)
	}
	if strings.Contains(string(body), cookie.Value) {
		t.Fatal("the session token appears in the response body")
	}

	resp, body = c.do("GET", "/api/me", nil, nil)
	expect(t, resp, body, 200, "")
	if !strings.Contains(string(body), `"name":"alice"`) {
		t.Fatalf("/api/me = %s", body)
	}

	resp, body = c.do("POST", "/api/logout", nil, nil)
	expect(t, resp, body, 204, "")
	resp, body = c.do("GET", "/api/me", nil, nil)
	expect(t, resp, body, 401, "unauthenticated")

	// The old token is dead on the server, not only dropped by the browser.
	stolen := e.client()
	u, _ := http.NewRequest("GET", e.srv.URL, nil)
	stolen.c.Jar.SetCookies(u.URL, []*http.Cookie{{Name: sessionCookie, Value: cookie.Value, Path: "/", Secure: true}})
	resp, body = stolen.do("GET", "/api/me", nil, nil)
	expect(t, resp, body, 401, "unauthenticated")
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	for _, path := range []string{"/api/me", "/api/nothing-here", "/api/shares"} {
		resp, _ := c.do("GET", path, nil, nil)
		h := resp.Header
		csp := h.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: CSP %q lacks %q", path, csp, want)
			}
		}
		if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
			t.Errorf("%s: CSP allows inline or eval: %q", path, csp)
		}
		checks := map[string]string{
			"X-Content-Type-Options":     "nosniff",
			"Referrer-Policy":            "no-referrer",
			"Cross-Origin-Opener-Policy": "same-origin",
			"Strict-Transport-Security":  "max-age=31536000",
		}
		for k, v := range checks {
			if h.Get(k) != v {
				t.Errorf("%s: %s = %q, want %q", path, k, h.Get(k), v)
			}
		}
	}
}

func TestCrossSiteRequestsAreBlocked(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client().login("alice")
	for name, hdr := range map[string]map[string]string{
		"sec-fetch-site": {"Sec-Fetch-Site": "cross-site"},
		"foreign origin": {"Origin": "https://evil.example"},
	} {
		resp, body := c.do("POST", "/api/shares/docs/mkdir", map[string]string{"path": "pwned"}, hdr)
		expect(t, resp, body, 403, "cross_origin")
		if _, err := os.Stat(filepath.Join(e.shareDir, "pwned")); err == nil {
			t.Fatalf("%s: a cross-site request created a folder", name)
		}
		resp, body = c.do("POST", "/api/logout", nil, hdr)
		expect(t, resp, body, 403, "cross_origin")
	}
	// A same-origin browser request goes through.
	resp, body := c.do("POST", "/api/shares/docs/mkdir", map[string]string{"path": "ok"}, map[string]string{"Sec-Fetch-Site": "same-origin"})
	expect(t, resp, body, 201, "")
}

func TestJSONRequestsAreStrict(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	form := strings.NewReader("name=alice&password=" + pw)
	resp, body := c.do("POST", "/api/login", form, map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	expect(t, resp, body, 415, "json_required")
	resp, body = c.do("POST", "/api/login", strings.NewReader(`{"name":"alice"}`), map[string]string{"Content-Type": "text/plain"})
	expect(t, resp, body, 415, "json_required")

	for _, raw := range []string{`{"name":"alice","password":"x","admin":true}`, `{"name":"alice"} {}`, `{`} {
		resp, body = c.do("POST", "/api/login", strings.NewReader(raw), map[string]string{"Content-Type": "application/json"})
		expect(t, resp, body, 400, "bad_json")
	}
	huge := `{"name":"` + strings.Repeat("a", maxJSONBody) + `"}`
	resp, body = c.do("POST", "/api/login", strings.NewReader(huge), map[string]string{"Content-Type": "application/json"})
	expect(t, resp, body, 413, "body_too_large")
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t, nil) // 3 failures allowed
	c := e.client()
	for i := 0; i < 3; i++ {
		c.do("POST", "/api/login", map[string]string{"name": "alice", "password": "wrong password!"}, nil)
	}
	resp, body := c.do("POST", "/api/login", map[string]string{"name": "alice", "password": pw}, nil)
	expect(t, resp, body, 429, "rate_limited")
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
}

func TestSecondFactorIsAskedFor(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client().login("alice")
	resp, body := c.do("POST", "/api/me/totp/begin", nil, nil)
	expect(t, resp, body, 200, "")
	var en struct{ Secret, URI string }
	json.Unmarshal(body, &en)
	secret, err := secretEncoding().DecodeString(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := auth.TOTPCode(secret, auth.TOTPStep(time.Now()))
	resp, body = c.do("POST", "/api/me/totp/confirm", map[string]string{"code": code}, nil)
	expect(t, resp, body, 200, "")
	if !strings.Contains(string(body), "recoveryCodes") {
		t.Fatalf("confirm returned %s", body)
	}

	fresh := e.client()
	resp, body = fresh.do("POST", "/api/login", map[string]string{"name": "alice", "password": pw}, nil)
	expect(t, resp, body, 401, "second_factor_required")
	if len(resp.Cookies()) != 0 {
		t.Fatal("a session cookie was set before the second factor")
	}
}

func TestShareListingHidesInaccessibleShares(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.client().login("alice")
	carol := e.client().login("carol")

	resp, body := alice.do("GET", "/api/shares", nil, nil)
	expect(t, resp, body, 200, "")
	if !strings.Contains(string(body), `{"id":1,"name":"docs","level":"write"}`) {
		t.Fatalf("alice's shares: %s", body)
	}
	resp, body = carol.do("GET", "/api/shares", nil, nil)
	if !strings.Contains(string(body), `"shares":[]`) {
		t.Fatalf("carol sees shares: %s", body)
	}

	// No access and no such share look the same.
	resp, noAccess := carol.do("GET", "/api/shares/docs/list/", nil, nil)
	expect(t, resp, noAccess, 404, "share_not_found")
	resp, missing := carol.do("GET", "/api/shares/nonexistent/list/", nil, nil)
	expect(t, resp, missing, 404, "share_not_found")
	if string(noAccess) != string(missing) {
		t.Fatalf("a hidden share answers differently from a missing one:\n%s\n%s", noAccess, missing)
	}
}

func TestFileLifecycle(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client().login("alice")

	resp, body := c.do("POST", "/api/shares/docs/mkdir", map[string]string{"path": "reports"}, nil)
	expect(t, resp, body, 201, "")
	resp, body = c.do("POST", "/api/shares/docs/mkdir", map[string]string{"path": "reports"}, nil)
	expect(t, resp, body, 409, "exists")

	resp, body = c.do("PUT", "/api/shares/docs/files/reports/q3.txt", strings.NewReader("quarter three"), nil)
	expect(t, resp, body, 201, "")
	resp, body = c.do("PUT", "/api/shares/docs/files/reports/q3.txt", strings.NewReader("again"), nil)
	expect(t, resp, body, 409, "exists")
	resp, body = c.do("PUT", "/api/shares/docs/files/reports/q3.txt?overwrite=1", strings.NewReader("quarter three, final"), nil)
	expect(t, resp, body, 201, "")
	resp, body = c.do("PUT", "/api/shares/docs/files/reports", strings.NewReader("x"), nil)
	expect(t, resp, body, 409, "is_directory")

	resp, body = c.do("GET", "/api/shares/docs/list/reports", nil, nil)
	expect(t, resp, body, 200, "")
	if !strings.Contains(string(body), `"name":"q3.txt","dir":false,"size":20`) || !strings.Contains(string(body), `"level":"write"`) {
		t.Fatalf("listing: %s", body)
	}

	resp, body = c.do("GET", "/api/shares/docs/download/reports/q3.txt", nil, nil)
	expect(t, resp, body, 200, "")
	if string(body) != "quarter three, final" {
		t.Fatalf("downloaded %q", body)
	}
	h := resp.Header
	if h.Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(h.Get("Content-Disposition"), "attachment") ||
		!strings.Contains(h.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("download headers: type %q, disposition %q, csp %q",
			h.Get("Content-Type"), h.Get("Content-Disposition"), h.Get("Content-Security-Policy"))
	}
	resp, body = c.do("GET", "/api/shares/docs/download/reports/q3.txt", nil, map[string]string{"Range": "bytes=8-12"})
	expect(t, resp, body, 206, "")
	if string(body) != "three" {
		t.Fatalf("range download %q", body)
	}

	resp, body = c.do("POST", "/api/shares/docs/move", map[string]string{"from": "reports/q3.txt", "to": "q3-final.txt"}, nil)
	expect(t, resp, body, 204, "")
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "q3-final.txt")); string(b) != "quarter three, final" {
		t.Fatalf("moved file reads %q", b)
	}

	resp, body = c.do("PUT", "/api/shares/docs/files/reports/keep.txt", strings.NewReader("k"), nil)
	expect(t, resp, body, 201, "")
	resp, body = c.do("DELETE", "/api/shares/docs/files/reports", nil, nil)
	expect(t, resp, body, 409, "folder_not_empty")
	resp, body = c.do("DELETE", "/api/shares/docs/files/reports?recursive=1", nil, nil)
	expect(t, resp, body, 204, "")
	if _, err := os.Stat(filepath.Join(e.shareDir, "reports")); err == nil {
		t.Fatal("the folder survived a recursive delete")
	}
	resp, body = c.do("DELETE", "/api/shares/docs/files/", nil, nil)
	expect(t, resp, body, 400, "root_protected")
	if _, err := os.Stat(e.shareDir); err != nil {
		t.Fatal("the share root was deleted")
	}
}

func TestReadOnlyUserCannotChangeAnything(t *testing.T) {
	e := newEnv(t, nil)
	os.WriteFile(filepath.Join(e.shareDir, "a.txt"), []byte("a"), 0o644)
	bob := e.client().login("bob")

	resp, body := bob.do("GET", "/api/shares/docs/download/a.txt", nil, nil)
	expect(t, resp, body, 200, "")
	writes := []struct {
		method, path string
		body         any
	}{
		{"PUT", "/api/shares/docs/files/b.txt", strings.NewReader("b")},
		{"POST", "/api/shares/docs/mkdir", map[string]string{"path": "d"}},
		{"POST", "/api/shares/docs/move", map[string]string{"from": "a.txt", "to": "c.txt"}},
		{"DELETE", "/api/shares/docs/files/a.txt", nil},
	}
	for _, w := range writes {
		resp, body := bob.do(w.method, w.path, w.body, nil)
		expect(t, resp, body, 403, "read_only")
	}
	entries, _ := os.ReadDir(e.shareDir)
	if len(entries) != 1 {
		t.Fatalf("a read-only user changed the share: %v", entries)
	}
}

func TestTraversalThroughTheAPI(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client().login("alice")
	paths := []string{
		"/api/shares/docs/download/..%2Fsecret.txt",
		"/api/shares/docs/download/a%2F..%2F..%2Fsecret.txt",
		"/api/shares/docs/download/..%5Csecret.txt",
		"/api/shares/docs/download/%2E%2E%2Fsecret.txt",
		"/api/shares/docs/download/C:%5Csecret.txt",
	}
	for _, p := range paths {
		resp, body := c.do("GET", p, nil, nil)
		if resp.StatusCode == 200 || strings.Contains(string(body), "top secret") {
			t.Errorf("GET %s: %d %q", p, resp.StatusCode, body)
		}
	}
	resp, body := c.do("PUT", "/api/shares/docs/files/..%2Fescaped.txt", strings.NewReader("x"), nil)
	if resp.StatusCode < 400 {
		t.Errorf("upload outside the share: %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(e.shareDir), "escaped.txt")); err == nil {
		t.Fatal("an upload escaped the share")
	}
	resp, body = c.do("POST", "/api/shares/docs/move", map[string]string{"from": "../secret.txt", "to": "stolen.txt"}, nil)
	expect(t, resp, body, 400, "invalid_name")
	if b, _ := os.ReadFile(e.outside); string(b) != "top secret" {
		t.Fatal("the file outside the share changed")
	}
}

func TestUploadLimitsAndTemporaryFiles(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MaxUploadBytes = 10 })
	c := e.client().login("alice")

	resp, body := c.do("PUT", "/api/shares/docs/files/big.bin", strings.NewReader(strings.Repeat("x", 11)), nil)
	expect(t, resp, body, 413, "file_too_large")
	// Without a length up front the limit is enforced while reading.
	resp, body = c.do("PUT", "/api/shares/docs/files/big.bin", io.MultiReader(strings.NewReader(strings.Repeat("x", 30))), nil)
	expect(t, resp, body, 413, "file_too_large")
	resp, body = c.do("PUT", "/api/shares/docs/files/.pdupload-abc", strings.NewReader("x"), nil)
	expect(t, resp, body, 400, "invalid_name")
	resp, body = c.do("PUT", "/api/shares/docs/files/small.txt", strings.NewReader("tiny"), nil)
	expect(t, resp, body, 201, "")

	entries, _ := os.ReadDir(e.shareDir)
	if len(entries) != 1 || entries[0].Name() != "small.txt" {
		names := []string{}
		for _, en := range entries {
			names = append(names, en.Name())
		}
		t.Fatalf("share holds %v, want only small.txt (no partial or temporary files)", names)
	}

	// A temporary file of an upload in progress is not listed.
	os.WriteFile(filepath.Join(e.shareDir, userfs.TempPrefix+"inprogress"), []byte("x"), 0o644)
	resp, body = c.do("GET", "/api/shares/docs/list/", nil, nil)
	if strings.Contains(string(body), userfs.TempPrefix) {
		t.Fatalf("listing shows an upload in progress: %s", body)
	}
}

func TestUnknownEndpointAndBadPasskeyID(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client().login("alice")
	resp, body := c.do("GET", "/api/admin/secrets", nil, nil)
	expect(t, resp, body, 404, "no_such_endpoint")
	resp, body = c.do("POST", "/api/me/passkeys/abc/delete", map[string]string{"password": pw}, nil)
	expect(t, resp, body, 404, "not_found")
	// Passkeys are off in this server.
	resp, body = c.do("POST", "/api/passkeys/login/begin", nil, nil)
	expect(t, resp, body, 404, "passkeys_disabled")
}

// No path segment may name an upload's temporary file, however it is written.
func TestTemporaryUploadNamesAreUnreachable(t *testing.T) {
	e := newEnv(t, nil)
	os.WriteFile(filepath.Join(e.shareDir, userfs.TempPrefix+"inprogress"), []byte("partial"), 0o644)
	c := e.client().login("alice")
	attempts := []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/shares/docs/mkdir", map[string]string{"path": "x/" + userfs.TempPrefix + "a/."}},
		{"POST", "/api/shares/docs/mkdir", map[string]string{"path": userfs.TempPrefix + "dir"}},
		// A "/." in the URL never reaches a handler: the router redirects to the
		// cleaned path. The JSON bodies above carry that form instead.
		{"PUT", "/api/shares/docs/files/" + userfs.TempPrefix + "a", strings.NewReader("x")},
		{"PUT", "/api/shares/docs/files/sub/" + userfs.TempPrefix + "a", strings.NewReader("x")},
		{"GET", "/api/shares/docs/download/" + userfs.TempPrefix + "inprogress", nil},
		{"GET", "/api/shares/docs/list/" + userfs.TempPrefix + "inprogress", nil},
		{"POST", "/api/shares/docs/move", map[string]string{"from": userfs.TempPrefix + "inprogress", "to": "stolen.txt"}},
		{"POST", "/api/shares/docs/move", map[string]string{"from": "a.txt", "to": userfs.TempPrefix + "x/."}},
		{"DELETE", "/api/shares/docs/files/" + userfs.TempPrefix + "inprogress", nil},
	}
	for _, a := range attempts {
		resp, body := c.do(a.method, a.path, a.body, nil)
		if resp.StatusCode != 400 || errorCode(t, body) != "invalid_name" {
			t.Errorf("%s %s %v: %d %s, want 400 invalid_name", a.method, a.path, a.body, resp.StatusCode, body)
		}
	}
	entries, _ := os.ReadDir(e.shareDir)
	if len(entries) != 1 {
		t.Fatalf("share holds %d entries, want only the temporary file", len(entries))
	}
}

// If the new upload cannot take the old file's place, the old file stays.
func TestOverwriteKeepsTheOldFileOnFailure(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("old"), 0o644)
	fsys, err := vfs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	if err := userfs.Replace(fsys, userfs.TempPrefix+"missing", "a.txt", true); err == nil {
		t.Fatal("replace with a missing upload succeeded")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(b) != "old" {
		t.Fatalf("a.txt = %q after a failed overwrite, want old", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("a backup was left behind: %d entries", len(entries))
	}
}

// A server error while checking the session must not sign the user out.
func TestTransientErrorKeepsTheSessionCookie(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client().login("alice")
	e.st.Close() // every database call fails from now on
	resp, body := c.do("GET", "/api/me", nil, nil)
	expect(t, resp, body, 500, "internal")
	for _, ck := range resp.Cookies() {
		if ck.Name == sessionCookie {
			t.Fatalf("the session cookie was cleared on a server error: %+v", ck)
		}
	}
}

func TestMoveAndDeleteEdgeCases(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client().login("alice")
	c.do("POST", "/api/shares/docs/mkdir", map[string]string{"path": "d"}, nil)
	resp, body := c.do("POST", "/api/shares/docs/move", map[string]string{"from": "d", "to": "d/inner"}, nil)
	expect(t, resp, body, 400, "move_into_itself")
	resp, body = c.do("POST", "/api/shares/docs/move", map[string]string{"from": "d", "to": "d2"}, nil)
	expect(t, resp, body, 204, "")

	// A folder holding only an upload in progress counts as empty.
	os.WriteFile(filepath.Join(e.shareDir, "d2", userfs.TempPrefix+"x"), []byte("p"), 0o644)
	resp, body = c.do("DELETE", "/api/shares/docs/files/d2", nil, nil)
	expect(t, resp, body, 204, "")
}

// An upload that stops sending is dropped after the idle timeout, and leaves
// nothing behind.
func TestStalledUploadIsDropped(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.TransferIdleTimeout = 300 * time.Millisecond })
	c := e.client().login("alice")

	pr, pw := io.Pipe()
	go func() {
		pw.Write([]byte("hello"))
		time.Sleep(2 * time.Second) // stall well past the idle timeout
		pw.Write([]byte(" world"))
		pw.Close()
	}()
	req, _ := http.NewRequest("PUT", e.srv.URL+"/api/shares/docs/files/stalled.txt", pr)
	start := time.Now()
	resp, err := c.c.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == 201 {
			t.Fatal("a stalled upload was accepted")
		}
	}
	if took := time.Since(start); took > 1800*time.Millisecond {
		t.Fatalf("the server waited %v for a stalled upload", took)
	}
	time.Sleep(100 * time.Millisecond) // let the handler clean up
	if entries, _ := os.ReadDir(e.shareDir); len(entries) != 0 {
		t.Fatalf("a stalled upload left %d entries", len(entries))
	}
}

// A slow upload that keeps moving is not cut off by the idle timeout.
func TestSlowButSteadyUploadCompletes(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.TransferIdleTimeout = 300 * time.Millisecond })
	c := e.client().login("alice")
	pr, pw := io.Pipe()
	go func() {
		for i := 0; i < 8; i++ { // 8 x 150ms = 1.2s in all, never idle 300ms
			pw.Write([]byte("chunk"))
			time.Sleep(150 * time.Millisecond)
		}
		pw.Close()
	}()
	resp, body := c.do("PUT", "/api/shares/docs/files/slow.txt", pr, nil)
	expect(t, resp, body, 201, "")
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "slow.txt")); len(b) != 40 {
		t.Fatalf("slow upload stored %d bytes, want 40", len(b))
	}
}

func TestListingSweepsStaleUploads(t *testing.T) {
	e := newEnv(t, nil)
	old := filepath.Join(e.shareDir, userfs.TempPrefix+"old")
	fresh := filepath.Join(e.shareDir, userfs.TempPrefix+"fresh")
	os.WriteFile(old, []byte("x"), 0o644)
	os.WriteFile(fresh, []byte("x"), 0o644)
	past := time.Now().Add(-48 * time.Hour)
	os.Chtimes(old, past, past)

	c := e.client().login("bob") // reading is enough
	resp, body := c.do("GET", "/api/shares/docs/list/", nil, nil)
	expect(t, resp, body, 200, "")
	if _, err := os.Stat(old); err == nil {
		t.Error("a day-old temporary upload survived a listing")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("the temporary file of an upload in progress was removed")
	}
}
