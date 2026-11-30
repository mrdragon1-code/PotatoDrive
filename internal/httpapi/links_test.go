package httpapi

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"potatodrive/internal/acl"
	"potatodrive/internal/auth"
	"potatodrive/internal/store"
	"potatodrive/internal/userfs"
)

// linkEnv is an env where alice manages "docs", which holds:
//
//	report.txt         "annual report"
//	team/notes.txt     "team notes"
//	team/sub/deep.txt  "deep"
//	private/salary.txt "salaries"
func linkEnv(t *testing.T) (*env, *client) {
	t.Helper()
	e := newEnv(t, nil)
	ctx := context.Background()
	docs, _ := e.st.ShareByName(ctx, "docs")
	alice, _ := e.st.UserByName(ctx, "alice")
	if err := e.st.SetACL(ctx, docs.ID, store.Principal{UserID: alice.ID}, acl.Admin, false); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"report.txt": "annual report", "team/notes.txt": "team notes",
		"team/sub/deep.txt": "deep", "private/salary.txt": "salaries",
	}
	for name, content := range files {
		p := filepath.Join(e.shareDir, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(content), 0o644)
	}
	return e, e.client().login("alice")
}

func createLink(t *testing.T, c *client, body map[string]any) linkJSON {
	t.Helper()
	var l linkJSON
	c.json("POST", "/api/shares/docs/links", body, 201, &l)
	if l.Token == "" {
		t.Fatal("no token returned")
	}
	return l
}

func TestManagingLinksNeedsShareAdmin(t *testing.T) {
	e := newEnv(t, nil) // alice can write but not manage
	alice := e.client().login("alice")
	resp, body := alice.do("POST", "/api/shares/docs/links", map[string]any{"path": ""}, nil)
	expect(t, resp, body, 403, "not_share_admin")
	resp, body = alice.do("GET", "/api/shares/docs/links", nil, nil)
	expect(t, resp, body, 403, "not_share_admin")
	carol := e.client().login("carol")
	resp, body = carol.do("POST", "/api/shares/docs/links", map[string]any{"path": ""}, nil)
	expect(t, resp, body, 404, "share_not_found")
}

func TestLinkToAFile(t *testing.T) {
	e, alice := linkEnv(t)
	l := createLink(t, alice, map[string]any{"path": "report.txt"})
	anon := e.client()

	var info map[string]any
	anon.json("GET", "/api/public/"+l.Token, nil, 200, &info)
	if info["name"] != "report.txt" || info["dir"] != false || info["passwordRequired"] != false {
		t.Fatalf("info = %v", info)
	}
	resp, body := anon.do("GET", "/api/public/"+l.Token+"/download/", nil, nil)
	expect(t, resp, body, 200, "")
	if string(body) != "annual report" || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("download: %q, %q", body, resp.Header.Get("Content-Disposition"))
	}
	// A file link reaches that file and nothing else.
	for _, p := range []string{"/download/team/notes.txt", "/download/..%2Fprivate%2Fsalary.txt", "/list/"} {
		resp, body := anon.do("GET", "/api/public/"+l.Token+p, nil, nil)
		if resp.StatusCode < 400 || strings.Contains(string(body), "salaries") || strings.Contains(string(body), "team notes") {
			t.Errorf("GET %s: %d %s", p, resp.StatusCode, body)
		}
	}
}

func TestLinkToAFolder(t *testing.T) {
	e, alice := linkEnv(t)
	l := createLink(t, alice, map[string]any{"path": "team"})
	anon := e.client()

	resp, body := anon.do("GET", "/api/public/"+l.Token+"/list/", nil, nil)
	expect(t, resp, body, 200, "")
	if !strings.Contains(string(body), "notes.txt") || strings.Contains(string(body), "report.txt") {
		t.Fatalf("folder listing: %s", body)
	}
	resp, body = anon.do("GET", "/api/public/"+l.Token+"/download/sub/deep.txt", nil, nil)
	expect(t, resp, body, 200, "")
	for _, p := range []string{"/download/..%2Fprivate%2Fsalary.txt", "/download/..%2Freport.txt", "/list/..%2Fprivate"} {
		resp, body := anon.do("GET", "/api/public/"+l.Token+p, nil, nil)
		if resp.StatusCode < 400 || strings.Contains(string(body), "salar") {
			t.Errorf("escape attempt %s: %d %s", p, resp.StatusCode, body)
		}
	}
}

func TestUnknownAndMalformedTokens(t *testing.T) {
	e, _ := linkEnv(t)
	anon := e.client()
	token, _, _ := auth.NewSessionToken()
	for _, tok := range []string{token, "short", strings.Repeat("A", 43), "..%2F..%2F"} {
		resp, body := anon.do("GET", "/api/public/"+tok, nil, nil)
		expect(t, resp, body, 404, "link_not_found")
	}
}

func TestPasswordProtectedLink(t *testing.T) {
	e, alice := linkEnv(t) // the env allows 3 wrong guesses per address
	resp, body := alice.do("POST", "/api/shares/docs/links", map[string]any{"path": "report.txt", "password": "short"}, nil)
	expect(t, resp, body, 400, "weak_password")
	l := createLink(t, alice, map[string]any{"path": "report.txt", "password": "a link passphrase"})
	if !l.HasPassword {
		t.Fatal("link reports no password")
	}
	anon := e.client()

	var info map[string]any
	anon.json("GET", "/api/public/"+l.Token, nil, 200, &info)
	if info["passwordRequired"] != true || info["unlocked"] != false || info["name"] != nil {
		t.Fatalf("locked info reveals too much: %v", info)
	}
	resp, body = anon.do("GET", "/api/public/"+l.Token+"/download/", nil, nil)
	expect(t, resp, body, 401, "link_locked")

	resp, body = anon.do("POST", "/api/public/"+l.Token+"/unlock", map[string]string{"password": "wrong passphrase!"}, nil)
	expect(t, resp, body, 401, "invalid_credentials")
	anon.json("POST", "/api/public/"+l.Token+"/unlock", map[string]string{"password": "a link passphrase"}, 204, nil)
	resp, body = anon.do("GET", "/api/public/"+l.Token+"/download/", nil, nil)
	expect(t, resp, body, 200, "")

	// The grant belongs to this browser and this link only.
	other := e.client()
	resp, body = other.do("GET", "/api/public/"+l.Token+"/download/", nil, nil)
	expect(t, resp, body, 401, "link_locked")
	l2 := createLink(t, alice, map[string]any{"path": "team", "password": "another passphrase"})
	resp, body = anon.do("GET", "/api/public/"+l2.Token+"/list/", nil, nil)
	expect(t, resp, body, 401, "link_locked")

	// Copying the grant of an unlocked link into the cookie of another link
	// must not unlock that one.
	u, _ := http.NewRequest("GET", e.srv.URL, nil)
	var grantValue string
	for _, ck := range anon.c.Jar.Cookies(u.URL) {
		if ck.Name == grantCookie(l.ID) {
			grantValue = ck.Value
		}
	}
	if grantValue == "" {
		t.Fatal("no grant cookie after unlocking")
	}
	forger := e.client()
	forger.c.Jar.SetCookies(u.URL, []*http.Cookie{{Name: grantCookie(l2.ID), Value: grantValue, Path: "/", Secure: true}})
	resp, body = forger.do("GET", "/api/public/"+l2.Token+"/list/", nil, nil)
	expect(t, resp, body, 401, "link_locked")

	// Guessing is rate limited.
	guesser := e.client()
	for i := 0; i < 3; i++ {
		guesser.do("POST", "/api/public/"+l2.Token+"/unlock", map[string]string{"password": "guess number " + fmt.Sprint(i)}, nil)
	}
	resp, body = guesser.do("POST", "/api/public/"+l2.Token+"/unlock", map[string]string{"password": "another passphrase"}, nil)
	expect(t, resp, body, 429, "rate_limited")
}

func TestLinkLimitsAndRevocation(t *testing.T) {
	e, alice := linkEnv(t)
	anon := e.client()

	// Every request that sends content counts, ranges included, so a range
	// cannot read past the limit. HEAD does not count.
	l := createLink(t, alice, map[string]any{"path": "report.txt", "maxDownloads": 2})
	resp, body := anon.do("HEAD", "/api/public/"+l.Token+"/download/", nil, nil)
	expect(t, resp, body, 200, "")
	resp, body = anon.do("GET", "/api/public/"+l.Token+"/download/", nil, nil)
	expect(t, resp, body, 200, "")
	resp, body = anon.do("GET", "/api/public/"+l.Token+"/download/", nil, map[string]string{"Range": "bytes=1-"})
	expect(t, resp, body, 206, "")
	for _, rng := range []string{"", "bytes=1-", "bytes=-5"} {
		resp, body = anon.do("GET", "/api/public/"+l.Token+"/download/", nil, map[string]string{"Range": rng})
		expect(t, resp, body, 410, "link_used_up")
	}

	for _, bad := range []map[string]any{
		{"path": "report.txt", "expiresInHours": 24 * 400},
		{"path": "report.txt", "expiresInHours": -1},
		{"path": "report.txt", "maxDownloads": -2},
		{"path": "team", "kind": "upload", "maxDownloads": 3},
		{"path": "report.txt", "kind": "upload"},
		{"path": "report.txt", "kind": "edit"},
		{"path": "missing.txt"},
	} {
		resp, body := alice.do("POST", "/api/shares/docs/links", bad, nil)
		if resp.StatusCode < 400 {
			t.Errorf("link %v accepted: %s", bad, body)
		}
	}

	l2 := createLink(t, alice, map[string]any{"path": "report.txt", "expiresInHours": 1})
	if l2.ExpiresAt == nil || time.Until(*l2.ExpiresAt) > time.Hour {
		t.Fatalf("expiry = %v", l2.ExpiresAt)
	}
	alice.json("POST", fmt.Sprintf("/api/shares/docs/links/%d/revoke", l2.ID), nil, 204, nil)
	resp, body = anon.do("GET", "/api/public/"+l2.Token+"/download/", nil, nil)
	expect(t, resp, body, 404, "link_not_found")

	var list struct{ Links []linkJSON }
	alice.json("GET", "/api/shares/docs/links", nil, 200, &list)
	if len(list.Links) != 2 || list.Links[0].Token != "" || list.Links[0].CreatedBy != "alice" || !list.Links[0].Revoked {
		t.Fatalf("link list: %+v", list.Links)
	}
}

func TestExpiredLinkAndCreatorLosingAccess(t *testing.T) {
	e, alice := linkEnv(t)
	ctx := context.Background()
	docs, _ := e.st.ShareByName(ctx, "docs")
	aliceUser, _ := e.st.UserByName(ctx, "alice")

	token, hash, _ := auth.NewSessionToken()
	if _, err := e.st.CreateShareLink(ctx, store.ShareLink{TokenHash: hash, ShareID: docs.ID, Path: "report.txt",
		Kind: store.LinkDownload, CreatedBy: aliceUser.ID, ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	anon := e.client()
	resp, body := anon.do("GET", "/api/public/"+token+"/download/", nil, nil)
	expect(t, resp, body, 404, "link_not_found")

	l := createLink(t, alice, map[string]any{"path": "report.txt"})
	e.st.RemoveACL(ctx, docs.ID, store.Principal{UserID: aliceUser.ID})
	resp, body = anon.do("GET", "/api/public/"+l.Token+"/download/", nil, nil)
	expect(t, resp, body, 404, "link_not_found")
	e.st.SetACL(ctx, docs.ID, store.Principal{UserID: aliceUser.ID}, acl.Read, false)
	resp, body = anon.do("GET", "/api/public/"+l.Token+"/download/", nil, nil)
	expect(t, resp, body, 200, "")
	e.st.SetUserDisabled(ctx, aliceUser.ID, true)
	resp, body = anon.do("GET", "/api/public/"+l.Token+"/download/", nil, nil)
	expect(t, resp, body, 404, "link_not_found")
}

func TestUploadLink(t *testing.T) {
	e, alice := linkEnv(t)
	l := createLink(t, alice, map[string]any{"path": "team", "kind": "upload"})
	anon := e.client()

	resp, body := anon.do("PUT", "/api/public/"+l.Token+"/files/dropped.txt", strings.NewReader("from a guest"), nil)
	expect(t, resp, body, 201, "")
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "team", "dropped.txt")); string(b) != "from a guest" {
		t.Fatalf("dropped file reads %q", b)
	}
	resp, body = anon.do("PUT", "/api/public/"+l.Token+"/files/notes.txt", strings.NewReader("overwrite!"), nil)
	expect(t, resp, body, 409, "exists")
	if b, _ := os.ReadFile(filepath.Join(e.shareDir, "team", "notes.txt")); string(b) != "team notes" {
		t.Fatal("an upload link replaced a file")
	}
	for _, name := range []string{"..%2Fescape.txt", "sub%2Finto.txt", userfs.TempPrefix + "x"} {
		resp, _ := anon.do("PUT", "/api/public/"+l.Token+"/files/"+name, strings.NewReader("x"), nil)
		if resp.StatusCode != 400 {
			t.Errorf("upload as %q: %d, want 400", name, resp.StatusCode)
		}
	}
	// A file drop does not show or hand out what is in it.
	resp, body = anon.do("GET", "/api/public/"+l.Token+"/list/", nil, nil)
	expect(t, resp, body, 404, "link_not_found")
	resp, body = anon.do("GET", "/api/public/"+l.Token+"/download/notes.txt", nil, nil)
	expect(t, resp, body, 404, "link_not_found")

	dl := createLink(t, alice, map[string]any{"path": "team"})
	resp, body = anon.do("PUT", "/api/public/"+dl.Token+"/files/x.txt", strings.NewReader("x"), nil)
	expect(t, resp, body, 404, "link_not_found")
}

func TestUploadLinkQuota(t *testing.T) {
	e, alice := linkEnv(t)
	resp, body := alice.do("POST", "/api/shares/docs/links", map[string]any{"path": "team", "kind": "download", "maxUploadFiles": 3}, nil)
	expect(t, resp, body, 400, "bad_limit")
	resp, body = alice.do("POST", "/api/shares/docs/links", map[string]any{"path": "team", "kind": "upload", "maxUploadMiB": -1}, nil)
	expect(t, resp, body, 400, "bad_limit")

	def := createLink(t, alice, map[string]any{"path": "team", "kind": "upload"})
	if def.MaxUploadBytes != defaultLinkUploadMiB<<20 || def.MaxUploadFiles != defaultLinkUploadFiles {
		t.Fatalf("an upload link without a quota got %d bytes, %d files", def.MaxUploadBytes, def.MaxUploadFiles)
	}

	l := createLink(t, alice, map[string]any{"path": "team", "kind": "upload", "maxUploadMiB": 1, "maxUploadFiles": 2})
	anon := e.client()
	resp, body = anon.do("PUT", "/api/public/"+l.Token+"/files/a.txt", strings.NewReader("aaa"), nil)
	expect(t, resp, body, 201, "")
	// A failed upload gives its room back.
	resp, body = anon.do("PUT", "/api/public/"+l.Token+"/files/a.txt", strings.NewReader("dup"), nil)
	expect(t, resp, body, 409, "exists")
	resp, body = anon.do("PUT", "/api/public/"+l.Token+"/files/b.txt", strings.NewReader("bbb"), nil)
	expect(t, resp, body, 201, "")
	resp, body = anon.do("PUT", "/api/public/"+l.Token+"/files/c.txt", strings.NewReader("c"), nil)
	expect(t, resp, body, 507, "link_quota_reached")

	big := createLink(t, alice, map[string]any{"path": "team", "kind": "upload", "maxUploadMiB": 1, "maxUploadFiles": 10})
	resp, body = anon.do("PUT", "/api/public/"+big.Token+"/files/big.bin", strings.NewReader(strings.Repeat("x", 1<<20+1)), nil)
	expect(t, resp, body, 507, "link_quota_reached")

	// Without a declared size there is nothing to book.
	req, _ := http.NewRequest("PUT", e.srv.URL+"/api/public/"+big.Token+"/files/chunked.txt", io.MultiReader(strings.NewReader("x")))
	resp2, err := anon.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusLengthRequired {
		t.Fatalf("upload without a length: %d, want 411", resp2.StatusCode)
	}
}

func TestLinkUseIsAudited(t *testing.T) {
	e, alice := linkEnv(t)
	l := createLink(t, alice, map[string]any{"path": "report.txt"})
	e.client().do("GET", "/api/public/"+l.Token+"/download/", nil, nil)
	rows, _ := e.st.RecentAudit(context.Background(), 0, 10)
	var actions []string
	for _, r := range rows {
		actions = append(actions, r.Action+"/"+r.Actor+"/"+r.Target)
		if strings.Contains(r.Target+r.Detail, l.Token) {
			t.Fatal("a link token was written to the audit log")
		}
	}
	joined := strings.Join(actions, "\n")
	for _, want := range []string{fmt.Sprintf("link.download/link#%d/docs:report.txt", l.ID), "link.create/alice/docs:report.txt"} {
		if !strings.Contains(joined, want) {
			t.Errorf("audit lacks %q:\n%s", want, joined)
		}
	}
}

func TestLogPathHidesLinkTokens(t *testing.T) {
	r, _ := http.NewRequest("GET", "https://x/api/public/SECRETTOKEN/download/a.txt", nil)
	if got := logPath(r); strings.Contains(got, "SECRETTOKEN") || got != "/api/public/[token]/download/a.txt" {
		t.Fatalf("logPath = %q", got)
	}
	r, _ = http.NewRequest("GET", "https://x/api/shares/docs/list/", nil)
	if got := logPath(r); got != "/api/shares/docs/list/" {
		t.Fatalf("logPath = %q", got)
	}
}
