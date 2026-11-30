package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func (c *client) json(method, path string, body any, wantStatus int, out any) {
	c.e.t.Helper()
	resp, raw := c.do(method, path, body, nil)
	if resp.StatusCode != wantStatus {
		c.e.t.Fatalf("%s %s: %d, want %d: %s", method, path, resp.StatusCode, wantStatus, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			c.e.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
}

func TestAdminAPIIsHiddenFromNonAdmins(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.client().login("alice")
	for _, ep := range []struct{ method, path string }{
		{"GET", "/api/admin/users"}, {"POST", "/api/admin/users"}, {"GET", "/api/admin/shares"},
		{"POST", "/api/admin/users/1/disable"}, {"GET", "/api/admin/audit"},
	} {
		resp, body := alice.do(ep.method, ep.path, map[string]string{}, nil)
		expect(t, resp, body, 404, "no_such_endpoint")
	}
	anon := e.client()
	resp, body := anon.do("GET", "/api/admin/users", nil, nil)
	expect(t, resp, body, 401, "unauthenticated")
}

func TestAdminManagesUsers(t *testing.T) {
	e := newEnv(t, nil)
	root := e.client().login("root")

	var created userJSON
	root.json("POST", "/api/admin/users", map[string]any{"name": "dave", "password": pw, "admin": false}, 201, &created)
	resp, body := root.do("POST", "/api/admin/users", map[string]any{"name": "dave", "password": pw}, nil)
	expect(t, resp, body, 409, "exists")
	resp, body = root.do("POST", "/api/admin/users", map[string]any{"name": "eve", "password": "short"}, nil)
	expect(t, resp, body, 400, "weak_password")

	var list struct{ Users []adminUserJSON }
	root.json("GET", "/api/admin/users", nil, 200, &list)
	if len(list.Users) != 5 {
		t.Fatalf("%d users listed, want 5", len(list.Users))
	}
	if strings.Contains(fmt.Sprint(list), "argon2") {
		t.Fatal("password hashes are exposed")
	}

	dave := e.client().login("dave")
	root.json("POST", fmt.Sprintf("/api/admin/users/%d/disable", created.ID), nil, 204, nil)
	resp, body = dave.do("GET", "/api/me", nil, nil)
	expect(t, resp, body, 401, "unauthenticated")
	root.json("POST", fmt.Sprintf("/api/admin/users/%d/enable", created.ID), nil, 204, nil)

	// A reset password works and ends the user's sessions.
	dave = e.client().login("dave")
	root.json("POST", fmt.Sprintf("/api/admin/users/%d/password", created.ID), map[string]string{"password": "a fresh new passphrase"}, 204, nil)
	resp, body = dave.do("GET", "/api/me", nil, nil)
	expect(t, resp, body, 401, "unauthenticated")
	resp, body = e.client().do("POST", "/api/login", map[string]string{"name": "dave", "password": "a fresh new passphrase"}, nil)
	expect(t, resp, body, 200, "")

	root.json("DELETE", fmt.Sprintf("/api/admin/users/%d", created.ID), nil, 204, nil)
	resp, body = root.do("DELETE", fmt.Sprintf("/api/admin/users/%d", created.ID), nil, nil)
	expect(t, resp, body, 404, "not_found")

	// The only admin cannot remove themselves.
	var me struct{ User userJSON }
	root.json("GET", "/api/me", nil, 200, &me)
	resp, body = root.do("POST", fmt.Sprintf("/api/admin/users/%d/disable", me.User.ID), nil, nil)
	expect(t, resp, body, 409, "last_admin")
	resp, body = root.do("DELETE", fmt.Sprintf("/api/admin/users/%d", me.User.ID), nil, nil)
	expect(t, resp, body, 409, "last_admin")
}

func TestAdminManagesGroupsAndACL(t *testing.T) {
	e := newEnv(t, nil)
	root := e.client().login("root")
	var g groupJSON
	root.json("POST", "/api/admin/groups", map[string]string{"name": "staff"}, 201, &g)
	root.json("POST", fmt.Sprintf("/api/admin/groups/%d/members", g.ID), map[string]string{"user": "carol"}, 204, nil)

	var shares struct{ Shares []adminShareJSON }
	root.json("GET", "/api/admin/shares", nil, 200, &shares)
	docs := shares.Shares[0]

	carol := e.client().login("carol")
	resp, body := carol.do("GET", "/api/shares/docs/list/", nil, nil)
	expect(t, resp, body, 404, "share_not_found")

	root.json("POST", fmt.Sprintf("/api/admin/shares/%d/acl", docs.ID), map[string]any{"groupId": g.ID, "level": "read"}, 204, nil)
	resp, body = carol.do("GET", "/api/shares/docs/list/", nil, nil)
	expect(t, resp, body, 200, "")

	var rules struct{ Rules []aclJSON }
	root.json("GET", fmt.Sprintf("/api/admin/shares/%d/acl", docs.ID), nil, 200, &rules)
	if len(rules.Rules) != 3 || rules.Rules[2].Name != "staff" || rules.Rules[2].Level != "read" {
		t.Fatalf("rules = %+v", rules.Rules)
	}

	for _, bad := range []map[string]any{
		{"level": "read"},
		{"userId": 1, "groupId": g.ID, "level": "read"},
		{"groupId": g.ID, "level": "owner"},
		{"groupId": g.ID, "level": "none"},
	} {
		resp, _ := root.do("POST", fmt.Sprintf("/api/admin/shares/%d/acl", docs.ID), bad, nil)
		if resp.StatusCode != 400 {
			t.Errorf("ACL %v accepted with %d", bad, resp.StatusCode)
		}
	}

	root.json("POST", fmt.Sprintf("/api/admin/shares/%d/acl/remove", docs.ID), map[string]any{"groupId": g.ID}, 204, nil)
	resp, body = carol.do("GET", "/api/shares/docs/list/", nil, nil)
	expect(t, resp, body, 404, "share_not_found")
}

func TestWebShareCreationIsConfinedToShareRoots(t *testing.T) {
	// Without share roots, the web cannot publish folders at all.
	e := newEnv(t, nil)
	root := e.client().login("root")
	resp, body := root.do("POST", "/api/admin/shares", map[string]string{"name": "sys", "path": e.dir}, nil)
	expect(t, resp, body, 403, "share_roots_unset")

	allowed := t.TempDir()
	inside := filepath.Join(allowed, "team")
	os.Mkdir(inside, 0o755)
	e = newEnv(t, func(c *Config) { c.ShareRoots = []string{allowed} })
	root = e.client().login("root")

	var sh adminShareJSON
	root.json("POST", "/api/admin/shares", map[string]string{"name": "team", "path": inside}, 201, &sh)
	root.json("POST", "/api/admin/shares", map[string]string{"name": "all", "path": allowed}, 201, nil)

	outside := t.TempDir()
	for _, p := range []string{outside, filepath.Join(allowed, "..", filepath.Base(outside)), "relative/path", allowed + "-sibling"} {
		os.MkdirAll(allowed+"-sibling", 0o755)
		resp, body := root.do("POST", "/api/admin/shares", map[string]string{"name": "x", "path": p}, nil)
		if resp.StatusCode != 403 || errorCode(t, body) != "outside_share_roots" {
			t.Errorf("share at %q: %d %s, want 403 outside_share_roots", p, resp.StatusCode, body)
		}
	}
	os.WriteFile(filepath.Join(allowed, "file.txt"), []byte("x"), 0o644)
	resp, body = root.do("POST", "/api/admin/shares", map[string]string{"name": "f", "path": filepath.Join(allowed, "file.txt")}, nil)
	expect(t, resp, body, 400, "not_a_folder")

	// A link inside the root that points outside must not be followed out.
	// Windows needs privilege for a symlink but not for a junction.
	link := filepath.Join(allowed, "escape")
	err := os.Symlink(outside, link)
	if err != nil && runtime.GOOS == "windows" {
		err = exec.Command("cmd", "/c", "mklink", "/J", link, outside).Run()
	}
	if err != nil {
		t.Fatalf("cannot create a link for the test: %v", err)
	}
	resp, body = root.do("POST", "/api/admin/shares", map[string]string{"name": "esc", "path": link}, nil)
	expect(t, resp, body, 403, "outside_share_roots")

	root.json("DELETE", fmt.Sprintf("/api/admin/shares/%d", sh.ID), nil, 204, nil)
	if _, err := os.Stat(inside); err != nil {
		t.Fatal("deleting a share removed its folder")
	}
}

func TestAuditRecordsAndVerifies(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.client().login("alice")
	e.client().do("POST", "/api/login", map[string]string{"name": "alice", "password": "wrong password!"}, nil)
	alice.do("PUT", "/api/shares/docs/files/a.txt", strings.NewReader("a"), nil)
	alice.do("DELETE", "/api/shares/docs/files/a.txt", nil, nil)
	e.client().login("alice").do("GET", "/api/admin/users", nil, nil) // denied

	root := e.client().login("root")
	var got struct{ Events []auditJSON }
	root.json("GET", "/api/admin/audit?limit=50", nil, 200, &got)
	var seen []string
	for _, ev := range got.Events {
		seen = append(seen, ev.Action+"/"+ev.Outcome+"/"+ev.Actor+"/"+ev.Target)
	}
	joined := strings.Join(seen, "\n")
	for _, want := range []string{
		"login.password/ok/alice/",
		"login.password/denied/alice/",
		"file.upload/ok/alice/docs:a.txt",
		"file.delete/ok/alice/docs:a.txt",
		"admin.access/denied/alice//api/admin/users",
		"login.password/ok/root/",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("audit lacks %q; have:\n%s", want, joined)
		}
	}
	if got.Events[0].ID < got.Events[len(got.Events)-1].ID {
		t.Error("audit events are not newest first")
	}
	for _, ev := range got.Events {
		if ev.IP != "127.0.0.1" {
			t.Errorf("event %d has IP %q", ev.ID, ev.IP)
		}
	}
	if n, err := e.audit.Verify(context.Background()); err != nil || n != len(got.Events) {
		t.Fatalf("Verify = %d, %v; want %d events intact", n, err, len(got.Events))
	}
}
