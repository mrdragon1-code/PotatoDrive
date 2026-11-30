package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func decode(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("not JSON: %s", body)
	}
	return m
}

func TestServerInfoNeedsNoSignIn(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.Info = ServerInfo{Name: "casa.example.net", WebPort: "8443", SFTPPort: "2222",
			Fingerprint: "AA:BB", SelfSigned: true, Passkeys: true}
		c.DAV = http.NotFoundHandler()
	})
	resp, body := e.client().do("GET", "/api/server", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	m := decode(t, body)
	if m["name"] != "casa.example.net" || m["passkeys"] != true {
		t.Errorf("identity: %v", m)
	}
	if _, ok := m["version"]; ok {
		t.Errorf("the public answer names the program's version, which helps fingerprinting: %v", m)
	}
	if sftp := m["sftp"].(map[string]any); sftp["on"] != true || sftp["port"] != "2222" {
		t.Errorf("sftp: %v", sftp)
	}
	if dav := m["webdav"].(map[string]any); dav["on"] != true || dav["path"] != "/dav/" {
		t.Errorf("webdav: %v", dav)
	}
	if cert := m["certificate"].(map[string]any); cert["fingerprint"] != "AA:BB" || cert["selfSigned"] != true {
		t.Errorf("certificate: %v", cert)
	}
}

func TestServerInfoShowsServicesThatAreOff(t *testing.T) {
	e := newEnv(t, nil)
	_, body := e.client().do("GET", "/api/server", nil, nil)
	m := decode(t, body)
	if m["sftp"].(map[string]any)["on"] != false || m["webdav"].(map[string]any)["on"] != false || m["passkeys"] != false {
		t.Errorf("services reported on that are not: %v", m)
	}
}

func TestOverviewNeedsSignIn(t *testing.T) {
	e := newEnv(t, nil)
	resp, body := e.client().do("GET", "/api/overview", nil, nil)
	if resp.StatusCode != 401 || errorCode(t, body) != "unauthenticated" {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func docsID(t *testing.T, e *env) int64 {
	t.Helper()
	sh, err := e.st.ShareByName(context.Background(), "docs")
	if err != nil {
		t.Fatal(err)
	}
	return sh.ID
}

func TestOverviewOfAUser(t *testing.T) {
	e := newEnv(t, nil)
	id := docsID(t, e)
	now := time.Now()
	e.st.RecordSpace(context.Background(), now.AddDate(0, 0, -9), id, 100, 2)
	e.st.RecordSpace(context.Background(), now, id, 160, 3)

	alice := e.client().login("alice")
	e.client().login("bob") // someone else's activity
	resp, body := alice.do("GET", "/api/overview", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	m := decode(t, body)

	shares := m["shares"].([]any)
	if len(shares) != 1 {
		t.Fatalf("shares: %v", shares)
	}
	sh := shares[0].(map[string]any)
	if sh["name"] != "docs" || sh["level"] != "write" || sh["bytes"] != float64(160) || sh["files"] != float64(3) || sh["measured"] != true {
		t.Errorf("share: %v", sh)
	}
	if m["usedBytes"] != float64(160) || m["usedDeltaWeek"] != float64(60) {
		t.Errorf("used %v, delta %v; want 160 and 60", m["usedBytes"], m["usedDeltaWeek"])
	}
	if m["capacityBytes"].(float64) <= 0 || m["freeBytes"].(float64) <= 0 {
		t.Errorf("no room reported: %v", m)
	}
	if m["sharesNewMonth"] != float64(1) {
		t.Errorf("sharesNewMonth = %v, want 1", m["sharesNewMonth"])
	}
	if _, ok := m["signedIn"]; ok {
		t.Error("a user is told how many people are signed in")
	}
	acts := m["activity"].([]any)
	if len(acts) == 0 {
		t.Fatal("no activity")
	}
	for _, a := range acts {
		a := a.(map[string]any)
		if a["actor"] != "alice" {
			t.Errorf("another user's activity: %v", a)
		}
		if _, ok := a["ip"]; ok {
			t.Errorf("a user sees addresses: %v", a)
		}
	}
}

func TestOverviewWithoutHistoryHasNoDelta(t *testing.T) {
	e := newEnv(t, nil)
	e.st.RecordSpace(context.Background(), time.Now(), docsID(t, e), 50, 1)
	_, body := e.client().login("alice").do("GET", "/api/overview", nil, nil)
	m := decode(t, body)
	if _, ok := m["usedDeltaWeek"]; ok {
		t.Errorf("a change was reported with only one day of data: %v", m["usedDeltaWeek"])
	}
}

func TestOverviewDoesNotCompareWithADataPointThatIsTooOld(t *testing.T) {
	e := newEnv(t, nil)
	id := docsID(t, e)
	now := time.Now()
	// The scanner was off for a month: "since last week" would be a lie.
	e.st.RecordSpace(context.Background(), now.AddDate(0, 0, -30), id, 10, 1)
	e.st.RecordSpace(context.Background(), now, id, 500, 2)
	_, body := e.client().login("alice").do("GET", "/api/overview", nil, nil)
	m := decode(t, body)
	if _, ok := m["usedDeltaWeek"]; ok {
		t.Errorf("a month-old record was taken for last week's: %v", m["usedDeltaWeek"])
	}
	if m["usedBytes"] != float64(500) {
		t.Errorf("usedBytes = %v, want the latest record", m["usedBytes"])
	}
}

func TestOverviewMarksUnmeasuredShares(t *testing.T) {
	e := newEnv(t, nil)
	_, body := e.client().login("alice").do("GET", "/api/overview", nil, nil)
	sh := decode(t, body)["shares"].([]any)[0].(map[string]any)
	if sh["measured"] != false || sh["bytes"] != float64(0) {
		t.Errorf("share never measured: %v", sh)
	}
}

func TestOverviewOfSomeoneWithNoShares(t *testing.T) {
	e := newEnv(t, nil)
	e.st.RecordSpace(context.Background(), time.Now(), docsID(t, e), 160, 3)
	_, body := e.client().login("carol").do("GET", "/api/overview", nil, nil)
	m := decode(t, body)
	if n := len(m["shares"].([]any)); n != 0 {
		t.Errorf("carol sees %d shares", n)
	}
	if m["usedBytes"] != float64(0) || m["capacityBytes"] != float64(0) {
		t.Errorf("carol is told about space she has no share in: %v", m)
	}
}

func TestOverviewOfAnAdministrator(t *testing.T) {
	e := newEnv(t, nil)
	e.st.RecordSpace(context.Background(), time.Now(), docsID(t, e), 160, 3)
	e.client().login("alice")
	root := e.client().login("root")
	resp, body := root.do("GET", "/api/overview", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	m := decode(t, body)

	// The size of a share is a fact about the server, so root sees it, but
	// root has no level in it and cannot open its files.
	sh := m["shares"].([]any)[0].(map[string]any)
	if sh["name"] != "docs" || sh["level"] != "" || sh["bytes"] != float64(160) {
		t.Errorf("share: %v", sh)
	}
	if m["signedIn"].(float64) != 2 {
		t.Errorf("signedIn = %v, want 2 (alice and root)", m["signedIn"])
	}
	actors := map[string]bool{}
	sawIP := false
	for _, a := range m["activity"].([]any) {
		a := a.(map[string]any)
		actors[a["actor"].(string)] = true
		sawIP = sawIP || a["ip"] != nil
	}
	if !actors["alice"] || !actors["root"] || !sawIP {
		t.Errorf("an administrator should see everyone's activity with addresses: %v", m["activity"])
	}
	if resp, _ := root.do("GET", "/api/shares/docs/list/", nil, nil); resp.StatusCode != 404 {
		t.Errorf("root opened a share it has no access to: %d", resp.StatusCode)
	}
}

func TestSharesOnOneDiskCountItsRoomOnce(t *testing.T) {
	e := newEnv(t, nil)
	ctx := context.Background()
	second := filepath.Join(e.dir, "second")
	if err := os.Mkdir(second, 0o755); err != nil {
		t.Fatal(err)
	}
	sh, err := e.st.CreateShare(ctx, "second", second)
	if err != nil {
		t.Fatal(err)
	}
	root := e.client().login("root")
	_, body := root.do("GET", "/api/overview", nil, nil)
	both := decode(t, body)
	if n := len(both["shares"].([]any)); n != 2 {
		t.Fatalf("%d shares, want 2 (%d is the new one)", n, sh.ID)
	}
	// Both folders are under one temporary folder, hence on one volume.
	if err := e.st.DeleteShare(ctx, sh.ID); err != nil {
		t.Fatal(err)
	}
	_, body = root.do("GET", "/api/overview", nil, nil)
	one := decode(t, body)
	if both["capacityBytes"] != one["capacityBytes"] {
		t.Errorf("room counted twice: %v with two shares, %v with one", both["capacityBytes"], one["capacityBytes"])
	}
}

func TestSharesCarryAStableID(t *testing.T) {
	e := newEnv(t, nil)
	_, body := e.client().login("alice").do("GET", "/api/shares", nil, nil)
	sh := decode(t, body)["shares"].([]any)[0].(map[string]any)
	if sh["id"] != float64(docsID(t, e)) {
		t.Errorf("share: %v", sh)
	}
}

func TestInterfaceIsServedBesideTheAPI(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.UI = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<title>UI</title>"))
		})
	})
	c := e.client()
	resp, body := c.do("GET", "/files/docs", nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "UI") {
		t.Errorf("screen: %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Error("the interface is served without the content security policy")
	}
	resp, body = c.do("GET", "/api/nothing", nil, nil)
	if resp.StatusCode != 404 || errorCode(t, body) != "no_such_endpoint" {
		t.Errorf("unknown API path: %d %s", resp.StatusCode, body)
	}
}

func TestCreatingAShareTriggersAMeasurement(t *testing.T) {
	calls := 0
	roots := t.TempDir()
	e := newEnv(t, func(c *Config) {
		c.ShareRoots = []string{roots}
		c.ShareCreated = func() { calls++ }
	})
	sub := filepath.Join(roots, "new")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	root := e.client().login("root")
	resp, body := root.do("POST", "/api/admin/shares", map[string]string{"name": "new", "path": sub}, nil)
	if resp.StatusCode != 201 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if calls != 1 {
		t.Errorf("ShareCreated called %d times, want 1", calls)
	}
	// A refused creation must not trigger one.
	resp, _ = root.do("POST", "/api/admin/shares", map[string]string{"name": "new", "path": sub}, nil)
	if resp.StatusCode == 201 || calls != 1 {
		t.Errorf("duplicate share: %d, calls %d", resp.StatusCode, calls)
	}
}
