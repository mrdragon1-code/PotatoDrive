//go:build windows

package privdir

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func networkService(t *testing.T) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(windows.WinNetworkServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

// entriesFor counts the entries for sid in path's list, and how many of them
// were inherited from a parent.
func entriesFor(t *testing.T, path string, sid *windows.SID) (explicit, inherited int, mask windows.ACCESS_MASK) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			t.Fatal(err)
		}
		// #nosec G103 -- the account follows the entry's header, as Windows lays it out
		if !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(sid) {
			continue
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			inherited++
		} else {
			explicit++
			mask = ace.Mask
		}
	}
	return explicit, inherited, mask
}

func TestGrantReachesWhatIsInsideAndRevokeTakesItBack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "photos")
	if err := os.MkdirAll(filepath.Join(dir, "2026"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "2026", "a.jpg")
	if err := os.WriteFile(old, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	sid := networkService(t)

	if err := Grant(dir, sid); err != nil {
		t.Fatal(err)
	}
	if n, _, mask := entriesFor(t, dir, sid); n != 1 || mask&modify != modify || mask&windows.WRITE_DAC != 0 {
		t.Fatalf("after Grant the folder has %d entries for the account, mask %#x: %s", n, mask, daclOf(t, dir))
	}
	// What was already there, and what comes later, both inherit it.
	newer := filepath.Join(dir, "2026", "b.jpg")
	if err := os.WriteFile(newer, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{old, newer, filepath.Join(dir, "2026")} {
		if _, inh, _ := entriesFor(t, p, sid); inh == 0 {
			t.Errorf("%s did not inherit the entry: %s", p, daclOf(t, p))
		}
	}
	// Twice is the same as once.
	if err := Grant(dir, sid); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := entriesFor(t, dir, sid); n != 1 {
		t.Fatalf("a second Grant left %d entries", n)
	}

	if err := Revoke(dir, sid); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, old, newer} {
		if n, inh, _ := entriesFor(t, p, sid); n+inh != 0 {
			t.Errorf("%s still has the account after Revoke: %s", p, daclOf(t, p))
		}
	}
	if err := Revoke(dir, sid); err != nil {
		t.Fatalf("a second Revoke failed: %v", err)
	}
}

func TestGrantKeepsWhetherTheFolderInherits(t *testing.T) {
	sid := networkService(t)
	for _, protected := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "share")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if protected {
			if err := Restrict(dir); err != nil {
				t.Fatal(err)
			}
		}
		before := strings.HasPrefix(daclOf(t, dir), "D:P")
		if before != protected {
			t.Fatalf("setup: protected=%v but %s", protected, daclOf(t, dir))
		}
		if err := Grant(dir, sid); err != nil {
			t.Fatal(err)
		}
		if got := strings.HasPrefix(daclOf(t, dir), "D:P"); got != protected {
			t.Errorf("Grant changed whether the folder inherits (was %v): %s", protected, daclOf(t, dir))
		}
		if err := Revoke(dir, sid); err != nil {
			t.Fatal(err)
		}
		if got := strings.HasPrefix(daclOf(t, dir), "D:P"); got != protected {
			t.Errorf("Revoke changed whether the folder inherits (was %v): %s", protected, daclOf(t, dir))
		}
	}
}

func TestGrantRefusesFoldersThatAreTooBroad(t *testing.T) {
	win := os.Getenv("SystemRoot")
	pf := os.Getenv("ProgramFiles")
	pd := os.Getenv("ProgramData")
	users := filepath.Dir(os.Getenv("USERPROFILE"))
	for _, dir := range []string{
		`C:\`, `D:\`, `c:\`,
		win, filepath.Join(win, "System32"),
		pf, filepath.Join(pf, "PotatoDrive"),
		pd, filepath.Join(pd, "PotatoDrive"),
		users,
	} {
		if err := TooBroad(dir); err == nil {
			t.Errorf("%s was accepted", dir)
		}
		if err := Grant(dir, networkService(t)); err == nil {
			t.Errorf("Grant on %s succeeded", dir)
		}
	}
	for _, dir := range []string{
		t.TempDir(),
		filepath.Join(os.Getenv("USERPROFILE"), "Pictures"),
		`D:\Shares\photos`,
	} {
		if err := TooBroad(dir); err != nil {
			t.Errorf("%s was refused: %v", dir, err)
		}
	}
}
