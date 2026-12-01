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

func daclOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// grants says whether an entry of the folder's access list allows full
// control to sid. It compares the accounts themselves: the text form of the
// list writes some accounts with a short alias (LA for the machine's built-in
// administrator, which is the account CI runs as), not their number.
func grants(t *testing.T, path string, sid *windows.SID) bool {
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
		const fileAllAccess = 0x1f01ff // FA in the text form
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask&fileAllAccess != fileAllAccess {
			continue
		}
		// #nosec G103 -- the account follows the entry's header, as Windows lays it out
		if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(sid) {
			return true
		}
	}
	return false
}

// Broad groups that must never keep access: Everyone, Users, Authenticated
// Users, Interactive, Guests.
var broad = []string{";;;WD)", ";;;BU)", ";;;AU)", ";;;IU)", ";;;BG)"}

func TestRestrictRemovesBroadAccess(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	os.MkdirAll(filepath.Join(dir, "tls"), 0o700)
	os.WriteFile(filepath.Join(dir, "secret.key"), []byte("k"), 0o600)
	os.WriteFile(filepath.Join(dir, "tls", "key.pem"), []byte("k"), 0o600)

	// Start from a deliberately open folder, as under ProgramData.
	open, _ := windows.SecurityDescriptorFromString("D:(A;OICI;FA;;;WD)(A;OICI;FA;;;BU)")
	openDACL, _, _ := open.DACL()
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, openDACL, nil); err != nil {
		t.Fatal(err)
	}

	if err := Restrict(dir); err != nil {
		t.Fatal(err)
	}
	user, _ := windows.GetCurrentProcessToken().GetTokenUser()
	me := user.User.Sid.String()
	for _, p := range []string{dir, filepath.Join(dir, "secret.key"), filepath.Join(dir, "tls"), filepath.Join(dir, "tls", "key.pem")} {
		d := daclOf(t, p)
		for _, b := range broad {
			if strings.Contains(d, b) {
				t.Errorf("%s still grants a broad group (%s): %s", p, b, d)
			}
		}
		if !grants(t, p, user.User.Sid) {
			t.Errorf("%s does not grant the current account (%s): %s", p, me, d)
		}
	}
	if !strings.HasPrefix(daclOf(t, dir), "D:P") {
		t.Errorf("the data folder still inherits from its parent: %s", daclOf(t, dir))
	}
	// The server can still use its files.
	if _, err := os.ReadFile(filepath.Join(dir, "tls", "key.pem")); err != nil {
		t.Fatalf("the current account lost access: %v", err)
	}
}
