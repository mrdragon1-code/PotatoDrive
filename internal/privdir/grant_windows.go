//go:build windows

package privdir

import (
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// ServiceAccount is the account the Windows service runs as: a virtual
// account that exists only while the service is installed.
const ServiceAccount = `NT SERVICE\PotatoDrive`

// modify is what Explorer calls "Modify": read, write, run and delete, but
// not change permissions or take ownership.
const modify = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.FILE_GENERIC_EXECUTE | windows.DELETE

// ServiceSID returns the service account's SID, and false when the service
// is not installed (the account then does not exist).
func ServiceSID() (*windows.SID, bool) {
	sid, _, _, err := windows.LookupSID("", ServiceAccount)
	if err != nil {
		return nil, false
	}
	return sid, true
}

// Grant lets sid read and change everything in dir, including what is
// created there later. The folder's other entries, and whether it inherits
// from its parent, stay as they are. It refuses the folders TooBroad names.
func Grant(dir string, sid *windows.SID) error {
	if err := TooBroad(dir); err != nil {
		return err
	}
	return change(dir, sid, windows.GRANT_ACCESS)
}

// TooBroad refuses a folder that must never be handed to the service: the
// root of a drive, Windows itself, the program folders (the service's own
// program is there), ProgramData (its data is there), and the folder that
// holds everyone's profile, or anything that contains one of them. A
// person's own folder, such as C:\Users\anna\Photos, is fine.
func TooBroad(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	abs = filepath.Clean(abs)
	if filepath.Dir(abs) == abs || strings.EqualFold(abs, filepath.VolumeName(abs)+`\`) {
		return fmt.Errorf("%s is the root of a drive; share a folder inside it instead", abs)
	}
	type known struct {
		id     *windows.KNOWNFOLDERID
		inside bool // also refuse what is inside it
	}
	for _, k := range []known{
		{windows.FOLDERID_Windows, true},
		{windows.FOLDERID_ProgramFiles, true},
		{windows.FOLDERID_ProgramFilesX86, true},
		{windows.FOLDERID_ProgramData, true},
		{windows.FOLDERID_UserProfiles, false},
	} {
		p, err := windows.KnownFolderPath(k.id, 0)
		if err != nil || p == "" {
			continue
		}
		if within(p, abs) || (k.inside && within(abs, p)) {
			return fmt.Errorf("%s is or contains a system folder (%s); share a folder of your own instead", abs, p)
		}
	}
	return nil
}

// within says whether path is parent or below it, ignoring case as Windows does.
func within(path, parent string) bool {
	rel, err := filepath.Rel(parent, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, `..\`) && !filepath.IsAbs(rel)
}

// Revoke removes every entry for sid that was set on dir itself. Doing it
// twice, or on a folder that never had one, is harmless.
func Revoke(dir string, sid *windows.SID) error {
	return change(dir, sid, windows.REVOKE_ACCESS)
}

func change(dir string, sid *windows.SID, mode windows.ACCESS_MODE) error {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read the permissions of %s: %w", dir, err)
	}
	current, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read the permissions of %s: %w", dir, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	entry := windows.EXPLICIT_ACCESS{
		AccessMode: mode,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
	if mode == windows.GRANT_ACCESS {
		entry.AccessPermissions = modify
		entry.Inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	updated, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{entry}, current)
	if err != nil {
		return fmt.Errorf("change the permissions of %s: %w", dir, err)
	}
	// Say explicitly whether the folder keeps inheriting from its parent:
	// left unsaid, Windows would decide for us.
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, info, nil, nil, updated, nil); err != nil {
		return fmt.Errorf("change the permissions of %s: %w", dir, err)
	}
	return nil
}
