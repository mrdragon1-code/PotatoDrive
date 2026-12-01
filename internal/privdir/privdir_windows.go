//go:build windows

package privdir

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// restrict replaces the folder's access list with a protected one that does
// not inherit from the parent (ProgramData lets every local user read) and
// grants full control to SYSTEM, the Administrators group, the current
// account and, when the Windows service is installed, its account (so that an
// administrator using the command line does not lock the service out). The
// entries are inheritable, and Windows applies them to the files and folders
// already inside.
func restrict(dir string) error {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("privdir: current account: %w", err)
	}
	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + user.User.Sid.String() + ")"
	if svc, ok := ServiceSID(); ok && !svc.Equals(user.User.Sid) {
		sddl += "(A;OICI;FA;;;" + svc.String() + ")"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("privdir: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("privdir: %w", err)
	}
	err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		return fmt.Errorf("privdir: set permissions on %s: %w", dir, err)
	}
	return nil
}
