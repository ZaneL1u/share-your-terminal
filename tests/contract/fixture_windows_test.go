//go:build windows

package contract_test

import (
	"golang.org/x/sys/windows"
	"testing"
)

// Test directories must not inherit the host's temporary-directory DACL.
// OI/CI allow newly created config, sidecar lock and staging files to inherit
// only the current user's full access. This changes fixtures, never policy.
func privateDirectory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, user.User.Sid, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	actual, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := actual.Owner()
	if err != nil || !owner.Equals(user.User.Sid) {
		t.Fatal("fixture is not owned by current user", err)
	}
	control, _, err := actual.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("fixture DACL is not protected", err)
	}
	t.Logf("private fixture: owner=current-user protected=true descriptor=%s", actual.String())
	return dir
}
