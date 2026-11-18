package integration

import (
	"errors"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"
)

func frozenUnsafe(t *testing.T, file string, directory bool) {
	t.Helper()
	if directory {
		file = filepath.Dir(file)
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	mustFrozen(t, e)
	sd, e := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;GR;;;WD)")
	mustFrozen(t, e)
	acl, _, e := sd.DACL()
	mustFrozen(t, e)
	mustFrozen(t, windows.SetNamedSecurityInfo(file, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil))
	actual, e := windows.GetNamedSecurityInfo(file, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	mustFrozen(t, e)
	actualACL, _, e := actual.DACL()
	mustFrozen(t, e)
	found := false
	for i := uint32(0); i < uint32(actualACL.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		mustFrozen(t, windows.GetAce(actualACL, i, &ace))
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE && sid.IsWellKnown(windows.WinWorldSid) && ace.Mask&(windows.GENERIC_READ|windows.FILE_READ_DATA) != 0 && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 {
			found = true
		}
	}
	if !found {
		t.Fatal("effective Everyone read ACL not applied")
	}
}
func frozenJunction(t *testing.T, link, target string) {
	t.Helper()
	c := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target)
	if c.Run() != nil {
		t.Fatal("real junction fixture unavailable")
	}
	p, e := windows.UTF16PtrFromString(link)
	mustFrozen(t, e)
	attrs, e := windows.GetFileAttributes(p)
	mustFrozen(t, e)
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		t.Fatal("junction fixture is not reparse")
	}
}
func frozenLeafLink(t *testing.T, root string) {
	t.Helper()
	mustFrozen(t, os.Remove(filepath.Join(root, "go.mod")))
	target := filepath.Join(filepath.Dir(root), "outside")
	mustFrozen(t, os.Mkdir(target, 0700))
	frozenJunction(t, filepath.Join(root, "go.mod"), target)
}
func frozenAncestorLink(t *testing.T, root string, c *checkresult.FrozenContext) {
	t.Helper()
	target := filepath.Join(filepath.Dir(root), "outside")
	mustFrozen(t, os.Mkdir(target, 0700))
	mustFrozen(t, os.Rename(filepath.Join(root, "go.mod"), filepath.Join(target, "go.mod")))
	frozenJunction(t, filepath.Join(root, "dir"), target)
	c.Files[0].Path = "dir/go.mod"
}
func frozenReplaceParent(t *testing.T, root string) {
	t.Helper()
	pin, e := os.OpenRoot(root)
	mustFrozen(t, e)
	e = os.Rename(root, root+"-active")
	if e == nil {
		mustFrozen(t, pin.Close())
		mustFrozen(t, os.Rename(root+"-active", root+"-old"))
	} else {
		if !errors.Is(e, windows.ERROR_SHARING_VIOLATION) && !errors.Is(e, windows.ERROR_ACCESS_DENIED) {
			t.Fatal("active pin rename failed outside expected sharing/access boundary")
		}
		original, statErr := pin.Stat(".")
		mustFrozen(t, statErr)
		current, statErr := os.Stat(root)
		mustFrozen(t, statErr)
		if !os.SameFile(original, current) {
			t.Fatal("failed active-pin rename changed root identity")
		}
		t.Log("active Windows root pin prevented rename with sharing/access boundary")
		mustFrozen(t, pin.Close())
		mustFrozen(t, os.Rename(root, root+"-old"))
	}
	mustFrozen(t, os.Mkdir(root, 0700))
	mustFrozen(t, os.WriteFile(filepath.Join(root, "go.mod"), []byte("module frozen\n"), 0600))
}
