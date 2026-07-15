package bootstrap

import (
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"unsafe"
)

// checkPath validates entries syt itself created inside the cache root: they
// must be owned by the current user with a protected owner-only DACL.
func checkPath(path string, info os.FileInfo) error {
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return ErrPath
	}
	a, e := windows.GetFileAttributes(p)
	if e != nil || a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ErrPath
	}
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return ErrPath
	}
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return ErrPath
	}
	owner, _, e := sd.Owner()
	if e != nil {
		return ErrPath
	}
	if !owner.Equals(u.User.Sid) {
		return ErrPath
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil {
		return ErrPath
	}
	control, _, e := sd.Control()
	if e != nil || info.IsDir() && control&windows.SE_DACL_PROTECTED == 0 {
		return ErrPath
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return ErrPath
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return ErrPath
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(u.User.Sid) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			continue
		}
		return ErrPath
	}
	return nil
}
func executable(*os.File) error  { return nil }
func syncDirectory(string) error { return nil }

func interruptChild(cmd *exec.Cmd) error { return cmd.Process.Kill() }

func childExitCode(e *exec.ExitError) int { return e.ExitCode() }
