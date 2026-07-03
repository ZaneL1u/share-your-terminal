package config

import (
	"golang.org/x/sys/windows"
	"os"
	"unsafe"
)

func secureDescriptor(path string) (*windows.SECURITY_DESCRIPTOR, error) {
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return nil, e
	}
	owner, _, e := sd.Owner()
	if e != nil {
		return nil, e
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return nil, e
	}
	if !owner.Equals(user.User.Sid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return nil, storageError()
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil {
		return nil, storageError()
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if e = windows.GetAce(acl, i, &ace); e != nil {
			return nil, e
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return nil, storageError()
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(user.User.Sid) && !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return nil, storageError()
		}
	}
	return sd, nil
}
func checkDirectory(path string) error {
	info, e := os.Lstat(path)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return storageError()
	}
	_, e = secureDescriptor(path)
	return e
}
func readPermissions(path string, info os.FileInfo) (Permissions, error) {
	sd, e := secureDescriptor(path)
	if e != nil {
		return Permissions{}, e
	}
	return Permissions{Security: sd.String()}, nil
}
func preservePermissions(path string, p Permissions) error {
	sd, e := windows.SecurityDescriptorFromString(p.Security)
	if e != nil {
		return e
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	control, _, e := sd.Control()
	if e != nil {
		return e
	}
	protection := windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	if control&windows.SE_DACL_PROTECTED != 0 {
		protection = windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	owner, _, e := sd.Owner()
	if e != nil {
		return e
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.SECURITY_INFORMATION(protection), owner, nil, acl, nil)
}
func atomicReplace(from, to string) error {
	a, e := windows.UTF16PtrFromString(from)
	if e != nil {
		return e
	}
	b, e := windows.UTF16PtrFromString(to)
	if e != nil {
		return e
	}
	return windows.MoveFileEx(a, b, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

// Windows has no supported unprivileged POSIX directory-fsync equivalent. The
// same-volume replacement above uses the native WRITE_THROUGH completion request.
// This hook is the injected post-visibility durability boundary on Windows; it
// cannot promise power-loss survival beyond the filesystem/OS API guarantee.
func syncDirectory(string) error { return nil }
func tryLock(f *os.File) (bool, error) {
	var o windows.Overlapped
	e := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &o)
	if e == windows.ERROR_LOCK_VIOLATION {
		return false, nil
	}
	return e == nil, e
}
func unlockFile(f *os.File) {
	var o windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &o)
}
