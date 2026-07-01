package controller

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"time"
	"unsafe"
)

func privateSD() (*windows.SECURITY_DESCRIPTOR, error) {
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return nil, e
	}
	return windows.SecurityDescriptorFromString("O:" + u.User.Sid.String() + "D:P(A;OICI;FA;;;" + u.User.Sid.String() + ")")
}
func createPrivateDirectory(path string) error {
	sd, e := privateSD()
	if e != nil {
		return e
	}
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return e
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	return windows.CreateDirectory(p, &sa)
}
func protectFile(f *os.File) error {
	sd, e := privateSD()
	if e != nil {
		return e
	}
	owner, _, e := sd.Owner()
	if e != nil {
		return e
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	// Reopen the same kernel object, never its replaceable pathname. The initial
	// Go handle does not request WRITE_DAC/WRITE_OWNER, even with owner full access.
	reopen := windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")
	result, _, callErr := reopen.Call(f.Fd(), uintptr(windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER), uintptr(windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE), 0)
	h := windows.Handle(result)
	if h == windows.InvalidHandle {
		return callErr
	}
	defer windows.CloseHandle(h)
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, acl, nil)
}
func checkPermissions(path string, info os.FileInfo, dir bool) error {
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return ErrPrivate
	}
	attrs, e := windows.GetFileAttributes(p)
	if e != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ErrPrivate
	}
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return ErrPrivate
	}
	return validateDescriptor(sd, dir)
}
func validateDescriptor(sd *windows.SECURITY_DESCRIPTOR, dir bool) error {
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return ErrPrivate
	}
	owner, _, e := sd.Owner()
	if e != nil || !owner.Equals(user.User.Sid) {
		return ErrPrivate
	}
	control, _, e := sd.Control()
	if e != nil || dir && control&windows.SE_DACL_PROTECTED == 0 {
		return ErrPrivate
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil {
		return ErrPrivate
	}
	ownAllow := false
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return ErrPrivate
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return ErrPrivate
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(user.User.Sid) && !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return ErrPrivate
		}
		if sid.Equals(user.User.Sid) && ace.Mask&windows.FILE_GENERIC_READ == windows.FILE_GENERIC_READ {
			ownAllow = true
		}
	}
	if !ownAllow {
		return ErrPrivate
	}
	return nil
}

func checkOpenFile(f *os.File, _ os.FileInfo) error {
	h := windows.Handle(f.Fd())
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ErrPrivate
	}
	sd, e := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return ErrPrivate
	}
	return validateDescriptor(sd, false)
}

func openPrivateRead(r *os.Root, name string) (*os.File, error) { return r.Open(name) }

// Windows can transiently reject cwd/log operations after the job reports
// zero active processes and the root is joined. Retry only the OS
// sharing conflict, never permissions, replacements or other failures. This is
// a 250ms local I/O cleanup bound, not a session deadline.
func retryPrivateSharing(action func() error) error {
	return retryPrivateSharingUntil(action, time.Now().Add(250*time.Millisecond), time.Now, time.Sleep)
}
func retryPrivateSharingUntil(action func() error, deadline time.Time, now func() time.Time, pause func(time.Duration)) error {
	for {
		err := action()
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || !now().Before(deadline) {
			return err
		}
		pause(time.Millisecond)
	}
}
func privateReadStat(r *os.Root, name string) (info os.FileInfo, err error) {
	err = retryPrivateSharing(func() error { var e error; info, e = r.Lstat(name); return e })
	return info, err
}
func removePrivateDirectory(path string, identity os.FileInfo) error {
	return retryPrivateSharing(func() error {
		current, e := os.Lstat(path)
		if e != nil || !os.SameFile(identity, current) || CheckDirectory(path) != nil {
			return ErrPrivate
		}
		return os.Remove(path)
	})
}
