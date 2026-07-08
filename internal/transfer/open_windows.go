package transfer

import (
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const nonblockingOpen = 0

// Native procedure bindings are immutable and initialize once, thread-safely.
var transferKernel32 = windows.NewLazySystemDLL("kernel32.dll")
var transferGetHandleInformation = transferKernel32.NewProc("GetHandleInformation")

// The library uses POSIX wire roots. Windows drive paths can be prefixed by its
// start directory; a drive colon cannot be a normal Windows component. Resolve
// the last explicit drive root, including the interoperable /C:/path form.
func nativePath(p string) string {
	for i := len(p) - 4; i >= 0; i-- {
		if p[i] == '/' && ((p[i+1] >= 'A' && p[i+1] <= 'Z') || (p[i+1] >= 'a' && p[i+1] <= 'z')) && p[i+2] == ':' && p[i+3] == '/' {
			p = p[i+1:]
			break
		}
	}
	if strings.HasPrefix(p, "/\\") {
		p = p[1:]
	}
	return filepath.FromSlash(p)
}

func validateWirePath(p string) error {
	p = strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(p, "//./") || strings.HasPrefix(p, "//?/") {
		return ErrBoundary
	}
	if len(p) >= 2 && p[1] == ':' && (len(p) < 3 || p[2] != '/') {
		return ErrBoundary
	}
	return nil
}

// openTransferFile follows the pinned Go Open creation/mode semantics for the
// accepted SFTP flags, adding delete sharing at original acquisition. ReOpenFile
// cannot preserve a newly-created readonly file's original write handle.
func openTransferFile(path string, flags int, mode os.FileMode) (*os.File, error) {
	if flags & ^(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_EXCL|os.O_TRUNC) != 0 {
		return nil, ErrBoundary
	}
	name, err := transferWindowsPath(path)
	if err != nil {
		return nil, err
	}
	encoded, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.GENERIC_READ)
	switch flags & (os.O_WRONLY | os.O_RDWR) {
	case os.O_WRONLY:
		access = windows.GENERIC_WRITE
	case os.O_RDWR:
		access |= windows.GENERIC_WRITE
	}
	if flags&os.O_CREATE != 0 {
		access |= windows.GENERIC_WRITE
	}
	attributes := uint32(windows.FILE_ATTRIBUTE_NORMAL)
	if mode&0200 == 0 {
		attributes = windows.FILE_ATTRIBUTE_READONLY
	}
	if flags&(os.O_WRONLY|os.O_RDWR) == 0 {
		attributes |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	creation := uint32(windows.OPEN_EXISTING)
	if flags&(os.O_CREATE|os.O_EXCL) == (os.O_CREATE | os.O_EXCL) {
		creation = windows.CREATE_NEW
		attributes |= windows.FILE_FLAG_OPEN_REPARSE_POINT
	} else if flags&os.O_CREATE != 0 {
		creation = windows.OPEN_ALWAYS
	}
	handle, err := windows.CreateFile(encoded, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, creation, attributes, 0)
	if err != nil {
		return nil, err
	}
	current := os.NewFile(uintptr(handle), path)
	info, err := current.Stat()
	handleFlags, flagsErr := transferHandleFlags(handle)
	if err != nil || flagsErr != nil || handleFlags&windows.HANDLE_FLAG_INHERIT != 0 {
		current.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrBoundary
	}
	// The common handler rejects nonregular descriptors. Never truncate them.
	if !info.Mode().IsRegular() {
		return current, nil
	}
	// Like pinned Go Open, avoid CREATE_ALWAYS replacing readonly identities;
	// truncate the already-owned regular descriptor after successful acquisition.
	if flags&os.O_TRUNC != 0 {
		if err := current.Truncate(0); err != nil {
			current.Close()
			return nil, err
		}
	}
	return current, nil
}

// Preserve DOS resolution for short names and extended DOS/UNC long paths.
func transferWindowsPath(path string) (string, error) {
	if path == "" {
		return "", windows.ERROR_FILE_NOT_FOUND
	}
	full, err := syscall.FullPath(path)
	if err != nil {
		return "", err
	}
	if len(full) < 248 || strings.HasPrefix(full, `\\?\`) || strings.HasPrefix(full, `\\.\`) || strings.HasPrefix(full, `\??\`) {
		return path, nil
	}
	if strings.HasPrefix(full, `\\`) {
		return `\\?\UNC\` + full[2:], nil
	}
	return `\\?\` + full, nil
}

func transferHandleFlags(handle windows.Handle) (uint32, error) {
	var flags uint32
	ok, _, err := transferGetHandleInformation.Call(uintptr(handle), uintptr(unsafe.Pointer(&flags)))
	if ok == 0 {
		return 0, err
	}
	return flags, nil
}
