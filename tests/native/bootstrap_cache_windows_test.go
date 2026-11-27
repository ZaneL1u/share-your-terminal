package native_test

import (
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"testing"
	"unsafe"
)

func nativeOccupiedAssertion(t *testing.T, path string) {
	t.Helper()
	if e := os.Remove(path); e == nil {
		t.Fatal("Windows running-binary deletion allowed")
	}
	if _, e := os.Stat(path); e != nil {
		t.Fatal("occupied binary damaged")
	}
}

func queueNativeNonKeyEvent() error {
	p, e := windows.UTF16PtrFromString("CONIN$")
	if e != nil {
		return e
	}
	h, e := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if e != nil {
		return e
	}
	defer windows.CloseHandle(h)
	var record [20]byte
	*(*uint16)(unsafe.Pointer(&record[0])) = 0x10
	*(*uint32)(unsafe.Pointer(&record[4])) = 1
	var count uint32
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("WriteConsoleInputW")
	ok, _, e := proc.Call(uintptr(h), uintptr(unsafe.Pointer(&record[0])), 1, uintptr(unsafe.Pointer(&count)))
	if ok == 0 || count != 1 {
		return fmt.Errorf("synthetic non-key event failed: %v", e)
	}
	return nil
}
