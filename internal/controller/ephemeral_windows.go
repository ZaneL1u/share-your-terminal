package controller

import (
	"golang.org/x/sys/windows"
	"os"
)

func pinEphemeral(root *os.Root, _ string) (*os.File, error) {
	f, e := root.Open("command")
	if e != nil {
		return nil, e
	}
	defer f.Close()
	reopen := windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")
	result, _, callErr := reopen.Call(f.Fd(), uintptr(windows.GENERIC_READ), uintptr(windows.FILE_SHARE_READ), uintptr(windows.FILE_FLAG_OPEN_REPARSE_POINT))
	h := windows.Handle(result)
	if h == windows.InvalidHandle {
		return nil, callErr
	}
	return os.NewFile(uintptr(h), "command"), nil
}
