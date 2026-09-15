package bootstrap

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func p05ConsentNoTerminal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}

func p05ConsentVerifyAbsent() error {
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	var members [64]uint32
	n, _, _ := kernel.NewProc("GetConsoleProcessList").Call(uintptr(unsafe.Pointer(&members[0])), uintptr(len(members)))
	if n != 0 {
		// Detach only this independently verified exclusive self-child console.
		// Never touch a parent's console or one shared with any other process.
		if n != 1 || members[0] != windows.GetCurrentProcessId() {
			return errors.New("absent fixture console is shared")
		}
		ok, _, _ := kernel.NewProc("FreeConsole").Call()
		if ok == 0 {
			return errors.New("exclusive child console detach failed")
		}
	}
	for _, name := range []string{"CONIN$", "CONOUT$"} {
		f, err := os.OpenFile(name, os.O_RDWR, 0)
		if err == nil {
			var mode uint32
			modeErr := windows.GetConsoleMode(windows.Handle(f.Fd()), &mode)
			closeErr := f.Close()
			if modeErr == nil || closeErr != nil {
				return errors.New("absent child still has console modes or owned handle")
			}
		}
	}
	return nil
}
