package main

import (
	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"golang.org/x/sys/windows"
	"os"
)

func shutdownSignals() []os.Signal { return []os.Signal{os.Interrupt} }

// PowerShell can pass an ignored Ctrl+C attribute to a native child. Installing
// Go's handler does not clear that inherited process attribute. Reenable it only
// for our attached console; no-console SSH/file modes remain usable and this
// changes neither the parent console policy nor a machine/account setting.
func prepareSignals() error {
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	page, _, _ := kernel.NewProc("GetConsoleCP").Call()
	if page == 0 {
		return nil
	}
	enabled, _, _ := kernel.NewProc("SetConsoleCtrlHandler").Call(0, 0)
	if enabled == 0 {
		return cli.ErrInternal
	}
	return nil
}
