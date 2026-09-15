//go:build !windows

package bootstrap

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func p05ConsentNoTerminal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func p05ConsentVerifyAbsent() error {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err == nil {
		f.Close()
		return errors.New("isolated child still owns a terminal")
	}
	return nil
}
