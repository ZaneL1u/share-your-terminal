//go:build !windows

package controller

import (
	"os/exec"
	"sync"
	"syscall"
)

func subprocess(cmd *exec.Cmd) (func() error, func() error, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var once sync.Once
	var result error
	closeTree := func() error {
		once.Do(func() {
			if cmd.Process != nil {
				if e := terminateOwnedGroup(cmd.Process.Pid); e != nil {
					result = ErrPrivate
				}
			}
		})
		return result
	}
	return closeTree, cmd.Start, nil
}
