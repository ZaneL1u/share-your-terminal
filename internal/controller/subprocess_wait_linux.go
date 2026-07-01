package controller

import (
	"golang.org/x/sys/unix"
	"os/exec"
	"syscall"
)

func prepareSubprocessWait(cmd *exec.Cmd, stop func() error) (func() error, error) {
	return func() error {
		var info unix.Siginfo
		var err error
		for {
			err = unix.Waitid(unix.P_PID, cmd.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
			if err != unix.EINTR {
				break
			}
		}
		stopErr := stop()
		waitErr := cmd.Wait()
		if err != nil || stopErr != nil {
			return ErrPrivate
		}
		return waitErr
	}, nil
}

func terminateOwnedGroup(pid int) error {
	if pid <= 1 {
		return ErrPrivate
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
		return ErrPrivate
	}
	return nil
}
