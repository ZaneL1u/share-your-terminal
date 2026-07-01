//go:build !windows

package controller

import (
	"os/exec"
	"sync"
	"syscall"
)

// StartManagedUnix retains the unreaped direct-child group identity until group
// termination. The caller supplies Setpgid or Setsid/Setctty and owns its pipes.
// Signal cannot target a recycled PID after shutdown starts. Wait exactly once.
func StartManagedUnix(cmd *exec.Cmd) (stop func() error, wait func() error, signal func(syscall.Signal) error, err error) {
	var mu sync.Mutex
	stopped := false
	var stopErr error
	stop = func() error {
		mu.Lock()
		defer mu.Unlock()
		if !stopped {
			stopped = true
			stopErr = terminateOwnedGroup(cmd.Process.Pid)
		}
		return stopErr
	}
	signal = func(s syscall.Signal) error {
		mu.Lock()
		defer mu.Unlock()
		if stopped {
			return ErrPrivate
		}
		return syscall.Kill(-cmd.Process.Pid, s)
	}
	if err = cmd.Start(); err != nil {
		return nil, nil, nil, err
	}
	wait, err = prepareSubprocessWait(cmd, stop)
	if err != nil {
		_ = stop()
		_ = cmd.Wait()
		return nil, nil, nil, ErrPrivate
	}
	return
}
