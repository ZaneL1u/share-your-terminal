package controller

import "os/exec"

// StartOpenSSH starts an isolated, owned client process tree. The caller must
// invoke wait exactly once, including after stop. On Unix wait retains the direct
// child's PID until group termination; descendants are terminated, not reaped by
// this parent. stop is idempotent and may run concurrently with wait.
func StartOpenSSH(cmd *exec.Cmd) (stop func() error, wait func() error, err error) {
	stop, start, err := subprocess(cmd)
	if err != nil {
		return nil, nil, err
	}
	if cmd.Cancel != nil {
		cmd.Cancel = stop
	}
	if err = start(); err != nil {
		_ = stop()
		return nil, nil, err
	}
	wait, err = prepareSubprocessWait(cmd, stop)
	if err != nil {
		_ = stop()
		_ = cmd.Wait()
		return nil, nil, ErrPrivate
	}
	return stop, wait, nil
}
