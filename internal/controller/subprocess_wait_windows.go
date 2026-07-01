package controller

import (
	"errors"
	"golang.org/x/sys/windows"
	"os/exec"
)

func prepareSubprocessWait(cmd *exec.Cmd, stop func() error) (func() error, error) {
	// os.Process still owns its handle here: the PID cannot identify a replacement
	// process until that object is released. Retain the same kernel object before
	// the sole Cmd.Wait can release it. Never poll a PID after waiting.
	if cmd.Process == nil {
		return nil, ErrPrivate
	}
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
	if err != nil {
		return nil, ErrPrivate
	}
	return func() error {
		state, waitErr := windows.WaitForSingleObject(process, windows.INFINITE)
		closeErr := windows.CloseHandle(process)
		// Descendants can inherit both output pipes after the direct process exits.
		// Terminate and verify the owned Job before Cmd.Wait joins those pipe readers.
		stopErr := stop()
		exitErr := cmd.Wait()
		if waitErr != nil || state != windows.WAIT_OBJECT_0 || closeErr != nil || stopErr != nil {
			return errors.Join(exitErr, ErrPrivate)
		}
		return exitErr
	}, nil
}
