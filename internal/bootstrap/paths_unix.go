//go:build !windows

package bootstrap

import (
	"os"
	"os/exec"
	"syscall"
)

// checkPath validates entries syt itself created inside the cache root: they
// must be owned by the current user and closed to group/other.
func checkPath(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeSymlink != 0 || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 {
		return ErrPath
	}
	return nil
}
func executable(f *os.File) error { return f.Chmod(0700) }
func syncDirectory(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return ErrPath
	}
	defer f.Close()
	return f.Sync()
}

func interruptChild(cmd *exec.Cmd) error { return cmd.Process.Signal(os.Interrupt) }

func childExitCode(e *exec.ExitError) int {
	if status, ok := e.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return e.ExitCode()
}
