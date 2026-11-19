//go:build windows

package integration

import (
	"errors"
	"os/exec"
)

func p08SecurityProcess(cmd *exec.Cmd)    {}
func p08SecurityKill(cmd *exec.Cmd) error { return cmd.Process.Kill() }
func p08SecurityStop(cmd *exec.Cmd) error {
	return errors.New("security Docker launcher native macOS scope only")
}
