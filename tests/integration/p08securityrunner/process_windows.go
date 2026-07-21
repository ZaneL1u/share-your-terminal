//go:build windows

package main

import (
	"os/exec"
)

// The actual Docker producer is selected only on the macOS validation host.
func ownProcess(cmd *exec.Cmd) {}
