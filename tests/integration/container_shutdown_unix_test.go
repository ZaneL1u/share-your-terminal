//go:build !windows

package integration

import (
	"errors"
	"syscall"
)

// POSIX errno values only; Windows WSA codes are classified separately.
func shutdownRefusedError(e error) bool { return errors.Is(e, syscall.ECONNREFUSED) }

func shutdownResetError(e error) bool {
	return errors.Is(e, syscall.ECONNRESET) || errors.Is(e, syscall.ECONNABORTED) || errors.Is(e, syscall.EPIPE)
}
