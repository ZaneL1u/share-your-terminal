//go:build windows

package integration

import (
	"errors"

	"golang.org/x/sys/windows"
)

// Real Winsock codes. Go's synthetic POSIX errno constants on Windows are not
// what the network stack returns, so they are deliberately not matched here.
func shutdownRefusedError(e error) bool { return errors.Is(e, windows.WSAECONNREFUSED) }

func shutdownResetError(e error) bool {
	return errors.Is(e, windows.WSAECONNRESET) || errors.Is(e, windows.WSAECONNABORTED)
}
