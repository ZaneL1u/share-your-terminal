//go:build !windows

package transfer

import (
	"os"
	"path/filepath"
	"syscall"
)

// Nonblocking acquisition prevents a replaced path/FIFO from hanging admission.
// The descriptor is accepted only after fstat confirms a regular file.
const nonblockingOpen = syscall.O_NONBLOCK

func nativePath(p string) string { return filepath.FromSlash(p) }

func validateWirePath(p string) error { return nil }

func openTransferFile(path string, flags int, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flags|nonblockingOpen, mode)
}
