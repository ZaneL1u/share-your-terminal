package process

import (
	"golang.org/x/sys/unix"
	"os"
)

func getTermios(f *os.File) (*unix.Termios, error) {
	return unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
}
func setTermios(f *os.File, t *unix.Termios) error {
	return unix.IoctlSetTermios(int(f.Fd()), unix.TCSETS, t)
}

func extraModeCC(op byte) (int, bool) {
	if op == 16 {
		return unix.VSWTC, true
	}
	return 0, false
}
