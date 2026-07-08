package process

import (
	"golang.org/x/sys/unix"
	"os"
)

func getTermios(f *os.File) (*unix.Termios, error) {
	return unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
}
func setTermios(f *os.File, t *unix.Termios) error {
	return unix.IoctlSetTermios(int(f.Fd()), unix.TIOCSETA, t)
}

func extraModeCC(op byte) (int, bool) {
	switch op {
	case 11:
		return unix.VDSUSP, true
	case 17:
		return unix.VSTATUS, true
	}
	return 0, false
}
