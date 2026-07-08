//go:build !windows

package process

import (
	"golang.org/x/sys/unix"
	"os"
)

func applyModes(f *os.File, m map[byte]uint32) error {
	t, e := getTermios(f)
	if e != nil {
		return e
	}
	for op, v := range m {
		if !ValidMode(op, v) {
			return ErrUnsupported
		}
		if cc, ok := modeCC(op); ok {
			t.Cc[cc] = uint8(v)
			continue
		}
		flag, kind := modeFlag(op)
		if flag != 0 {
			switch kind {
			case 'i':
				if v != 0 {
					t.Iflag |= flag
				} else {
					t.Iflag &^= flag
				}
			case 'l':
				if v != 0 {
					t.Lflag |= flag
				} else {
					t.Lflag &^= flag
				}
			case 'o':
				if v != 0 {
					t.Oflag |= flag
				} else {
					t.Oflag &^= flag
				}
			case 'c':
				if v != 0 {
					t.Cflag |= flag
				} else {
					t.Cflag &^= flag
				}
			}
		}
	}
	return setTermios(f, t)
}
func modeCC(op byte) (int, bool) {
	switch op {
	case 1:
		return unix.VINTR, true
	case 2:
		return unix.VQUIT, true
	case 3:
		return unix.VERASE, true
	case 4:
		return unix.VKILL, true
	case 5:
		return unix.VEOF, true
	case 6:
		return unix.VEOL, true
	case 7:
		return unix.VEOL2, true
	case 8:
		return unix.VSTART, true
	case 9:
		return unix.VSTOP, true
	case 10:
		return unix.VSUSP, true
	case 12:
		return unix.VREPRINT, true
	case 13:
		return unix.VWERASE, true
	case 14:
		return unix.VLNEXT, true
	case 18:
		return unix.VDISCARD, true
	}
	return extraModeCC(op)
}
