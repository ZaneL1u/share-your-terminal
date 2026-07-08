package process

import "golang.org/x/sys/unix"

func modeFlag(op byte) (uint32, byte) {
	switch op {
	case 30:
		return unix.IGNPAR, 'i'
	case 31:
		return unix.PARMRK, 'i'
	case 32:
		return unix.INPCK, 'i'
	case 33:
		return unix.ISTRIP, 'i'
	case 34:
		return unix.INLCR, 'i'
	case 35:
		return unix.IGNCR, 'i'
	case 36:
		return unix.ICRNL, 'i'
	case 38:
		return unix.IXON, 'i'
	case 39:
		return unix.IXANY, 'i'
	case 40:
		return unix.IXOFF, 'i'
	case 41:
		return unix.IMAXBEL, 'i'
	case 50:
		return unix.ISIG, 'l'
	case 51:
		return unix.ICANON, 'l'
	case 53:
		return unix.ECHO, 'l'
	case 54:
		return unix.ECHOE, 'l'
	case 55:
		return unix.ECHOK, 'l'
	case 56:
		return unix.ECHONL, 'l'
	case 57:
		return unix.NOFLSH, 'l'
	case 58:
		return unix.TOSTOP, 'l'
	case 59:
		return unix.IEXTEN, 'l'
	case 60:
		return unix.ECHOCTL, 'l'
	case 61:
		return unix.ECHOKE, 'l'
	case 62:
		return unix.PENDIN, 'l'
	case 70:
		return unix.OPOST, 'o'
	case 72:
		return unix.ONLCR, 'o'
	case 73:
		return unix.OCRNL, 'o'
	case 74:
		return unix.ONOCR, 'o'
	case 75:
		return unix.ONLRET, 'o'
	case 92:
		return unix.PARENB, 'c'
	case 93:
		return unix.PARODD, 'c'
	case 37:
		return unix.IUCLC, 'i'
	case 42:
		return unix.IUTF8, 'i'
	case 52:
		return unix.XCASE, 'l'
	case 71:
		return unix.OLCUC, 'o'
	}
	return 0, 0
}
