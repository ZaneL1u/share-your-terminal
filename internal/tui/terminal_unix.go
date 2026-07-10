//go:build !windows

package tui

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

type platformMode struct{}

func openTerminalFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|unix.O_NONBLOCK, 0)
}
func openHandles() (*os.File, *os.File, error) {
	in, e := openTerminalFile("/dev/tty")
	if e != nil {
		return nil, nil, e
	}
	out, e := openTerminalFile("/dev/tty")
	if e != nil {
		in.Close()
		return nil, nil, e
	}
	return in, out, nil
}
func setupPlatform(in, out *os.File) (platformMode, error) { return platformMode{}, nil }
func restorePlatform(out *os.File, m platformMode) error   { return nil }

// macOS /dev/tty reports POLLNVAL to poll despite being a valid controlling
// terminal. select supports this alias. Each wait is bounded; the fd-set ceiling
// is checked rather than indexing outside its fixed storage.
func waitHandle(ctx context.Context, fd int, reading bool) error {
	for {
		if e := ctx.Err(); e != nil {
			return e
		}
		var set unix.FdSet
		if fd < 0 || fd >= len(set.Bits)*unix.NFDBITS {
			return ErrNoTerminal
		}
		set.Set(fd)
		delay := unix.NsecToTimeval(50_000_000)
		var in, out *unix.FdSet
		if reading {
			in = &set
		} else {
			out = &set
		}
		n, e := unix.Select(fd+1, in, out, nil, &delay)
		if errors.Is(e, unix.EINTR) {
			continue
		}
		if e != nil {
			return e
		}
		if n > 0 {
			return nil
		}
	}
}

// Fd can switch an os.File from runtime polling to blocking. Restore kernel
// O_NONBLOCK once after taking the raw descriptor, then never call Fd in its
// wait/syscall loop. This keeps a readiness race from turning into a stuck write.
func rawHandle(f *os.File) (int, error) { fd := int(f.Fd()); return fd, unix.SetNonblock(fd, true) }
func readHandle(ctx context.Context, f *os.File, p []byte, m *platformMode) (int, error) {
	fd, err := rawHandle(f)
	if err != nil {
		return 0, err
	}
	for {
		if e := waitHandle(ctx, fd, true); e != nil {
			return 0, e
		}
		n, e := unix.Read(fd, p)
		if errors.Is(e, unix.EAGAIN) || errors.Is(e, unix.EINTR) {
			continue
		}
		return n, e
	}
}
func writeHandle(ctx context.Context, f *os.File, p []byte) (int, error) {
	total := 0
	fd, err := rawHandle(f)
	if err != nil {
		return 0, err
	}
	for len(p) > 0 {
		if e := waitHandle(ctx, fd, false); e != nil {
			return total, e
		}
		n, e := unix.Write(fd, p)
		if errors.Is(e, unix.EAGAIN) || errors.Is(e, unix.EINTR) {
			continue
		}
		if e != nil {
			return total, e
		}
		if n == 0 {
			return total, ErrNoTerminal
		}
		total += n
		p = p[n:]
	}
	return total, nil
}
