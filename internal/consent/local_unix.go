//go:build !windows

package consent

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"
)

func openTerminal() (*os.File, error) {
	return os.OpenFile("/dev/tty", os.O_RDWR|syscall.O_NONBLOCK, 0)
}

func openTerminalOutput() (*os.File, error) {
	return os.OpenFile("/dev/tty", os.O_WRONLY|syscall.O_NONBLOCK, 0)
}

func systemLocale() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	if b, e := readDefaults("AppleLanguages"); e == nil {
		if v := normalizeLocale(firstAppleLanguage(string(b))); v != "" {
			return v
		}
	}
	if b, e := readDefaults("AppleLocale"); e == nil {
		return normalizeLocale(string(b))
	}
	return ""
}

func readDefaults(key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/bin/defaults", "read", "-g", key).Output()
}

// Select the nonblocking tty so cancellation never relies on an uncancellable
// character-device read. Darwin does not register /dev/tty with Go netpoll.
func readTerminal(ctx context.Context, f *os.File, b []byte) (int, error) {
	for {
		if ctx.Err() != nil {
			return 0, refused()
		}
		fd := int(f.Fd())
		var read unix.FdSet
		if fd < 0 || fd >= 1024 {
			return 0, refused()
		}
		read.Set(fd)
		// Wake by the context deadline too, so short waits (an escape
		// sequence or an animation frame) are not stretched to 100ms.
		wait := 100 * time.Millisecond
		if d, ok := ctx.Deadline(); ok {
			wait = min(wait, max(time.Until(d), time.Millisecond))
		}
		timeout := unix.NsecToTimeval(wait.Nanoseconds())
		n, e := unix.Select(fd+1, &read, nil, nil, &timeout)
		if errors.Is(e, unix.EINTR) {
			continue
		}
		if e != nil {
			return 0, refused()
		}
		if n == 0 {
			continue
		}
		n, e = unix.Read(int(f.Fd()), b)
		if errors.Is(e, unix.EAGAIN) || errors.Is(e, unix.EINTR) {
			continue
		}
		return n, e
	}
}

// enterRaw disables echo, canonical input and keyboard signals so Ctrl-C and
// Ctrl-D arrive as refusal keys rather than ending the process unrestored.
func enterRaw(fd int) (*term.State, error) { return term.MakeRaw(fd) }

// readSelector returns whatever bytes the terminal has; the decoder joins
// escape sequences split across reads. EOF is (0, nil).
func readSelector(ctx context.Context, f *os.File, b []byte) (int, error) {
	return readTerminal(ctx, f, b)
}

// enableVirtualTerminalOutput reports whether highlight sequences may be used.
func enableVirtualTerminalOutput(*os.File) (bool, func()) {
	return os.Getenv("TERM") != "dumb", func() {}
}

// discardTypeahead drops bounded input queued before the selector was shown.
func discardTypeahead(f *os.File) {
	fd := int(f.Fd())
	if fd < 0 || fd >= 1024 {
		return
	}
	var b [256]byte
	for range 256 {
		var read unix.FdSet
		read.Set(fd)
		timeout := unix.Timeval{}
		n, e := unix.Select(fd+1, &read, nil, nil, &timeout)
		if e != nil || n == 0 {
			return
		}
		if n, e = unix.Read(fd, b[:]); n <= 0 || e != nil {
			return
		}
	}
}
