//go:build !windows

package native_test

import (
	"context"
	"errors"
	"golang.org/x/term"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func p05RedirectTerminals(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	in, e := os.OpenFile("/dev/tty", os.O_RDWR|syscall.O_NONBLOCK, 0)
	if e != nil {
		t.Fatal("independent input absent")
	}
	out, e := os.OpenFile("/dev/tty", os.O_RDWR|syscall.O_NONBLOCK, 0)
	if e != nil {
		in.Close()
		t.Fatal("independent output absent")
	}
	if !term.IsTerminal(int(in.Fd())) || !term.IsTerminal(int(out.Fd())) {
		in.Close()
		out.Close()
		t.Fatal("independent terminal invalid")
	}
	return in, out
}
func p05RedirectNormalize(t *testing.T, in *os.File) {
	t.Helper()
	state, e := term.MakeRaw(int(in.Fd()))
	if e != nil || term.Restore(int(in.Fd()), state) != nil {
		t.Fatal("independent terminal roundtrip failed")
	}
}

func p05RedirectDetach(t *testing.T) {
	t.Helper()
	for _, name := range []string{"/dev/tty"} {
		f, e := os.OpenFile(name, os.O_RDWR, 0)
		if e == nil {
			f.Close()
			t.Fatal("absent terminal fixture still owns a terminal")
		}
	}
}
func p05RedirectNoTTY(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
func p05RedirectAbsent(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestP05NativeConsent$")
	p05RedirectNoTTY(cmd)
	p05RedirectAbsentCommand(t, cmd)
}

func p05RedirectReadModes(t *testing.T, path string) []byte {
	t.Helper()
	t.Fatal("portable Windows carrier invoked on another OS")
	return nil
}

func p05NoTTYConsoleDiagnostic(t *testing.T) bool { return false }

// The independent session owns a fresh process group. Cancellation and normal
// completion both clean that group, then verify it no longer has any members.
func p05RunNoTTY(t *testing.T, ctx context.Context, cmd *exec.Cmd, _, _ string) error {
	t.Helper()
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	err := cmd.Wait()
	pid := cmd.Process.Pid
	if killErr := syscall.Kill(-pid, syscall.SIGKILL); killErr != nil && !errors.Is(killErr, syscall.ESRCH) {
		t.Fatal("owned no-tty process group cleanup failed")
	}
	joined, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		probe := syscall.Kill(-pid, 0)
		if errors.Is(probe, syscall.ESRCH) {
			return err
		}
		if probe != nil {
			t.Fatal("owned no-tty process group identity unavailable")
		}
		select {
		case <-joined.Done():
			t.Fatal("owned no-tty process group did not join")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
