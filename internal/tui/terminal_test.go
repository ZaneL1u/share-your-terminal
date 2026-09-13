package tui

import (
	"bytes"
	"context"
	"errors"
	"github.com/creack/pty"
	"golang.org/x/term"
	"os"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func TestTerminalLeaseActualModeRestoreAndCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX PTY mode fixture; Windows console evidence owned by native runtime packet")
	}
	master, slave, e := pty.Open()
	if e != nil {
		t.Fatal(e)
	}
	defer master.Close()
	defer slave.Close()
	out, e := openTerminalFile(slave.Name())
	if e != nil {
		t.Fatal(e)
	}
	before, e := term.GetState(int(slave.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	raw, e := term.MakeRaw(int(slave.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	mode, e := setupPlatform(slave, out)
	if e != nil {
		t.Fatal(e)
	}
	input, e := openTerminalFile(slave.Name())
	if e != nil {
		t.Fatal(e)
	}
	lease := &terminalLease{input: input, output: out, state: raw, platform: mode}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = lease.Read(ctx, make([]byte, 4)); e == nil {
		t.Fatal("cancelled read")
	}
	if _, e = lease.Write(ctx, []byte("view")); e == nil {
		t.Fatal("cancelled write")
	}
	// These are real pending OS waits, not only pre-cancelled contexts.
	readCtx, readCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_, e = lease.Read(readCtx, make([]byte, 8))
	readCancel()
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("pending tty read did not observe cancellation", e)
	}
	writeCtx, writeCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	n, e := lease.Write(writeCtx, bytes.Repeat([]byte("x"), 1<<20))
	writeCancel()
	if !errors.Is(e, context.DeadlineExceeded) || n >= 1<<20 {
		t.Fatal("backpressured tty write did not observe cancellation", n, e)
	}
	if e = lease.Close(); e != nil {
		t.Fatal(e)
	}
	if e = lease.Close(); e != nil {
		t.Fatal("idempotent close", e)
	}
	check, e := os.OpenFile(out.Name(), os.O_RDWR, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer check.Close()
	after, e := term.GetState(int(check.Fd()))
	if e != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("mode restoration", e)
	}
	if _, e = input.Read(make([]byte, 1)); e == nil {
		t.Fatal("input handle retained")
	}
	if _, e = out.Write([]byte("x")); e == nil {
		t.Fatal("output handle retained")
	}
}
