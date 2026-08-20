package process

import (
	"bytes"
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
)

// The real process wait and pipes run unchanged. Only the final native cleanup
// call fails, after the remote callback already received the shell's real exit.
func TestLateCleanupFailureKeepsExitAndLocalDiagnostic(t *testing.T) {
	runner, e := New(testOptions(t, nil))
	if e != nil {
		t.Fatal(e)
	}
	command := "printf '\\000\\377o';printf '\\000\\376e' >&2;exit 37"
	if runtime.GOOS == "windows" {
		command = "$o=[Console]::OpenStandardOutput();$o.Write([byte[]](0,255,111),0,3);$e=[Console]::OpenStandardError();$e.Write([byte[]](0,254,101),0,3);exit 37"
	}
	h, e := runner.Start(context.Background(), Request{Command: command})
	if e != nil {
		t.Fatal(e)
	}
	original := h.native.cleanup
	h.native.cleanup = func() error {
		if e := original(); e != nil {
			return e
		}
		return errors.New("synthetic local path must not escape")
	}
	var out, errout bytes.Buffer
	var remote Result
	final := h.RunStreams(strings.NewReader(""), &out, &errout, func() {}, func(r Result) { remote = r })
	runner.Diagnostics().Observe(final) // the SSH owner consumes this final return
	if !remote.HasExit || remote.Exit != 37 || remote.Err != nil || remote.CleanupErr != nil || !final.HasExit || final.Exit != 37 || !errors.Is(final.Err, ErrCleanup) || final.CleanupErr != ErrCleanup {
		t.Fatal("shell result changed or cleanup lost", remote, final)
	}
	if !bytes.Equal(out.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(errout.Bytes(), []byte{0, 254, 'e'}) {
		t.Fatal("diagnostic polluted raw streams")
	}
	if !runner.Diagnostics().Failed() {
		t.Fatal("late cleanup failure not observable locally")
	}
	select {
	case <-runner.Diagnostics().Changed():
	default:
		t.Fatal("local observer not notified")
	}
	for range 3 {
		runner.Diagnostics().Observe(h.Close())
	}
}

func TestCleanupFailurePreservesUnknownAndOriginalFailure(t *testing.T) {
	h := &Handle{native: &native{stdin: discardWriteCloser{}, stdout: io.NopCloser(strings.NewReader("")), stop: func() error { return nil }, wait: func() Result { return Result{Err: ErrStart} }, cleanup: func() error { return ErrCleanup }}, ctx: context.Background(), cancel: func() {}, done: make(chan struct{})}
	result := h.RunStreams(strings.NewReader(""), io.Discard, io.Discard, func() {}, func(r Result) {
		if r.HasExit || !errors.Is(r.Err, ErrStart) {
			t.Fatal("unknown fabricated success")
		}
	})
	if result.HasExit || !errors.Is(result.Err, ErrStart) || !errors.Is(result.Err, ErrCleanup) {
		t.Fatal("failure classification replaced", result)
	}
}

type discardWriteCloser struct{}

func (discardWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (discardWriteCloser) Close() error                { return nil }
