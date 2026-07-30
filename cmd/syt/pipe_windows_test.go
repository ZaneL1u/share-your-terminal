package main

import (
	"bytes"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"testing"
)

func fillPipeForTest(t *testing.T, read, write *os.File) {
	t.Helper()
	// Cancelling a pending large synchronous Windows pipe write discards its
	// outstanding data. Fill exactly the queried capacity instead of assuming
	// cancelled bytes remain queued as they do in the Unix nonblocking fixture.
	var capacity uint32
	if e := windows.GetNamedPipeInfo(windows.Handle(write.Fd()), nil, &capacity, nil, nil); e != nil || capacity == 0 || capacity > 1024*1024 {
		t.Fatal("pipe capacity unavailable", e, capacity)
	}
	fill := bytes.Repeat([]byte("f"), int(capacity))
	if n, e := write.Write(fill); e != nil || n != len(fill) {
		t.Fatal("pipe fill failed", e, n)
	}
}

// detachControllingTerminal is unused on Windows: no-console cases use the
// isolated launcher instead.
func detachControllingTerminal(*exec.Cmd) {}
