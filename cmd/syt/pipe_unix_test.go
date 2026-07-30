//go:build !windows

package main

import (
	"bytes"
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

func fillPipeForTest(t *testing.T, read, write *os.File) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	filler, closeFill, e := controller.ContextOutput(ctx, write)
	if e != nil {
		t.Fatal(e)
	}
	defer closeFill()
	done := make(chan error, 1)
	go func() { _, e := filler.Write(bytes.Repeat([]byte("f"), 4*1024*1024)); done <- e }()
	first := make([]byte, 1)
	if _, e = io.ReadFull(read, first); e != nil {
		t.Fatal(e)
	}
	cancel()
	<-done
}

// detachControllingTerminal starts the child in a new session without a
// controlling terminal, so no-console cases never reach the runner's tty.
func detachControllingTerminal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
