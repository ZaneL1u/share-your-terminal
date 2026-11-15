//go:build !windows

package integration

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

// publicHostSaturatedDiagnostics: the compiled public host's diagnostics go
// to an inherited OS pipe that nobody reads. After the relay stops, recovery
// diagnostics fill it, and a user stop must still join promptly and cleanly.
// (The former final-report variant removed the host's owned bundle file; the
// host now owns no on-disk session material, so that premise has no successor.)
func publicHostSaturatedDiagnostics(t *testing.T) {
	read, write, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer read.Close()
	defer write.Close()
	p := compiledExecutionWithWriter(t, write)
	// The host has registered and printed its line (its SHARING state line is
	// already in the pipe). Now fill the rest of the pipe and leave it full.
	ctx, cancel := context.WithCancel(context.Background())
	filler, closeFill, e := controller.ContextOutput(ctx, write)
	if e != nil {
		t.Fatal(e)
	}
	filled := make(chan struct{})
	go func() { filler.Write(bytes.Repeat([]byte("f"), 4<<20)); close(filled) }()
	if _, e = io.ReadFull(read, make([]byte, 1)); e != nil {
		t.Fatal(e)
	}
	cancel()
	<-filled
	closeFill()
	// A real compiled relay stop drives target recovery diagnostics into the full
	// inherited OS pipe. No reader is opened to relieve it during Stop/join.
	p.server.join(t)
	if e = p.host.cmd.Process.Signal(os.Interrupt); e != nil {
		t.Fatal("public host stop signal")
	}
	select {
	case err := <-p.host.done:
		p.host.joined = true
		if err != nil {
			t.Fatal("normal Stop failed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("saturated target diagnostics blocked public Stop")
	}
	if p.host.out.String() != "ssh -J "+p.endpoint.Jump+" "+p.endpoint.SessionID+"\n" {
		t.Fatal("host diagnostic leaked to stdout")
	}
}
