package native_test

import (
	"bytes"
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func options(t *testing.T) process.Options {
	g, _ := consent.Request(context.Background(), true, nil)
	a, _ := lifecycle.Admit(context.Background(), g)
	t.Cleanup(a.Stop)
	if runtime.GOOS != "windows" {
		return process.Options{Shell: "/bin/sh", Admission: a}
	}
	return process.Options{Admission: a}
}
func TestP03NativePTYResizeSignalJoin(t *testing.T) {
	r, e := process.New(options(t))
	if e != nil {
		t.Fatal(e)
	}
	cmd := "printf 'ready'; read x"
	if runtime.GOOS == "windows" {
		cmd = "[Console]::Write('ready');Start-Sleep -Seconds 600"
	}
	h, e := r.Start(context.Background(), process.Request{Command: cmd, Terminal: &process.Terminal{Name: "xterm", Columns: 80, Rows: 24}})
	if e != nil {
		t.Fatal(e)
	}
	reader, writer := io.Pipe()
	finished := make(chan process.Result, 1)
	go func() {
		finished <- h.RunStreams(strings.NewReader(""), writer, io.Discard, func() { _ = writer.Close(); _ = reader.Close() }, func(process.Result) { _ = writer.Close() })
	}()
	buf := make([]byte, 1024)
	found := false
	for !found {
		n, e := reader.Read(buf)
		if e != nil {
			t.Fatal(e)
		}
		found = bytes.Contains(buf[:n], []byte("ready"))
	}
	if e = h.Resize(process.Terminal{Name: "xterm", Columns: 132, Rows: 50}); e != nil {
		t.Fatal("resize actual pty", e)
	}
	if h.Resize(process.Terminal{Name: "xterm", Columns: 0, Rows: 24}) == nil {
		t.Fatal("invalid resize accepted")
	}
	if h.Signal("UNSUPPORTED") == nil {
		t.Fatal("unsupported signal accepted")
	}
	if e = h.Signal("TERM"); e != nil {
		t.Fatal("termination signal", e)
	}
	go io.Copy(io.Discard, reader)
	select {
	case result := <-finished:
		if result.HasExit && result.Exit == 0 {
			t.Fatal("signal fabricated success")
		}
	case <-time.After(5 * time.Second):
		h.Cancel()
		t.Fatal("native process/pty join timeout")
	}
}
func TestP03NativePartialStartCleanup(t *testing.T) {
	o := options(t)
	o.Shell = t.TempDir()
	if _, e := process.New(o); e == nil {
		t.Fatal("directory shell")
	}
	r, e := process.New(options(t))
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = r.Start(ctx, process.Request{Command: "true"}); e == nil {
		t.Fatal("cancelled start")
	}
	if _, e = r.Start(context.Background(), process.Request{Terminal: &process.Terminal{Name: "xterm", Columns: 80, Rows: 24, Modes: map[byte]uint32{53: 2}}}); e == nil {
		t.Fatal("unsupported mode failed open")
	}
}

func TestP03NativeLaunchFailureClosesOwnedResources(t *testing.T) {
	o := options(t)
	path := filepath.Join(t.TempDir(), "invalid-program.exe")
	if e := os.WriteFile(path, []byte("synthetic invalid executable"), 0700); e != nil {
		t.Fatal(e)
	}
	o.Shell = path
	r, e := process.New(o)
	if e != nil {
		t.Fatal(e)
	}
	for _, terminal := range []*process.Terminal{nil, {Name: "xterm", Columns: 80, Rows: 24}} {
		if _, e = r.Start(context.Background(), process.Request{Command: "synthetic", Terminal: terminal}); e == nil {
			t.Fatal("invalid executable launched")
		}
	}
}
