package tui

import (
	"context"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeTerminal struct {
	input        chan []byte
	opened       chan struct{}
	once         sync.Once
	mu           sync.Mutex
	output       strings.Builder
	closes       atomic.Int32
	writeError   bool
	blockStarted chan struct{}
	blockOnce    sync.Once
	block        bool
}

func newFakeTerminal() *fakeTerminal {
	return &fakeTerminal{input: make(chan []byte, 4), opened: make(chan struct{}), blockStarted: make(chan struct{})}
}
func (t *fakeTerminal) Read(ctx context.Context, p []byte) (int, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case b := <-t.input:
		if b == nil {
			return 0, io.EOF
		}
		return copy(p, b), nil
	}
}
func (t *fakeTerminal) Write(ctx context.Context, p []byte) (int, error) {
	t.once.Do(func() { close(t.opened) })
	if t.writeError {
		return 0, io.ErrClosedPipe
	}
	if t.block && strings.Contains(string(p), "Share Your Terminal") {
		t.blockOnce.Do(func() { close(t.blockStarted) })
		<-ctx.Done()
		return 0, ctx.Err()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.output.Write(p)
	return len(p), nil
}
func (t *fakeTerminal) Size() (int, int, error) { return 80, 10, nil }
func (t *fakeTerminal) Close() error            { t.closes.Add(1); return nil }
func TestRuntimeImmediateStopAndRestoration(t *testing.T) {
	for _, input := range []string{"\x03", "\x1b[21~", "\x1b[<0;70;1M"} {
		terminal := newFakeTerminal()
		terminal.block = true
		store := activity.NewStore()
		populate(t, store, 100)
		var stops atomic.Int32
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, Config{Store: store, Stop: func() { stops.Add(1) }, Open: func() (Terminal, error) { return terminal, nil }})
		}()
		<-terminal.opened
		<-terminal.blockStarted
		terminal.input <- []byte(input)
		select {
		case e := <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-ctx.Done():
			t.Fatal("stop blocked on rendering")
		}
		cancel()
		terminal.mu.Lock()
		out := terminal.output.String()
		terminal.mu.Unlock()
		if stops.Load() != 1 || terminal.closes.Load() != 1 || !strings.Contains(out, "\x1b[?1049l") {
			t.Fatal("stop/restore", stops.Load(), terminal.closes.Load())
		}
	}
}
func TestRuntimeErrorAndCancellationCleanup(t *testing.T) {
	for _, failure := range []string{"write", "read", "cancel"} {
		terminal := newFakeTerminal()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if failure == "write" {
			terminal.writeError = true
		}
		if failure == "read" {
			terminal.input <- nil
		}
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, Config{Store: activity.NewStore(), Stop: cancel, Open: func() (Terminal, error) { return terminal, nil }})
		}()
		<-terminal.opened
		if failure == "cancel" {
			cancel()
		}
		select {
		case e := <-done:
			if e == nil {
				t.Fatal("missing failure")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("worker leaked")
		}
		if terminal.closes.Load() != 1 {
			t.Fatal("lease leaked")
		}
	}
}
func TestRuntimeHeadlessRefusal(t *testing.T) {
	e := Run(context.Background(), Config{Store: activity.NewStore(), Stop: func() {}, Open: func() (Terminal, error) { return nil, ErrNoTerminal }})
	if !errors.Is(e, ErrNoTerminal) {
		t.Fatal(e)
	}
}

type shortTerminal struct {
	*fakeTerminal
	initial, restore bool
}

func (t *shortTerminal) Write(ctx context.Context, p []byte) (int, error) {
	if t.initial && strings.Contains(string(p), "1049h") {
		t.once.Do(func() { close(t.opened) })
		return 1, nil
	}
	if t.restore && strings.Contains(string(p), "1049l") {
		return 1, nil
	}
	return t.fakeTerminal.Write(ctx, p)
}
func TestRuntimePartialInitialAndRestoreWrites(t *testing.T) {
	for _, initial := range []bool{true, false} {
		f := newFakeTerminal()
		// Initial-write failure must be observed before any independent Stop.
		// Otherwise the input worker can cancel first and correctly turn that
		// write into the successful local-stop path. Restore failure needs Stop
		// to reach the deferred restoration after a full initial write.
		if !initial {
			f.input <- []byte{3}
		}
		terminal := &shortTerminal{fakeTerminal: f, initial: initial, restore: !initial}
		e := Run(context.Background(), Config{Store: activity.NewStore(), Stop: func() {}, Open: func() (Terminal, error) { return terminal, nil }})
		if !errors.Is(e, io.ErrShortWrite) || f.closes.Load() != 1 {
			t.Fatal("partial write cleanup", e, f.closes.Load())
		}
		if initial {
			f.mu.Lock()
			out := f.output.String()
			f.mu.Unlock()
			if !strings.Contains(out, "1049l") {
				t.Fatal("initial partial did not restore")
			}
		}
	}
}

type blockedInitialTerminal struct{ *fakeTerminal }

func (t *blockedInitialTerminal) Write(ctx context.Context, p []byte) (int, error) {
	if strings.Contains(string(p), "?1049h") {
		t.once.Do(func() { close(t.opened) })
		<-ctx.Done()
		return 0, ctx.Err()
	}
	return t.fakeTerminal.Write(ctx, p)
}
func TestRuntimeStopBeforeInitialOutput(t *testing.T) {
	terminal := &blockedInitialTerminal{newFakeTerminal()}
	var stops atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{Store: activity.NewStore(), Stop: func() { stops.Add(1) }, Open: func() (Terminal, error) { return terminal, nil }})
	}()
	<-terminal.opened
	terminal.input <- []byte("\x03")
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("initial blocked output delayed local stop")
	}
	if stops.Load() != 1 || terminal.closes.Load() != 1 {
		t.Fatal("stop/close ownership")
	}
}

func TestRuntimeBlockedWriterCancelsHost(t *testing.T) {
	terminal := newFakeTerminal()
	terminal.block = true
	host, localStop := context.WithCancel(context.Background())
	defer localStop()
	done := make(chan error, 1)
	go func() {
		done <- Run(host, Config{Store: activity.NewStore(), Stop: localStop, Open: func() (Terminal, error) { return terminal, nil }})
	}()
	select {
	case <-terminal.blockStarted:
	case <-time.After(time.Second):
		localStop()
		<-done
		t.Fatal("writer did not block")
	}
	start := time.Now()
	terminal.input <- []byte("\x03")
	select {
	case <-host.Done():
	case <-time.After(time.Second):
		localStop()
		<-done
		t.Fatal("real localStop did not cancel host within1s")
	}
	select {
	case e := <-done:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("runtime workers did not join")
	}
	if time.Since(start) > time.Second || terminal.closes.Load() != 1 {
		t.Fatal("stop/worker/terminal ownership")
	}
	terminal.mu.Lock()
	defer terminal.mu.Unlock()
	if !strings.Contains(terminal.output.String(), "?1049l") {
		t.Fatal("terminal not restored")
	}
}
