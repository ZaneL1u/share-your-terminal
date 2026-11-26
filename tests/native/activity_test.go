package native_test

import (
	"bytes"
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"io"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestP04NativeActivityClosure(t *testing.T) {
	t.Run("actual-exec-exact-streams-duration-terminal", func(t *testing.T) {
		store := activity.NewStore()
		sub := store.Subscribe()
		defer sub.Close()
		o := options(t)
		o.Sink = store
		r, e := process.New(o)
		if e != nil {
			t.Fatal(e)
		}
		cmd := "printf '\\000\\377o';printf '\\000\\376e' >&2;exit 37"
		if runtime.GOOS == "windows" {
			cmd = "$o=[Console]::OpenStandardOutput();$o.Write([byte[]](0,255,111),0,3);$e=[Console]::OpenStandardError();$e.Write([byte[]](0,254,101),0,3);exit 37"
		}
		h, e := r.Start(context.Background(), process.Request{ConnectionID: "native-connection", ChannelID: "native-channel", Command: cmd})
		if e != nil {
			t.Fatal(e)
		}
		var out, errout bytes.Buffer
		result := h.RunStreams(strings.NewReader(""), &out, &errout, func() {}, func(process.Result) {})
		if !result.HasExit || result.Exit != 37 || !bytes.Equal(out.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(errout.Bytes(), []byte{0, 254, 'e'}) {
			t.Fatal("native exact process")
		}
		if r := h.Close(); r.CleanupErr != nil || !r.HasExit || r.Exit != 37 {
			t.Fatal("native process cleanup")
		}
		terminal := false
		for _, e := range store.Results() {
			if e.ExecutionID == h.ID() {
				terminal = true
				if e.Kind != activity.Exited || e.Observation != activity.ExecExited || !e.HasExit || e.Exit != 37 || e.Duration <= 0 || e.OperationID != h.ID() {
					t.Fatal("native terminal meaning")
				}
			}
		}
		if !terminal {
			t.Fatal("terminal absent")
		}
		sub.Close()
		if _, ok := sub.Next(); ok || store.Stats().Subscribers != 0 {
			t.Fatal("native observer closure")
		}
	})
	t.Run("actual-pty-resize-cancel-store-join", func(t *testing.T) {
		// The markers describe only branches actually reached in this fixture.
		mark := func(stage, state string) {
			available, observed := state != "enter", state == "reached"
			t.Logf("P04_ACTIVITY stage=%s state=%s observed_available=%t observed=%t", stage, state, available, observed)
		}
		fail := func(stage, message string) { mark(stage, "failed"); t.Fatal(message) }
		store := activity.NewStore()
		sub := store.Subscribe()
		defer sub.Close()
		o := options(t)
		o.Sink = store
		mark("runner-create", "enter")
		r, e := process.New(o)
		if e != nil {
			fail("runner-create", "native runner create")
		}
		mark("runner-create", "reached")
		cmd := "printf 'READY';read x"
		if runtime.GOOS == "windows" {
			cmd = "[Console]::Write('READY');Start-Sleep -Seconds 600"
		}
		ctx := t.Context()
		if deadline, ok := t.Deadline(); ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, deadline)
			defer cancel()
		}
		mark("start", "enter")
		h, e := r.Start(ctx, process.Request{ConnectionID: "native-pty", ChannelID: "1", Command: cmd, Terminal: &process.Terminal{Name: "xterm", Columns: 80, Rows: 24}})
		if e != nil {
			fail("start", "native start")
		}
		defer h.Close()
		mark("start", "reached")
		writer := newActivityReadyWriter()
		done := make(chan process.Result, 1)
		go func() {
			done <- h.RunStreams(strings.NewReader(""), writer, io.Discard, func() {}, func(process.Result) {})
		}()
		mark("ready-read", "enter")
		select {
		case <-writer.ready:
		case <-done:
			fail("ready-read", "native process ended before READY")
		case <-ctx.Done():
			fail("ready-read", "native READY budget")
		}
		mark("ready-read", "reached")
		mark("resize", "enter")
		if h.Resize(process.Terminal{Name: "xterm", Columns: 132, Rows: 50}) != nil {
			fail("resize", "native resize")
		}
		mark("resize", "reached")
		mark("join-budget", "enter")
		h.Cancel()
		var result process.Result
		select {
		case result = <-done:
		case <-time.After(5 * time.Second):
			fail("join-budget", "native join timeout")
		}
		mark("join-budget", "reached")
		mark("cancelled-result", "enter")
		if !result.Cancelled {
			fail("cancelled-result", "native cancelled result")
		}
		mark("cancelled-result", "reached")
		mark("cleanup", "enter")
		result = h.Close()
		if result.CleanupErr != nil {
			fail("cleanup", "native cleanup")
		}
		mark("cleanup", "reached")
		mark("terminal-meaning", "enter")
		closed := false
		for _, e := range store.Results() {
			if e.Kind == activity.Exited && e.PTY {
				closed = true
				if e.Observation != activity.PTYClosed || !e.Cancelled || e.Duration <= 0 {
					fail("terminal-meaning", "native closed PTY meaning")
				}
			}
		}
		mark("terminal-meaning", "reached")
		mark("terminal-absent", "enter")
		if !closed {
			fail("terminal-absent", "native PTY closed absent")
		}
		mark("terminal-absent", "reached")
	})
}

// activityReadyWriter retains only a fixed READY prefix state. All bytes are
// accepted and discarded, including writes after the one readiness signal.
type activityReadyWriter struct {
	mu        sync.Mutex
	prefix    int
	signalled bool
	ready     chan struct{}
}

func newActivityReadyWriter() *activityReadyWriter {
	return &activityReadyWriter{ready: make(chan struct{})}
}
func (w *activityReadyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, b := range p {
		if w.signalled {
			break
		}
		if b == "READY"[w.prefix] {
			w.prefix++
		} else if b == 'R' {
			w.prefix = 1
		} else {
			w.prefix = 0
		}
		if w.prefix == len("READY") {
			w.signalled = true
			w.prefix = 0
			close(w.ready)
		}
	}
	return len(p), nil
}

func TestP04ActivityFixtureReadyBoundary(t *testing.T) {
	inputs := map[string][]string{
		"R-EA-DY":             {"R", "EA", "DY"},
		"near-overlap":        {"REA", "R", "EA", "DY"},
		"near-no-ready-EOF":   {"REAX", "RE", "AD", "X", "R"},
		"complete-and-repeat": {"READY", "READY"},
	}
	for i := 1; i < len("READY"); i++ {
		inputs["split-"+string(rune('0'+i))] = []string{"READY"[:i], "READY"[i:]}
	}
	for name, chunks := range inputs {
		t.Run(name, func(t *testing.T) {
			t.Run("OLD", func(t *testing.T) {
				found := false
				for _, c := range chunks {
					found = found || bytes.Contains([]byte(c), []byte("READY"))
				}
				want := name == "complete-and-repeat"
				if found != want {
					t.Fatal("old per-read control")
				}
			})
			t.Run("NEW", func(t *testing.T) {
				w := newActivityReadyWriter()
				accepted, total := 0, 0
				for _, c := range chunks {
					n, err := w.Write([]byte(c))
					if err != nil || n != len(c) {
						t.Fatal("write rejected")
					}
					accepted += n
					total += len(c)
					if w.prefix > 4 {
						t.Fatal("prefix bound")
					}
				}
				found := false
				select {
				case <-w.ready:
					found = true
				default:
				}
				if found != (name != "near-no-ready-EOF") || accepted != total {
					t.Fatal("new READY/count control")
				}
				// A second READY write must not close an already closed channel.
				if n, err := w.Write([]byte("READY")); n != 5 || err != nil {
					t.Fatal("post signal write")
				}
			})
		})
	}
}

func TestP04ActivityFixtureWriteLifecycle(t *testing.T) {
	payload := append([]byte("READY"), bytes.Repeat([]byte{'x'}, 2048)...)
	if len(payload) != 2053 {
		t.Fatal("fixed payload arithmetic")
	}
	t.Run("OLD", func(t *testing.T) {
		reader, writer := io.Pipe()
		defer reader.Close()
		defer writer.Close()
		type written struct {
			n   int
			err error
		}
		done := make(chan written, 1)
		started := make(chan struct{})
		go func() { close(started); n, err := writer.Write(payload); done <- written{n, err} }()
		<-started
		buf := make([]byte, 1024)
		n, err := reader.Read(buf)
		if err != nil || n != 1024 || !bytes.Contains(buf[:n], []byte("READY")) {
			t.Fatal("original first read")
		}
		// io.Pipe's synchronous contract and completed read establish the barrier:
		// the remaining 1029 bytes have no reader, so Write cannot have returned.
		select {
		case <-done:
			t.Fatal("original write completed without reader or close")
		default:
		}
		if err := reader.Close(); err != nil {
			t.Fatal("explicit close")
		}
		got := <-done
		if got.n != 1024 || got.err != io.ErrClosedPipe {
			t.Fatal("old short/error closure")
		}
	})
	t.Run("NEW", func(t *testing.T) {
		w := newActivityReadyWriter()
		if n, err := w.Write(payload); err != nil || n != 2053 {
			t.Fatal("full first write")
		}
		<-w.ready
		if n, err := w.Write([]byte("postREADY")); err != nil || n != 9 {
			t.Fatal("second write incomplete")
		}
	})
}
