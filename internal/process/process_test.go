package process

import (
	"bytes"
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testOptions(t *testing.T, sink activity.Sink) Options {
	t.Helper()
	g, _ := consent.Request(context.Background(), true, nil)
	a, _ := lifecycle.Admit(context.Background(), g)
	t.Cleanup(a.Stop)
	o := Options{Sink: sink, Admission: a}
	if runtime.GOOS != "windows" {
		o.Shell = "/bin/sh"
	}
	return o
}
func run(t *testing.T, q Request, input string, sink activity.Sink) (Result, []byte, []byte) {
	t.Helper()
	r, e := New(testOptions(t, sink))
	if e != nil {
		t.Fatal(e)
	}
	h, e := r.Start(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	var out, err bytes.Buffer
	result := h.RunStreams(strings.NewReader(input), &out, &err, func() {}, func(Result) {})
	return result, out.Bytes(), err.Bytes()
}
func TestExactProcess(t *testing.T) {
	command := "printf '\\000\\377out'; printf '\\000err' >&2; exit 37"
	if runtime.GOOS == "windows" {
		command = "$o=[Console]::OpenStandardOutput();$o.Write([byte[]](0,255,111,117,116),0,5);$e=[Console]::OpenStandardError();$e.Write([byte[]](0,101,114,114),0,4);exit 37"
	}
	r, out, err := run(t, Request{Command: command}, "", nil)
	if !r.HasExit || r.Exit != 37 || r.Err != nil || !bytes.Equal(out, []byte{0, 255, 'o', 'u', 't'}) || !bytes.Equal(err, []byte{0, 'e', 'r', 'r'}) {
		t.Fatalf("exact result %#v lengths %d/%d", r, len(out), len(err))
	}
}
func TestCommandBoundAndStdin(t *testing.T) {
	command := "cat; exit 9"
	if runtime.GOOS == "windows" {
		command = "$i=[Console]::OpenStandardInput();$o=[Console]::OpenStandardOutput();$i.CopyTo($o);exit 9"
	}
	command += "\n#" + strings.Repeat("a", MaxCommand-len(command)-2)
	r, out, _ := run(t, Request{Command: command}, "application stdin\x00\xff", nil)
	if !r.HasExit || r.Exit != 9 || string(out) != "application stdin\x00\xff" {
		t.Fatal("full limit/stdin", r, len(out))
	}
	runner, _ := New(testOptions(t, nil))
	for _, cmd := range []string{strings.Repeat("a", MaxCommand+1), string([]byte{255}), "x\x00y"} {
		if h, e := runner.Start(context.Background(), Request{Command: cmd}); e == nil {
			h.Cancel()
			t.Fatal("invalid accepted")
		}
	}
}
func TestQuotedMultilineUnicode(t *testing.T) {
	cmd := "printf '%s' '引号\"\n第二行'; exit 13"
	expected := "引号\"\n第二行"
	if runtime.GOOS == "windows" {
		cmd = "$b=[Text.Encoding]::UTF8.GetBytes('引号\"\n第二行');[Console]::OpenStandardOutput().Write($b,0,$b.Length);exit 13"
	}
	r, out, _ := run(t, Request{Command: cmd}, "", nil)
	if r.Exit != 13 || string(out) != expected {
		t.Fatal("unicode/quote semantics", r)
	}
}
func TestInvalidShellAndCwd(t *testing.T) {
	if _, e := New(Options{Shell: os.TempDir()}); e == nil {
		t.Fatal("directory shell accepted")
	}
	o := testOptions(t, nil)
	o.Cwd = "/does-not-exist-syt"
	if _, e := New(o); e == nil {
		t.Fatal("invalid cwd accepted")
	}
}
func TestRealPTYActivity(t *testing.T) {
	q := activity.NewQueue(256)
	command := "printf 'pty-marker'; exit 17"
	if runtime.GOOS == "windows" {
		command = "[Console]::Write('pty-marker');exit 17"
	}
	r, out, err := run(t, Request{Command: command, Terminal: &Terminal{Name: "xterm", Columns: 80, Rows: 24}}, "", q)
	if !r.HasExit || r.Exit != 17 || !bytes.Contains(out, []byte("pty-marker")) || len(err) != 0 {
		t.Fatal("real pty", r, len(out), len(err))
	}
	started, chunk, exited := false, false, false
	id := ""
	for {
		select {
		case e := <-q.Events():
			if id == "" {
				id = e.ExecutionID
			}
			if id != e.ExecutionID || !e.PTY || len(e.Data) > activity.MaxChunk {
				t.Fatal("association/bound")
			}
			switch e.Kind {
			case activity.Started:
				started = true
			case activity.Chunk:
				chunk = true
			case activity.Exited:
				exited = true
			}
		default:
			if !started || !chunk || !exited {
				t.Fatal("missing pty producer")
			}
			return
		}
	}
}

type capture struct {
	mu     sync.Mutex
	events []activity.Event
}

func (s *capture) TryPublish(e activity.Event) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) < 256 {
		s.events = append(s.events, e)
	}
	return true
}
func TestOutputCancellation(t *testing.T) {
	sink := &capture{}
	r, e := New(testOptions(t, sink))
	if e != nil {
		t.Fatal(e)
	}
	cmd := "while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done"
	if runtime.GOOS == "windows" {
		cmd = "while ($true) {[Console]::Write('xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx')}"
	}
	for _, terminal := range []*Terminal{nil, {Name: "xterm", Columns: 80, Rows: 24}} {
		h, e := r.Start(context.Background(), Request{Command: cmd, Terminal: terminal})
		if e != nil {
			t.Fatal(e)
		}
		reader, writer := io.Pipe()
		done := make(chan Result, 1)
		go func() {
			done <- h.RunStreams(strings.NewReader(""), writer, writer, func() { _ = reader.Close(); _ = writer.Close() }, func(Result) {})
		}()
		b := make([]byte, 1)
		if _, e = reader.Read(b); e != nil {
			t.Fatal(e)
		}
		h.Cancel()
		select {
		case <-done:
			sink.mu.Lock()
			started, cancelled, exited := false, false, false
			for _, event := range sink.events {
				if event.ExecutionID == h.ID() {
					switch event.Kind {
					case activity.Started:
						started = true
					case activity.Cancelled:
						cancelled = true
					case activity.Exited:
						exited = true
					}
				}
			}
			sink.mu.Unlock()
			if !started || !cancelled || !exited {
				t.Fatal("real cancel event producer incomplete")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("saturated cancel failed to join")
		}
	}
}
func TestFullObserverDoesNotBlock(t *testing.T) {
	sink := activity.NewQueue(1)
	sink.TryPublish(activity.Event{})
	cmd := "printf 'live'; exit 2"
	if runtime.GOOS == "windows" {
		cmd = "[Console]::Write('live');exit 2"
	}
	for _, term := range []*Terminal{nil, {Name: "xterm", Columns: 80, Rows: 24}} {
		r, out, _ := run(t, Request{Command: cmd, Terminal: term}, "", sink)
		if r.Exit != 2 || !bytes.Contains(out, []byte("live")) {
			t.Fatal("full observer blocked transport")
		}
	}
}
func TestConsentBoundary(t *testing.T) {
	if _, e := New(Options{}); e == nil {
		t.Fatal("missing consent constructed execution")
	}
	o := testOptions(t, nil)
	r, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	o.Admission.Stop()
	if _, e = New(o); e == nil {
		t.Fatal("revoked consent constructed execution")
	}
	if _, e = r.Start(context.Background(), Request{Command: "true"}); e == nil {
		t.Fatal("revoked consent started execution")
	}
}
func TestRealShellPTY(t *testing.T) {
	input := "printf 'shell-marker';exit 21\n"
	if runtime.GOOS == "windows" {
		input = "[Console]::Write('shell-marker');exit 21\r"
	}
	r, out, _ := run(t, Request{Shell: true, Terminal: &Terminal{Name: "xterm", Columns: 80, Rows: 24}}, input, nil)
	if !r.HasExit || r.Exit != 21 || !bytes.Contains(out, []byte("shell-marker")) {
		t.Fatal("interactive shell semantics", r, len(out))
	}
}
func TestShellFailure(t *testing.T) {
	command := "syt_command_that_does_not_exist"
	if runtime.GOOS == "windows" {
		command = "throw 'synthetic failure'"
	}
	r, out, err := run(t, Request{Command: command}, "", nil)
	if !r.HasExit || r.Exit == 0 || len(out) != 0 || len(err) == 0 {
		t.Fatal("failure fabricated success", r, len(out), len(err))
	}
}
func TestCwdEnvironmentAttributes(t *testing.T) {
	o := testOptions(t, nil)
	o.Cwd = t.TempDir()
	o.Environment = append(os.Environ(), "SYT_ATTRIBUTE=wrong")
	runner, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	command := "printf '%s|%s' \"$PWD\" \"$SYT_ATTRIBUTE\""
	if runtime.GOOS == "windows" {
		command = "$b=[Text.Encoding]::UTF8.GetBytes([Environment]::CurrentDirectory+'|'+$env:SYT_ATTRIBUTE);[Console]::OpenStandardOutput().Write($b,0,$b.Length)"
	}
	h, e := runner.Start(context.Background(), Request{Command: command, Env: []string{"SYT_ATTRIBUTE=quoted ' Unicode 好"}})
	if e != nil {
		t.Fatal(e)
	}
	var out, err bytes.Buffer
	r := h.RunStreams(strings.NewReader(""), &out, &err, func() {}, func(Result) {})
	actual, value, ok := strings.Cut(out.String(), "|")
	wantInfo, we := os.Stat(o.Cwd)
	gotInfo, ge := os.Stat(actual)
	if !r.HasExit || r.Exit != 0 || !ok || value != "quoted ' Unicode 好" || we != nil || ge != nil || !os.SameFile(wantInfo, gotInfo) {
		t.Fatal("cwd/environment not process attrs", r, out.Len())
	}
}

func TestCloseBeforeStreamingJoinsOriginalProcess(t *testing.T) {
	for _, terminal := range []*Terminal{nil, {Name: "xterm", Columns: 80, Rows: 24}} {
		t.Run(map[bool]string{false: "exec", true: "pty"}[terminal != nil], func(t *testing.T) {
			sink := &capture{}
			runner, e := New(testOptions(t, sink))
			if e != nil {
				t.Fatal(e)
			}
			command := "sleep 600"
			if runtime.GOOS == "windows" {
				command = "Start-Sleep -Seconds 600"
			}
			h, e := runner.Start(context.Background(), Request{Command: command, Terminal: terminal})
			if e != nil {
				t.Fatal(e)
			}
			// These wrappers count actual native ownership calls; they do not replace
			// spawning, waiting, OS group/Job handling or protected-file cleanup.
			originalWait, originalCleanup := h.native.wait, h.native.cleanup
			var waits, cleanups atomic.Int32
			h.native.wait = func() Result { waits.Add(1); return originalWait() }
			h.native.cleanup = func() error { cleanups.Add(1); return originalCleanup() }
			h.Cancel() // Cancellation alone has no stream worker to perform the join.
			results := make(chan Result, 4)
			for range 4 {
				go func() { results <- h.Close() }()
			}
			for range 4 {
				select {
				case r := <-results:
					if !r.Cancelled || r.Err != nil {
						t.Fatal("abort/join outcome", r)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("pre-stream abort failed to join")
				}
			}
			if waits.Load() != 1 || cleanups.Load() != 1 {
				t.Fatal("original wait/cleanup not exactly once", waits.Load(), cleanups.Load())
			}
			select {
			case <-h.done:
			default:
				t.Fatal("owned completion never closed")
			}
			sink.mu.Lock()
			defer sink.mu.Unlock()
			started, cancelled, exited := 0, 0, 0
			for _, e := range sink.events {
				switch e.Kind {
				case activity.Started:
					started++
				case activity.Cancelled:
					cancelled++
				case activity.Exited:
					exited++
				}
			}
			if started != 1 || cancelled != 1 || exited != 1 {
				t.Fatal("abort transitions", started, cancelled, exited)
			}
		})
	}
}
