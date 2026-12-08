//go:build !windows

package consent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/term"
)

// ptySelector drives the real raw-mode selector on a pseudo-terminal slave
// opened exactly like /dev/tty (nonblocking), so every key path runs through
// the production terminal reader, raw mode and restore.
type ptySelector struct {
	master, slave *os.File
	// masterFD is read once: every (*os.File).Fd call switches the descriptor
	// back to blocking mode, which would let a read hold mu indefinitely.
	masterFD int
	mu       sync.Mutex
	shown    bytes.Buffer
	restores int
	closed   bool
}

func newPTYSelector(t *testing.T) *ptySelector {
	t.Helper()
	master, slave, e := pty.Open()
	if e != nil {
		t.Skip("pseudo-terminal unavailable:", e)
	}
	p := &ptySelector{master: master, slave: slave, masterFD: int(master.Fd())}
	// A nonblocking polled reader never holds the master in a blocking read,
	// so hangUp can really close it while the selector waits.
	if e = syscall.SetNonblock(p.masterFD, true); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(p.hangUp)
	go func() {
		b := make([]byte, 1024)
		for {
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				return
			}
			n, e := syscall.Read(p.masterFD, b)
			if n > 0 {
				p.shown.Write(b[:n])
			}
			p.mu.Unlock()
			if e != nil && e != syscall.EAGAIN && e != syscall.EINTR {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	return p
}

// hangUp closes both test-owned ends; the selector's own descriptors then see
// end of input exactly like a vanished terminal.
func (p *ptySelector) hangUp() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed = true
		_ = p.slave.Close()
		_ = p.master.Close()
	}
}

func (p *ptySelector) access() selectorAccess {
	access := defaultSelectorAccess()
	name := p.slave.Name()
	access.input = func() (*os.File, error) { return os.OpenFile(name, os.O_RDWR|syscall.O_NONBLOCK, 0) }
	access.output = func() (*os.File, error) { return os.OpenFile(name, os.O_WRONLY|syscall.O_NONBLOCK, 0) }
	access.restore = func(fd int, s *term.State) error {
		p.mu.Lock()
		p.restores++
		p.mu.Unlock()
		return term.Restore(fd, s)
	}
	return access
}

// write delivers all bytes through the nonblocking master, retrying while the
// terminal input queue is full.
func (p *ptySelector) write(keys string) error {
	b := []byte(keys)
	deadline := time.Now().Add(5 * time.Second)
	for len(b) > 0 {
		p.mu.Lock()
		n, e := syscall.Write(p.masterFD, b)
		p.mu.Unlock()
		if n > 0 {
			b = b[n:]
		}
		if e != nil && e != syscall.EAGAIN && e != syscall.EINTR {
			return e
		}
		if len(b) > 0 {
			if time.Now().After(deadline) {
				return errors.New("terminal input queue stalled")
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	return nil
}

func (p *ptySelector) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.shown.String()
}

func (p *ptySelector) waitFor(t *testing.T, marker string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(p.output(), marker) {
		if time.Now().After(deadline) {
			t.Fatalf("selector never showed %q", marker)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSelectorPseudoTerminalKeyPaths(t *testing.T) {
	type step struct {
		keys  string
		pause time.Duration
	}
	for _, tc := range []struct {
		name    string
		lang    string
		steps   []step
		want    Decision
		wantErr bool
		close   bool
	}{
		{"initial-YES-enter", "en", []step{{"\r", 0}}, Yes, false, false},
		{"zh-CN-initial-YES-enter", "zh-CN", []step{{"\r", 0}}, Yes, false, false},
		{"right-enter", "en", []step{{"\x1b[C\r", 0}}, No, false, false},
		{"zh-CN-right-enter", "zh-CN", []step{{"\x1b[C\r", 0}}, No, false, false},
		{"left-enter", "en", []step{{"\x1b[D\r", 0}}, No, false, false},
		{"right-left-enter", "en", []step{{"\x1b[C\x1b[D\r", 0}}, Yes, false, false},
		{"l-enter", "en", []step{{"l\r", 0}}, No, false, false},
		{"h-enter", "en", []step{{"h\r", 0}}, No, false, false},
		{"tab-enter", "en", []step{{"\t\r", 0}}, No, false, false},
		{"application-cursor-right", "en", []step{{"\x1bOC\r", 0}}, No, false, false},
		{"split-escape-sequence", "en", []step{{"\x1b", 20 * time.Millisecond}, {"[", 20 * time.Millisecond}, {"C", 20 * time.Millisecond}, {"\r", 0}}, No, false, false},
		{"typed-yes-ignored-enter-accepts", "en", []step{{"yes\r", 0}}, Yes, false, false},
		{"unknown-sequences-ignored", "en", []step{{"\x1b[A\x1b[B\x1bOP\x1b[3~\r", 0}}, Yes, false, false},
		{"bracketed-paste-ignored", "en", []step{{"\x1b[200~l\r\x1b[C\r\x1b[201~", 0}, {"\r", 0}}, Yes, false, false},
		{"escape", "en", []step{{"\x1b[C", 0}, {"\x1b", 0}}, No, true, false},
		{"q", "en", []step{{"\x1b[Cq", 0}}, No, true, false},
		{"ctrl-c", "en", []step{{"\x1b[C\x03", 0}}, No, true, false},
		{"ctrl-d", "en", []step{{"\x1b[C\x04", 0}}, No, true, false},
		{"input-bound", "en", []step{{strings.Repeat("y", maxSelectorInput+1), 0}}, No, true, false},
		{"hangup-eof", "en", []step{{"\x1b[C", 0}}, No, true, true},
		{"context-cancel", "en", nil, No, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPTYSelector(t)
			before, e := term.GetState(int(p.slave.Fd()))
			if e != nil {
				t.Fatal(e)
			}
			// Typeahead queued before the question is visible never counts.
			if e = p.write("\x1b[C\r"); e != nil {
				t.Fatal(e)
			}
			time.Sleep(20 * time.Millisecond)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if tc.name == "context-cancel" {
				var c2 context.CancelFunc
				ctx, c2 = context.WithTimeout(ctx, 300*time.Millisecond)
				defer c2()
			}
			type result struct {
				d Decision
				e error
			}
			done := make(chan result, 1)
			go func() {
				d, e := selectDecision(ctx, selectorTextFor(tc.lang), p.access())
				done <- result{d, e}
			}()
			// YES is highlighted before any key (user decision 2026-12-04).
			p.waitFor(t, "[ "+selectorTextFor(tc.lang).yes+" ]")
			for _, s := range tc.steps {
				if e := p.write(s.keys); e != nil {
					t.Fatal(e)
				}
				time.Sleep(s.pause)
			}
			if tc.close {
				time.Sleep(50 * time.Millisecond)
				p.hangUp()
			}
			var r result
			select {
			case r = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("selector did not finish")
			}
			if r.d != tc.want || (r.e != nil) != tc.wantErr || errors.Is(r.e, ErrNoTerminal) {
				t.Fatalf("decision=%v err=%v", r.d, r.e)
			}
			p.mu.Lock()
			restores := p.restores
			p.mu.Unlock()
			if restores != 1 {
				t.Fatalf("restore calls = %d", restores)
			}
			if !tc.close {
				after, e := term.GetState(int(p.slave.Fd()))
				if e != nil || !reflect.DeepEqual(before, after) {
					t.Fatal("terminal mode not restored")
				}
			}
			text := selectorTextFor(tc.lang)
			p.waitFor(t, strings.Split(text.message, "\r\n")[0])
			if tc.want == Yes {
				p.waitFor(t, "[ "+text.yes+" ]")
			} else if !tc.wantErr {
				// A committed NO redraws the line; EOF and cancellation do not.
				p.waitFor(t, "[ "+text.no+" ]")
			}
		})
	}
}

func TestSelectorPseudoTerminalRestoresOnRawFailureAndPanic(t *testing.T) {
	p := newPTYSelector(t)
	access := p.access()
	access.raw = func(int) (*term.State, error) { return nil, errors.New("raw unavailable") }
	if d, e := selectDecision(t.Context(), selectorTextFor("en"), access); d != No || !errors.Is(e, ErrNoTerminal) {
		t.Fatal("raw-mode failure must refuse with ErrNoTerminal")
	}
	if p.restores != 0 {
		t.Fatal("restore without raw mode")
	}
	before, e := term.GetState(int(p.slave.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	access = p.access()
	access.read = func(context.Context, *os.File, []byte) (int, error) { panic("synthetic reader failure") }
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("panic swallowed")
			}
		}()
		_, _ = selectDecision(t.Context(), selectorTextFor("en"), access)
	}()
	after, e := term.GetState(int(p.slave.Fd()))
	if e != nil || !reflect.DeepEqual(before, after) || p.restores != 1 {
		t.Fatal("panic left the terminal in raw mode")
	}
	access = p.access()
	access.read = func(context.Context, *os.File, []byte) (int, error) { return 0, errors.New("read failure") }
	if d, e := selectDecision(t.Context(), selectorTextFor("en"), access); d != No || e == nil {
		t.Fatal("read failure must refuse")
	}
	if after, e = term.GetState(int(p.slave.Fd())); e != nil || !reflect.DeepEqual(before, after) || p.restores != 2 {
		t.Fatal("read failure left the terminal in raw mode")
	}
}
