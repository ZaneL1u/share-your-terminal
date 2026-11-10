package integration

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"golang.org/x/crypto/ssh"
)

func p04Deliveries(sub *activity.Subscription) (events []activity.Event, gap uint64) {
	for {
		d, ok := sub.Next()
		if !ok {
			return
		}
		gap += d.Gap
		if d.Event.Seq != 0 {
			events = append(events, d.Event)
		}
	}
}
func p04AssertEvents(t *testing.T, events []activity.Event) {
	t.Helper()
	var seq uint64
	for _, e := range events {
		if e.Seq <= seq || e.ConnectionID == "" || e.ChannelID == "" || e.ExecutionID == "" || e.OperationID != e.ExecutionID || e.Duration < 0 || e.Observation != activity.ExecutionObservation(e.Kind, e.PTY, e.Stream) {
			t.Fatal("event association/type/order/duration")
		}
		seq = e.Seq
		if e.Kind == activity.Chunk && !e.PTY {
			want := []byte{0, 255, 'o'}
			if e.Stream == "stderr" {
				want = []byte{0, 254, 'e'}
			}
			if !bytes.Equal([]byte(e.Data), want) {
				t.Fatal("observed binary stream")
			}
		}
	}
}
func TestP04ActivityE2E(t *testing.T) {
	t.Run("real-exec-producer-store-subscriber", func(t *testing.T) {
		store := activity.NewStore()
		sub := store.Subscribe()
		defer sub.Close()
		connect := p04Clients(t, store, nil)
		client := connect()
		for _, code := range []int{19, 37} {
			session, e := client.NewSession()
			if e != nil {
				t.Fatal(e)
			}
			var out, errout bytes.Buffer
			session.Stdout = &out
			session.Stderr = &errout
			e = session.Run(exactCommand(code))
			session.Close()
			exit, ok := e.(*ssh.ExitError)
			if !ok || exit.ExitStatus() != code || !bytes.Equal(out.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(errout.Bytes(), []byte{0, 254, 'e'}) {
				t.Fatal("exact execution")
			}
			events, gap := p04Deliveries(sub)
			p04AssertEvents(t, events)
			started, ended := false, false
			streams := map[string]bool{}
			for _, e := range events {
				started = started || e.Kind == activity.Started
				streams[e.Stream] = true
				if e.Kind == activity.Exited {
					ended = true
					if !e.HasExit || e.Exit != uint32(code) || e.Cancelled || e.Duration <= 0 || e.Observation != activity.ExecExited {
						t.Fatal("terminal result")
					}
				}
			}
			if !started || !ended || (!streams["stdout"] || !streams["stderr"]) && gap == 0 {
				t.Fatal("missing producer observation without gap")
			}
		}
		sub.Close()
		if _, ok := sub.Next(); ok || store.Stats().Subscribers != 0 {
			t.Fatal("subscriber closure")
		}
	})
	t.Run("multiple-connections-channels-slow-observer", func(t *testing.T) {
		store := activity.NewStore()
		sub := store.Subscribe()
		defer sub.Close()
		connect := p04Clients(t, store, nil)
		clients := []*ssh.Client{connect(), connect()}
		var wg sync.WaitGroup
		for _, client := range clients {
			for _, code := range []int{19, 37} {
				session, e := client.NewSession()
				if e != nil {
					t.Fatal(e)
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer session.Close()
					var out, errout bytes.Buffer
					session.Stdout = &out
					session.Stderr = &errout
					e := session.Run(exactCommand(code))
					exit, ok := e.(*ssh.ExitError)
					if !ok || exit.ExitStatus() != code || !bytes.Equal(out.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(errout.Bytes(), []byte{0, 254, 'e'}) {
						t.Error("concurrent exact streams/status")
					}
				}()
			}
		}
		wg.Wait()
		events, gap := p04Deliveries(sub)
		p04AssertEvents(t, events)
		connections := map[string]bool{}
		operations := map[string]string{}
		for _, e := range events {
			connections[e.ConnectionID] = true
			key := e.ConnectionID + ":" + e.ChannelID
			if old := operations[e.ExecutionID]; old != "" && old != key {
				t.Fatal("cross-connection association")
			}
			operations[e.ExecutionID] = key
		}
		if len(connections) != 2 && gap == 0 {
			t.Fatal("missing connection without gap")
		}
		if len(store.Results()) == 0 {
			t.Fatal("terminal meaning erased")
		}
		if store.Stats().Bytes > activity.MaxBytes {
			t.Fatal("shared store budget")
		}
	})
	t.Run("real-pty-resize-cancel-closure", func(t *testing.T) {
		mark := func(stage, state string, reason ...string) {
			t.Helper()
			code := "none"
			if len(reason) != 0 {
				code = reason[0]
			}
			t.Logf("P04_PUBLIC_PTY source=public-pty stage=%s state=%s observed_available=%t observed=%t reason=%s", stage, state, state != "enter", state == "reached", code)
		}
		store := activity.NewStore()
		sub := store.Subscribe()
		defer sub.Close()
		client := p04Clients(t, store, nil)()
		mark("open", "enter")
		session, e := client.NewSession()
		if e != nil {
			mark("open", "failed")
			t.Fatal("PTY session open")
		}
		defer session.Close()
		mark("open", "reached")
		mark("pty", "enter")
		if e = session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); e != nil {
			mark("pty", "failed")
			t.Fatal("PTY request")
		}
		mark("pty", "reached")
		mark("input", "enter")
		input, e := session.StdinPipe()
		if e != nil {
			mark("input", "failed")
			t.Fatal("PTY input")
		}
		mark("input", "reached")
		ready := &p04PublicPTYWriter{ready: make(chan struct{})}
		session.Stdout = ready
		mark("start", "enter")
		if e = session.Shell(); e != nil {
			mark("start", "failed")
			t.Fatal("PTY shell start")
		}
		// Wait is started once after the actual Shell, and its one real result
		// is consumed either by early-exit detection or by closure below.
		waitResult := make(chan error, 1)
		go func() { waitResult <- session.Wait() }()
		mark("start", "reached")
		mark("send", "enter")
		if _, e = io.WriteString(input, p04PublicPTYCommand(runtime.GOOS)); e != nil {
			mark("send", "failed")
			t.Fatal("PTY readiness input")
		}
		mark("send", "reached")
		mark("ready", "enter")
		select {
		case <-ready.ready:
		case e = <-waitResult:
			mark("ready", "failed", "ready-exit")
			t.Fatal("PTY exited before readiness")
		case <-time.After(5 * time.Second):
			mark("ready", "failed", "ready-budget")
			t.Fatal("PTY source not observable")
		}
		mark("ready", "reached")
		mark("resize", "enter")
		if e = session.WindowChange(40, 120); e != nil {
			mark("resize", "failed")
			t.Fatal("PTY resize")
		}
		mark("resize", "reached")
		mark("close-wait", "enter")
		session.Close()
		select {
		case e = <-waitResult:
			// An exit error is allowed after deliberate channel cancellation;
			// receiving this result proves the actual Wait has returned.
		case <-time.After(5 * time.Second):
			mark("close-wait", "failed")
			t.Fatal("PTY controller closure")
		}
		mark("close-wait", "reached")
		mark("store-terminal", "enter")
		deadline := time.After(5 * time.Second)
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			closed := false
			for _, e := range store.Results() {
				if e.PTY && e.Kind == activity.Exited {
					closed = true
					if e.Observation != activity.PTYClosed || e.Duration <= 0 || !e.Cancelled {
						mark("store-terminal", "failed", "terminal-meaning")
						t.Fatal("PTY terminal meaning")
					}
				}
			}
			if closed {
				break
			}
			select {
			case <-deadline:
				mark("store-terminal", "failed", "terminal-budget")
				t.Fatal("PTY producer/store join")
			case <-tick.C:
			}
		}
		mark("store-terminal", "reached")
		mark("stream-meaning", "enter")
		events, gap := p04Deliveries(sub)
		started, chunk := false, false
		for _, e := range events {
			if !e.PTY || e.OperationID == "" {
				mark("stream-meaning", "failed", "stream-association")
				t.Fatal("PTY association")
			}
			started = started || e.Observation == activity.PTYStarted
			chunk = chunk || e.Observation == activity.PTYChunk
		}
		if (!started || !chunk) && gap == 0 {
			mark("stream-meaning", "failed", "stream-absent")
			t.Fatal("PTY stream absent without gap")
		}
		mark("stream-meaning", "reached")
	})
	t.Run("actual-output-pressure-truncation-terminal", func(t *testing.T) {
		store := activity.NewStore()
		sub := store.Subscribe()
		defer sub.Close()
		client := p04Clients(t, store, nil)()
		session, e := client.NewSession()
		if e != nil {
			t.Fatal(e)
		}
		defer session.Close()
		session.Stdout = io.Discard
		session.Stderr = io.Discard
		command := "head -c 33554432 /dev/zero;exit 37"
		if runtime.GOOS == "windows" {
			command = "$o=[Console]::OpenStandardOutput();$b=New-Object byte[] 65536;for($i=0;$i -lt 512;$i++){$o.Write($b,0,$b.Length)};exit 37"
		}
		e = session.Run(command)
		exit, ok := e.(*ssh.ExitError)
		if !ok || exit.ExitStatus() != 37 {
			t.Fatal("observer altered actual status")
		}
		events, gap := p04Deliveries(sub)
		_ = events
		if gap == 0 || store.Stats().Evicted == 0 || store.Stats().Bytes > activity.MaxBytes {
			t.Fatal("pressure missing explicit gap/budget")
		}
		results := store.Results()
		if len(results) == 0 {
			t.Fatal("terminal discarded")
		}
		last := results[len(results)-1]
		if last.Exit != 37 || !last.HasExit || last.Duration <= 0 {
			t.Fatal("terminal result lost")
		}
	})
	t.Run("compiled-public-host-exec-pty-no-persistence", func(t *testing.T) {
		p := p04PublicHost(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, errout, code := p04RunPublic(ctx, p, nil, nil, exactCommand(37))
		if code != 37 || !bytes.Equal(out, []byte{0, 255, 'o'}) || !bytes.Equal(errout, []byte{0, 254, 'e'}) {
			t.Fatal("compiled exact producer assembly", code)
		}
		text := "printf 'COMPILEDPTY';exit 19\n"
		if runtime.GOOS == "windows" {
			text = "[Console]::Write('COMPILEDPTY');exit 19\r\n"
		}
		shellCtx, stopShell := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopShell()
		// The helper's interactive PTY shell through the printed line.
		c := p.f.endpointRoute(p.endpoint).dial(t)
		var shellOut, shellErr bytes.Buffer
		r, e := c.Run(shellCtx, helperclient.RunOptions{Terminal: &helperclient.TerminalOptions{Term: "xterm", Cols: 80, Rows: 24}, Stdin: strings.NewReader(text), Stdout: &shellOut, Stderr: &shellErr})
		if e != nil || !r.HasExit || r.Exit != 19 || !bytes.Contains(shellOut.Bytes(), []byte("COMPILEDPTY")) || bytes.Contains(shellErr.Bytes(), []byte("COMPILEDPTY")) {
			t.Fatal("compiled public PTY producer assembly", r, e)
		}
		c.Close()
		p.host.join(t)
		if p.host.out.String() != "ssh -J "+p.endpoint.Jump+" "+p.endpoint.SessionID+"\n" || strings.Contains(p.host.err.String(), "printf") {
			t.Fatal("host leaked activity")
		}
	})
}

// p04RunPublic runs the helper's own `ssh [options] -J JUMP SESSION-ID
// [command]` against the compiled public host and returns its exact stdout,
// stderr and status.
func p04RunPublic(ctx context.Context, p *p04Public, stdin []byte, options []string, command ...string) ([]byte, []byte, int) {
	r, e := p.tools.Run(ctx, p.f.dir, stdin, p.tools.SSH, append(append([]string(nil), options...), p.tools.SSHArgsTo(p.endpoint, command...)...)...)
	if e != nil {
		return r.Stdout, r.Stderr, -1
	}
	return r.Stdout, r.Stderr, r.Exit
}

// p04PublicPTYWriter retains only a matched prefix length, never shell output.
// Its synchronization also makes concurrent stdout writes safe. Every write is
// accepted in full, including output after the single readiness signal.
type p04PublicPTYWriter struct {
	mu        sync.Mutex
	ready     chan struct{}
	prefix    int
	signalled bool
}

func (w *p04PublicPTYWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.signalled {
		const marker = "READY"
		for _, b := range p {
			if b == marker[w.prefix] {
				w.prefix++
			} else if b == marker[0] {
				w.prefix = 1
			} else {
				w.prefix = 0
			}
			if w.prefix == len(marker) {
				w.prefix = 0
				w.signalled = true
				close(w.ready)
				break
			}
		}
	}
	return len(p), nil
}
func p04PublicPTYCommand(osName string) string {
	if osName == "windows" {
		return "[Console]::Write(('RE'+'AD'+'Y'))\r\n"
	}
	return "printf '%s%s%s' 'RE' 'AD' 'Y';\n"
}

// This OLD control reproduces the shared fixture's per-Write matching, without
// changing that fixture or mocking a process. Both controls discard all bytes.
type p04PublicPTYOldWriter struct {
	ready chan struct{}
	once  sync.Once
}

func (w *p04PublicPTYOldWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("READY")) {
		w.once.Do(func() { close(w.ready) })
	}
	return len(p), nil
}
func TestP04PublicPTYFixtureReadyBoundary(t *testing.T) {
	type sample struct {
		name     string
		chunks   []string
		old, new bool
	}
	cases := []sample{
		{"three-splits", []string{"R", "EA", "DY"}, false, true},
		{"near-overlap", []string{"REAQ RREA", "DY"}, false, true},
		{"near-only", []string{"READ", "XRE", "ADZ"}, false, false},
		{"absent", []string{"noise", "more"}, false, false},
		{"repeated", []string{"READYREADY", "READY"}, true, true},
		{"old-unix-echo", []string{"printf 'READY';\n"}, true, true},
		{"old-windows-echo", []string{"[Console]::Write('READY')\r\n"}, true, true},
	}
	for i := 1; i < len("READY"); i++ {
		cases = append(cases, sample{fmt.Sprintf("split-%d", i), []string{"READY"[:i], "READY"[i:]}, false, true})
	}
	for _, osName := range []string{"linux", "windows"} {
		command := p04PublicPTYCommand(osName)
		if strings.Contains(command, "READY") {
			t.Fatal("echo can contain readiness marker")
		}
		cases = append(cases, sample{osName + "-new-echo", []string{command}, false, false}, sample{osName + "-echo-then-output", []string{command, "R", "EA", "DY"}, false, true})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			old := &p04PublicPTYOldWriter{ready: make(chan struct{})}
			fresh := &p04PublicPTYWriter{ready: make(chan struct{})}
			// A request/ack barrier orders each real nonzero writer call. No
			// timeout or sleep is used to guess whether it has completed.
			request := make(chan string)
			ack := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				for chunk := range request {
					for _, writer := range []io.Writer{old, fresh} {
						if n, e := writer.Write([]byte(chunk)); e != nil || n != len(chunk) {
							t.Error("full write acceptance")
						}
					}
					ack <- struct{}{}
				}
			}()
			for _, chunk := range c.chunks {
				request <- chunk
				<-ack
			}
			closed := func(ch <-chan struct{}) bool {
				select {
				case <-ch:
					return true
				default:
					return false
				}
			}
			if closed(old.ready) != c.old || closed(fresh.ready) != c.new {
				t.Error("OLD/NEW causal readiness mismatch")
			}
			if fresh.prefix > 4 {
				t.Error("unbounded prefix")
			}
			// Nonzero output continues after readiness; duplicate markers
			// cannot close the channel twice or prevent subsequent writes.
			request <- "post-ready payload"
			<-ack
			request <- "READY"
			<-ack
			request <- "READY tail"
			<-ack
			close(request)
			<-done
			if !closed(fresh.ready) || !fresh.signalled || fresh.prefix != 0 {
				t.Fatal("single readiness and continued writes")
			}
		})
	}
}
