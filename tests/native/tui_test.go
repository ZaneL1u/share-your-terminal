package native_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/tui"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
)

type p06NativeConsole struct {
	presentation                       [4096]byte
	presentationBytes                  int
	presentationStarted                bool
	presentationFull, presentationDone chan struct{}
	presentationFullOnce               sync.Once

	mu                                            sync.Mutex
	tail                                          []byte
	prompt, ready, blocked                        chan struct{}
	promptOnce, readyOnce, blockOnce, releaseOnce sync.Once
	release                                       chan struct{}
	block                                         bool
}

func (w *p06NativeConsole) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.tail = append(w.tail, p...)
	if len(w.tail) > 65536 {
		copy(w.tail, w.tail[len(w.tail)-65536:])
		w.tail = w.tail[:65536]
	}
	text := string(w.tail)
	if strings.Contains(text, "允许远程协助") {
		w.promptOnce.Do(func() { close(w.prompt) })
	}
	// The TUI is ready once it shows the helper's `ssh -J` command.
	ready := strings.Contains(text, "Share Your Terminal") && p05CommandPattern.MatchString(p05Plain(text))
	if ready {
		w.readyOnce.Do(func() { close(w.ready) })
	}
	block := ready && w.block
	w.mu.Unlock()
	if block && runtime.GOOS == "windows" {
		w.queuePresentation(p)
		return len(p), nil
	}
	if block {
		w.blockOnce.Do(func() { close(w.blocked) })
		<-w.release
	}
	return len(p), nil
}

// queuePresentation keeps the ConPTY transport draining while a real bounded
// presentation worker is stalled. The one4096-byte latest-frame queue fills and
// replaces old display bytes; no session stdout is routed through this queue.
func (w *p06NativeConsole) queuePresentation(p []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.presentationStarted {
		w.presentationStarted = true
		w.presentationFull = make(chan struct{})
		w.presentationDone = make(chan struct{})
		go func() {
			w.blockOnceSignal()
			<-w.release
			w.mu.Lock()
			w.presentationBytes = 0
			w.mu.Unlock()
			close(w.presentationDone)
		}()
	}
	select {
	case <-w.release:
		return
	default:
	}
	if len(p) >= len(w.presentation) {
		copy(w.presentation[:], p[len(p)-len(w.presentation):])
		w.presentationBytes = len(w.presentation)
	} else {
		keep := min(w.presentationBytes, len(w.presentation)-len(p))
		copy(w.presentation[:], w.presentation[w.presentationBytes-keep:w.presentationBytes])
		copy(w.presentation[keep:], p)
		w.presentationBytes = keep + len(p)
	}
	if w.presentationBytes == len(w.presentation) {
		w.presentationFullOnce.Do(func() { close(w.presentationFull) })
	}
}
func (w *p06NativeConsole) presentationSaturated() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.presentationStarted && w.presentationBytes == len(w.presentation)
}
func (w *p06NativeConsole) blockOnceSignal() { w.blockOnce.Do(func() { close(w.blocked) }) }
func (w *p06NativeConsole) unblock() {
	w.releaseOnce.Do(func() { close(w.release) })
	w.mu.Lock()
	done := w.presentationDone
	w.mu.Unlock()
	if done != nil {
		<-done
	}
}
func (w *p06NativeConsole) text() string   { w.mu.Lock(); defer w.mu.Unlock(); return string(w.tail) }
func (w *p06NativeConsole) String() string { return w.text() }

type p06NativeHost struct {
	fixture *p05Fixture
	handle  *process.Handle
	input   *io.PipeWriter
	console *p06NativeConsole
	done    chan process.Result
	// endpoint is the helper command shown by the target's TUI.
	endpoint helperclient.Endpoint
}

func p06BootstrapHost(t *testing.T, block bool) *p06NativeHost {
	t.Helper()
	return p06BootstrapHostFixture(t, block, newP05Fixture(t))
}
func p06BootstrapHostFixture(t *testing.T, block bool, f *p05Fixture) *p06NativeHost {
	t.Helper()
	args := append(f.tuiHostArgs(), "--lang", "zh-CN")
	shell := p05Shells(t)[0]
	launch := f.launcher("cached", f.cache, shell, args...)
	command := p05TerminalCommand(launch)
	out, errout := filepath.Join(f.root, "p06-stdout"), filepath.Join(f.root, "p06-stderr")
	if runtime.GOOS == "windows" {
		command = "'' | " + command + " 1>" + p05Quote(out) + " 2>" + p05Quote(errout) + ";exit $LASTEXITCODE"
	} else {
		// Retain the console slave across the redirected exec, as an actual
		// interactive launcher does. Without it Linux can end the master pump
		// with EIO before consent/TUI opens /dev/tty. The owned process releases
		// fd3 on exit; stop/Close joins it before the fixture is removed.
		command = "exec 3<>/dev/tty; " + command + " </dev/null >" + p05Quote(out) + " 2>" + p05Quote(errout)
	}
	runner, e := process.New(options(t))
	if e != nil {
		t.Fatal(e)
	}
	h, e := runner.Start(t.Context(), process.Request{Command: command, Terminal: &process.Terminal{Name: "xterm", Columns: 120, Rows: 24}})
	if e != nil {
		t.Fatal(e)
	}
	read, write := io.Pipe()
	console := &p06NativeConsole{prompt: make(chan struct{}), ready: make(chan struct{}), blocked: make(chan struct{}), release: make(chan struct{}), block: block}
	host := &p06NativeHost{fixture: f, handle: h, input: write, console: console, done: make(chan process.Result, 1)}
	go func() {
		host.done <- h.RunStreams(read, console, io.Discard, func() { console.unblock(); read.Close(); write.Close() }, func(process.Result) { console.unblock(); read.Close(); write.Close() })
	}()
	t.Cleanup(func() {
		console.unblock()
		read.Close()
		write.Close()
		if result := h.Close(); result.CleanupErr != nil {
			t.Error("P06 bootstrap terminal cleanup failed")
		}
	})
	select {
	case <-console.prompt:
	case r := <-host.done:
		b, _ := os.ReadFile(errout)
		t.Fatalf("P06 bootstrap ended before consent exit=%d stderr=%q console=%q", r.Exit, b, console.text())
	case <-time.After(10 * time.Second):
		t.Fatal("shipped bootstrap redirected-stdio Chinese consent prompt absent")
	}
	// YES is initially selected; Enter confirms.
	if _, e = io.WriteString(write, "\r"); e != nil {
		t.Fatal(e)
	}
	select {
	case <-console.ready:
	case <-time.After(10 * time.Second):
		t.Fatal("consent-to-TUI actual console handoff failed")
	}
	// The command is parsed independently of product code; redirected
	// stdout stays empty because the TUI owns the local terminal.
	host.endpoint = p05TerminalEndpoint(t, console)
	if b, _ := os.ReadFile(out); len(b) != 0 {
		t.Fatal("TUI host wrote to redirected stdout")
	}
	return host
}
func (h *p06NativeHost) stop(t *testing.T, key string) { h.stopChecked(t, key, nil) }
func (h *p06NativeHost) stopChecked(t *testing.T, key string, check func(time.Time)) time.Duration {
	t.Helper()
	// One gateway connection, authenticated before the stop, observes the
	// route being retired without depending on a new authentication.
	gctx, gcancel := context.WithTimeout(t.Context(), 10*time.Second)
	gateway, e := helperclient.DialGateway(gctx, h.fixture.helperConfig(h.endpoint, 5*time.Second))
	gcancel()
	if e != nil {
		t.Fatal(e)
	}
	defer gateway.Close()
	start := time.Now()
	if _, e := io.WriteString(h.input, key); e != nil {
		t.Fatal(e)
	}
	if check != nil {
		check(start)
	}
	if h.console.block {
		deadline := time.NewTimer(time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		for gateway.OpenDirect(ctx, h.endpoint.SessionID, 22) == nil {
			select {
			case <-deadline.C:
				t.Fatal("native stop did not retire owned grant within1s")
			case <-tick.C:
			}
		}
		h.console.unblock()
	}
	select {
	case r := <-h.done:
		if r.Err != nil || r.CleanupErr != nil || !r.HasExit || r.Exit != 0 {
			t.Fatalf("P06 native host exit mismatch has_exit=%t exit=%d error=%t cleanup=%t", r.HasExit, r.Exit, r.Err != nil, r.CleanupErr != nil)
		}
	case <-time.After(max(0, 5*time.Second-time.Since(start))):
		t.Fatal("P06 native stop did not join within5s from initial stop")
	}
	h.fixture.p05Retired(t, h.endpoint)
	t.Logf("P06_NATIVE_HOST stop_join_ms=%d", time.Since(start).Milliseconds())
	return time.Since(start)
}

// TestP06SafeDisplay keeps the target TUI half: remote command text never
// reaches the local terminal as controls. (The helper side is the helper's
// own terminal emulator under standard ssh; the removed `syt connect` safe
// renderer has no successor to test.)
func TestP06SafeDisplay(t *testing.T) {
	raw := []byte("中文\x1b]52;c;clipboard\a\x1b]0;title\x1b\\\x1bPcommand\x1b\\\u0090command\u009c\x1b[21~\x03ok")
	m := tui.NewModel(activity.NewStore())
	m.Store.TryPublish(activity.Event{Kind: activity.Started, Command: string(raw)})
	for m.Refresh() {
	}
	// The payload words sit inside OSC/DCS strings. The row text is the
	// display boundary; the whole screen is checked for the OSC payload too
	// (the view's own wording legitimately says "commands").
	for _, r := range m.Rows {
		if strings.Contains(r.Text, "clipboard") || strings.Contains(r.Text, "command") || strings.ContainsRune(r.Text, 0x1b) {
			t.Fatal("native TUI control payload")
		}
	}
	if out := m.Render(); strings.Contains(out, "clipboard") || strings.Contains(out, "title") || !strings.Contains(out, "中文") {
		t.Fatal("native TUI control payload")
	}
}
func TestP06ScrollState(t *testing.T) {
	s := activity.NewStore()
	m := tui.NewModel(s)
	m.Resize(80, 9)
	for i := range 40 {
		s.TryPublish(activity.Event{Kind: activity.Started, Command: fmt.Sprint(i)})
		s.TryPublish(activity.Event{Kind: activity.FileOperation, Path: fmt.Sprint(i)})
	}
	for m.Refresh() {
	}
	m.Scroll(tui.Commands, -3)
	m.Scroll(tui.Files, -2)
	a, b := m.Panes[0].AnchorSeq, m.Panes[1].AnchorSeq
	for range 5 {
		s.TryPublish(activity.Event{Kind: activity.Started})
		s.TryPublish(activity.Event{Kind: activity.FileOperation})
	}
	for m.Refresh() {
	}
	if m.Panes[0].AnchorSeq != a || m.Panes[1].AnchorSeq != b || m.Panes[0].Unread != 5 || m.Panes[1].Unread != 5 {
		t.Fatal("native independent scroll")
	}
	m.End(tui.Files)
	if m.Panes[0].AtBottom || !m.Panes[1].AtBottom {
		t.Fatal("native independent End")
	}
}

type p06NativeCount struct {
	bytes atomic.Uint64
	ready chan struct{}
}

func (w *p06NativeCount) Write(p []byte) (int, error) {
	n := w.bytes.Add(uint64(len(p)))
	if n-uint64(len(p)) < 100<<20 && n >= 100<<20 {
		close(w.ready)
	}
	return len(p), nil
}
func TestP06StopUnderLoad(t *testing.T) {
	if runtime.GOOS == "linux" {
		p06LinuxPIDBindingRegression(t)
	}
	host := p06BootstrapHost(t, true)
	c := host.fixture.connect(t, host.endpoint)
	defer c.Close()
	admission := host.admissionProof(t, c)
	command := "dd if=/dev/zero bs=4096 count=25600 2>/dev/null;read x"
	if runtime.GOOS == "windows" {
		command = "$o=[Console]::OpenStandardOutput();$b=New-Object byte[] 4096;for($i=0;$i -lt 25600;$i++){$o.Write($b,0,$b.Length)};Start-Sleep -Seconds 600"
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	input, writer := io.Pipe()
	defer input.Close()
	defer writer.Close()
	out := &p06NativeCount{ready: make(chan struct{})}
	done := make(chan helperclient.Result, 1)
	go func() {
		r, _ := c.Run(ctx, helperclient.RunOptions{Command: command, Stdin: input, Stdout: out, Stderr: io.Discard})
		done <- r
	}()
	select {
	case <-out.ready:
	case <-time.After(30 * time.Second):
		t.Fatal("native authenticated100MiB output missing")
	}
	if runtime.GOOS == "windows" {
		select {
		case <-host.console.blocked:
		case <-time.After(time.Second):
			t.Fatal("presentation consumer did not block")
		}
		deadline := time.NewTimer(time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for !host.console.presentationSaturated() {
			select {
			case <-deadline.C:
				t.Fatal("bounded presentation queue did not fill")
			case <-tick.C:
			}
		}
		t.Log("P06_PRESENTATION queue_bytes=4096 queue_full=true consumer_blocked=true ConPTY_transport_drained=true")
	}
	if e := host.handle.Resize(process.Terminal{Name: "xterm", Columns: 5, Rows: 5}); e != nil {
		t.Fatal(e)
	}
	store := activity.NewStore()
	sub := store.Subscribe()
	defer sub.Close()
	view := tui.NewModel(store)
	for range 100000 {
		store.TryPublish(activity.Event{Kind: activity.Started, Command: "synthetic"})
	}
	for view.Refresh() {
	}
	if store.Stats().Bytes > activity.MaxBytes || view.RetainedBytes() > tui.MaxViewBytes {
		t.Fatal("native bounded event consumers exceeded budget")
	}
	rss := host.residentBytes(t)
	if rss > 256<<20 {
		t.Fatal("native compiled host RSS exceeded256MiB")
	}
	t.Logf("P06_NATIVE_PRESSURE events=100000 output_bytes=%d resident_bytes=%d store_bytes=%d view_bytes=%d", out.bytes.Load(), rss, store.Stats().Bytes, view.RetainedBytes())
	proof := p06StopProof{SchemaVersion: 1, Events: 100000, OutputBytes: out.bytes.Load(), ResidentBytes: rss, StoreBytes: uint64(store.Stats().Bytes), ViewBytes: uint64(view.RetainedBytes())}
	proof.StopMilliseconds = host.stopChecked(t, "\t/filter\x03", func(start time.Time) {
		admission(start)
		proof.AdmissionMilliseconds = time.Since(start).Milliseconds()
		proof.ExistingExecRefused = true
		proof.NewChannelRefused = true
		proof.NewConnectionRefused = true
		proof.SentinelAbsent = true
	}).Milliseconds()
	if path := os.Getenv("SYT_P06_FIXTURE_PROOF"); path != "" {
		raw, e := json.Marshal(proof)
		if e != nil || controller.WritePrivate(path+".stop", raw) != nil {
			t.Fatal("native stop proof write failed")
		}
	}
	cancel()
	input.Close()
	writer.Close()
	select {
	case r := <-done:
		if r.HasExit && r.Exit == 0 {
			t.Fatal("unknown result invented success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("native remote output did not join")
	}
	if out.bytes.Load() < 100<<20 {
		t.Fatal("pressure output below budget")
	}
}

// admissionProof prepares an idle admitted channel before stop, then proves both
// that channel's exec and new channels/connections are refused by production.
func (h *p06NativeHost) admissionProof(t *testing.T, c *helperclient.Client) func(time.Time) {
	t.Helper()
	idle, requests, e := c.Inner().OpenChannel("session", nil)
	if e != nil {
		t.Fatal(e)
	}
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		for r := range requests {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	t.Cleanup(func() { idle.Close(); <-joined })
	sentinel := filepath.Join(h.fixture.root, "post-stop-sentinel")
	command := "printf forbidden >" + p05Quote(sentinel)
	if runtime.GOOS == "windows" {
		command = "[IO.File]::WriteAllText(" + p05Quote(sentinel) + ",'forbidden')"
	}
	return func(start time.Time) {
		t.Helper()
		deadline := start.Add(time.Second)
		for {
			accepted, err := idle.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{command}))
			if err != nil || !accepted {
				break
			}
			t.Fatal("post-stop idle channel executed sentinel command")
		}
		// OpenChannel is closed by transport cancellation independently of rendering.
		ch, _, err := c.Inner().OpenChannel("session", nil)
		if err == nil {
			ch.Close()
			t.Fatal("post-stop new session channel admitted")
		}
		ctx, cancel := context.WithDeadline(t.Context(), deadline)
		defer cancel()
		other, err := h.fixture.connectAttempt(ctx, h.endpoint, time.Second)
		if err == nil {
			other.Close()
			t.Fatal("post-stop new connection authenticated")
		}
		if time.Now().After(deadline) {
			t.Fatal("actual stop admission refusal exceeded1s")
		}
		if _, err = os.Stat(sentinel); !os.IsNotExist(err) {
			t.Fatal("post-stop command had filesystem side effects")
		}
		t.Logf("P06_ADMISSION existing_exec=new_channel=new_connection=refused sentinel=absent elapsed_ms=%d", time.Since(start).Milliseconds())
	}
}

func (h *p06NativeHost) residentBytes(t *testing.T) uint64 {
	t.Helper()
	if runtime.GOOS == "linux" {
		return p06LinuxResidentBytes(t, func(_ int, path string) bool {
			relative, e := filepath.Rel(h.fixture.cache, path)
			if e != nil || strings.HasPrefix(relative, "..") || filepath.IsAbs(relative) {
				return false
			}
			binary, e := os.ReadFile(path)
			return e == nil && p05Hash(binary) == h.fixture.bindings[0].SHA256
		})
	}
	var command *exec.Cmd
	if runtime.GOOS == "windows" {
		command = exec.CommandContext(t.Context(), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "ConvertTo-Json -Compress -InputObject @(Get-Process -Name syt -ErrorAction Stop | Select-Object Path,WorkingSet64)")
	} else {
		command = exec.CommandContext(t.Context(), "ps", "-axo", "rss=,comm=")
	}
	raw, e := command.Output()
	if e != nil {
		t.Fatal("native OS RSS unavailable")
	}
	type observation struct {
		Path         string
		WorkingSet64 uint64
	}
	values := []observation{}
	if runtime.GOOS == "windows" {
		if json.Unmarshal(raw, &values) != nil {
			t.Fatal("invalid Windows working set observation")
		}
	} else {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			n, e := strconv.ParseUint(fields[0], 10, 64)
			if e != nil {
				continue
			}
			values = append(values, observation{strings.Join(fields[1:], " "), n * 1024})
		}
	}
	matches := []uint64{}
	for _, v := range values {
		relative, e := filepath.Rel(h.fixture.cache, v.Path)
		if e != nil || strings.HasPrefix(relative, "..") || filepath.IsAbs(relative) {
			continue
		}
		binary, e := os.ReadFile(v.Path)
		if e != nil || p05Hash(binary) != h.fixture.bindings[0].SHA256 {
			continue
		}
		matches = append(matches, v.WorkingSet64)
	}
	if len(matches) != 1 || matches[0] == 0 {
		t.Fatal("native RSS did not bind exactly one verified cached host")
	}
	return matches[0]
}

type p06StopProof struct {
	SchemaVersion         int    `json:"schema_version"`
	Events                uint64 `json:"events"`
	OutputBytes           uint64 `json:"output_bytes"`
	ResidentBytes         uint64 `json:"resident_bytes"`
	StoreBytes            uint64 `json:"store_bytes"`
	ViewBytes             uint64 `json:"view_bytes"`
	AdmissionMilliseconds int64  `json:"admission_milliseconds"`
	StopMilliseconds      int64  `json:"stop_milliseconds"`
	ExistingExecRefused   bool   `json:"existing_exec_refused"`
	NewChannelRefused     bool   `json:"new_channel_refused"`
	NewConnectionRefused  bool   `json:"new_connection_refused"`
	SentinelAbsent        bool   `json:"sentinel_absent"`
}

// p06LinuxResidentBytes binds resident pages to the actual executable of a PID.
// Linux ps comm reports only a basename; it cannot establish executable identity.
func p06LinuxResidentBytes(t *testing.T, matches func(int, string) bool) uint64 {
	t.Helper()
	directory, e := os.Open("/proc")
	if e != nil {
		t.Fatal("Linux process census unavailable")
	}
	defer directory.Close()
	var observed []uint64
	for {
		entries, readErr := directory.ReadDir(128)
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			pid, parseErr := strconv.ParseUint(entry.Name(), 10, 32)
			if parseErr != nil {
				continue
			}
			base := filepath.Join("/proc", entry.Name())
			exe, e := os.Readlink(filepath.Join(base, "exe"))
			if e != nil || !matches(int(pid), exe) {
				continue
			}
			status, e := os.Open(filepath.Join(base, "status"))
			if e != nil {
				t.Fatal("bound Linux RSS unavailable")
			}
			raw, e := io.ReadAll(io.LimitReader(status, 65537))
			closeErr := status.Close()
			if e != nil || closeErr != nil || len(raw) > 65536 {
				t.Fatal("invalid Linux process status")
			}
			after, e := os.Readlink(filepath.Join(base, "exe"))
			if e != nil || after != exe {
				t.Fatal("Linux PID/executable changed during RSS observation")
			}
			found := false
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) == 0 || fields[0] != "VmRSS:" {
					continue
				}
				if found || len(fields) != 3 || fields[2] != "kB" {
					t.Fatal("invalid Linux RSS units")
				}
				found = true
				n, e := strconv.ParseUint(fields[1], 10, 64)
				if e != nil || n == 0 || n > (^uint64(0))/1024 {
					t.Fatal("invalid Linux RSS value")
				}
				observed = append(observed, n*1024)
			}
			if !found {
				t.Fatal("bound Linux RSS absent")
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			t.Fatal("Linux process census incomplete")
		}
	}
	if len(observed) != 1 {
		t.Fatal("Linux RSS did not bind exactly one owned host")
	}
	return observed[0]
}

func TestRSSProbeHelper(t *testing.T) {
	selector := os.Getenv("SYT_P06_RSS_PROBE")
	if selector == "" {
		return
	}
	if runtime.GOOS != "linux" {
		t.Fatal("Linux RSS probe invoked on wrong OS")
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	pid := os.Getpid()
	wanted := exe
	switch selector {
	case "owned-pid":
	case "wrong-exe":
		wanted = "/nonexistent/synthetic-wrong-binary"
	case "gone-pid":
		process := exec.CommandContext(t.Context(), "/bin/sleep", "0")
		if process.Start() != nil {
			t.Fatal("owned PID fixture unavailable")
		}
		pid = process.Process.Pid
		if process.Wait() != nil {
			t.Fatal("owned PID fixture did not join")
		}
	default:
		t.Fatal("unknown RSS probe selector")
	}
	value := p06LinuxResidentBytes(t, func(candidate int, path string) bool { return candidate == pid && path == wanted })
	if value == 0 {
		t.Fatal("RSS missing")
	}
}
func p06LinuxPIDBindingRegression(t *testing.T) {
	t.Helper()
	program, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, selector := range []string{"owned-pid", "wrong-exe", "gone-pid"} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		command := exec.CommandContext(ctx, program, "-test.run=^TestRSSProbeHelper$", "-test.count=1")
		for _, value := range os.Environ() {
			if !strings.HasPrefix(value, "SYT_P06_RSS_PROBE=") {
				command.Env = append(command.Env, value)
			}
		}
		command.Env = append(command.Env, "SYT_P06_RSS_PROBE="+selector)
		raw, e := command.CombinedOutput()
		cancel()
		if selector == "owned-pid" {
			if e != nil {
				t.Fatal("actual Linux PID/executable RSS rejected")
			}
		} else {
			exit, ok := e.(*exec.ExitError)
			if !ok || exit.ExitCode() != 1 || !bytes.Contains(raw, []byte("Linux RSS did not bind exactly one owned host")) {
				t.Fatal("wrong/disappeared executable PID RSS admitted")
			}
		}
	}
}
