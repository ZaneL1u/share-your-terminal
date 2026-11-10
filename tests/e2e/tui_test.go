package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/tui"
	"golang.org/x/crypto/ssh"
)

func TestP06SafeDisplay(t *testing.T) {
	raw := []byte("中文\t\n\x1b]52;c;clipboard\x1b\\\u0090program\u009c\x1b]0;title\a\x1b_" + strings.Repeat("secret", 20000) + "\x1b\\safe\xff")
	original := bytes.Clone(raw)
	store := activity.NewStore()
	store.TryPublish(activity.Event{Kind: activity.Started, ExecutionID: "s"})
	m := tui.NewModel(store)
	for m.Refresh() {
	}
	for i := 0; i < len(raw); i += activity.MaxChunk {
		store.TryPublish(activity.Event{Kind: activity.Chunk, ExecutionID: "s", Stream: "stdout", Data: string(raw[i:min(i+activity.MaxChunk, len(raw))])})
		for m.Refresh() {
		}
	}
	m.Panes[tui.Commands].ExpandAll = true
	render := m.Render()
	for _, word := range []string{"clipboard", "program", "title", "secret"} {
		if strings.Contains(render, word) {
			t.Fatal("control payload", word)
		}
	}
	for _, r := range render {
		if unicode.IsControl(r) && r != '\r' && r != '\n' && r != '\t' || unicode.Is(unicode.Cf, r) {
			t.Fatal("untrusted terminal control", r)
		}
	}
	if !utf8.ValidString(render) {
		t.Fatal("invalid encoding")
	}
	if !bytes.Equal(raw, original) {
		t.Fatal("target view changed the raw session bytes")
	}
}
func TestP06ScrollState(t *testing.T) {
	s := activity.NewStore()
	m := tui.NewModel(s)
	m.Resize(80, 9)
	add := func(n int) {
		for i := 0; i < n; i++ {
			s.TryPublish(activity.Event{Kind: activity.Started, Command: fmt.Sprintf("match %d", i)})
			s.TryPublish(activity.Event{Kind: activity.FileOperation, Operation: "download", Path: fmt.Sprint(i)})
		}
		for m.Refresh() {
		}
	}
	add(20)
	m.Scroll(tui.Commands, -5)
	m.Scroll(tui.Files, -4)
	a, b := m.Panes[0].AnchorSeq, m.Panes[1].AnchorSeq
	m.SetFilter(tui.Commands, "match")
	add(3)
	if m.Panes[0].AnchorSeq != a || m.Panes[1].AnchorSeq != b || m.Panes[0].Unread != 3 || m.Panes[1].Unread != 3 {
		t.Fatal(m.Panes)
	}
	m.End(tui.Files)
	if m.Panes[0].AtBottom || !m.Panes[1].AtBottom || m.Panes[0].Unread != 3 {
		t.Fatal("independent end")
	}
	m.SetFilter(tui.Commands, "missing")
	add(2)
	if m.Panes[0].Unread != 0 {
		t.Fatal("matching unread")
	}
	m.SetFilter(tui.Commands, "")
	add(activity.MaxEntries/2 + 10)
	if !m.AnchorEvicted[0] || len(m.Rows) > tui.MaxRows || m.RetainedBytes() > tui.MaxViewBytes {
		t.Fatal("eviction/bounds")
	}
	m.End(tui.Commands)
	if !m.Panes[0].AtBottom || m.Panes[0].Unread != 0 {
		t.Fatal("resume follow")
	}
}

// TestPressureEmitter is invoked only as the synthetic remote program through
// production SSH. It streams deterministic bytes and never retains the output.
func TestPressureEmitter(t *testing.T) {
	if os.Getenv("SYT_P06_PRESSURE_EMITTER") != "1" {
		return
	}
	chunk := bytes.Repeat([]byte("z"), 4096)
	for range 25600 {
		if _, e := os.Stdout.Write(chunk); e != nil {
			os.Exit(7)
		}
	}
	var one [1]byte
	_, _ = os.Stdin.Read(one[:])
	os.Exit(19)
}

type p06CountWriter struct {
	count atomic.Uint64
	ready chan struct{}
}

func (w *p06CountWriter) Write(p []byte) (int, error) {
	before := w.count.Add(uint64(len(p))) - uint64(len(p))
	if before < 100<<20 && before+uint64(len(p)) >= 100<<20 {
		close(w.ready)
	}
	return len(p), nil
}
func TestP06StopUnderLoad(t *testing.T) {
	if runtime.GOOS == "linux" {
		p06LinuxPIDBindingRegression(t)
	}
	t.Run("100000-events-100MiB-bounded-store-view", func(t *testing.T) {
		store := activity.NewStore()
		subscription := store.Subscribe()
		defer subscription.Close()
		m := tui.NewModel(store)
		m.Resize(5, 5)
		chunk := strings.Repeat("x", 4096)
		for i := range 100000 {
			kind := activity.Started
			if i%2 == 1 {
				kind = activity.FileOperation
			}
			store.TryPublish(activity.Event{Kind: kind, Command: "synthetic", Operation: "read", Path: "synthetic"})
		}
		for range 25600 {
			store.TryPublish(activity.Event{Kind: activity.Chunk, ExecutionID: "synthetic", Stream: "stdout", Data: chunk})
		}
		for m.Refresh() {
		}
		stats := store.Stats()
		if stats.Entries > activity.MaxEntries || stats.Bytes > activity.MaxBytes || len(m.Rows) > tui.MaxRows || m.RetainedBytes() > tui.MaxViewBytes || stats.Evicted == 0 {
			t.Fatal("pressure retained beyond budget")
		}
		for _, in := range []tui.Input{{Key: "stop"}, {Mouse: true, X: 4, Y: 0}} {
			for _, pane := range []tui.Pane{tui.Commands, tui.Files} {
				m.Focus = pane
				m.Searching = true
				if !m.StopInput(in) {
					t.Fatal("stop lost to focus/filter")
				}
			}
		}
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		t.Logf("P06_PRESSURE events=100000 output_bytes=104857600 store_bytes=%d view_bytes=%d heap_bytes=%d process_sys_bytes=%d", stats.Bytes, m.RetainedBytes(), memory.HeapAlloc, memory.Sys)
	})
	t.Run("compiled-host-real-console-stop-with-output-backpressure", func(t *testing.T) {
		f := newP06CLI(t, true)
		c := f.connect(t)
		admission := f.admissionProof(t, c)
		program, e := os.Executable()
		if e != nil {
			t.Fatal(e)
		}
		command := p06Shell([]string{program, "-test.run=^TestPressureEmitter$"})
		if runtime.GOOS == "windows" {
			command = "$env:SYT_P06_PRESSURE_EMITTER='1';" + command
		} else {
			command = "SYT_P06_PRESSURE_EMITTER=1 " + command
		}
		input, writer := io.Pipe()
		defer input.Close()
		defer writer.Close()
		output := &p06CountWriter{ready: make(chan struct{})}
		// The output is counted, never retained: a raw standard SSH session.
		session, e := c.Inner().NewSession()
		if e != nil {
			t.Fatal(e)
		}
		defer session.Close()
		session.Stdin, session.Stdout, session.Stderr = input, output, io.Discard
		if e = session.Start(command); e != nil {
			t.Fatal(e)
		}
		done := make(chan p06Outcome, 1)
		// Ending the operation locally closes the SSH session; its outcome is
		// then unknown, never a fabricated exit status.
		cancel := func() { _ = session.Close() }
		go func() { done <- p06Wait4(session.Wait()) }()
		select {
		case <-output.ready:
		case <-time.After(30 * time.Second):
			before := output.count.Load()
			// This same-host diagnostic preserves the original missing100MiB
			// failure. Its stop proof covers only the measured partial pressure.
			stopStart := time.Now()
			admissionMS := int64(-1)
			f.stopChecked(t, "\t/needle\x03", func(start time.Time) { admission(start); admissionMS = time.Since(start).Milliseconds() })
			stopMS := time.Since(stopStart).Milliseconds()
			resumed := false
			after := output.count.Load()
			cancel()
			c.Close()
			writer.Close()
			input.Close()
			var r p06Outcome
			joined := false
			select {
			case r = <-done:
				joined = true
			case <-time.After(5 * time.Second):
			}
			t.Fatalf("P06_PRESSURE_OUTPUT bytes=%d resumed=%t after_bytes=%d joined=%t exit=%d has_exit=%t error=%t unknown=%t cancelled=%t admission_ms=%d stop_ms=%d", before, resumed, after, joined, r.Exit, r.HasExit, r.Err, r.Unknown, false, admissionMS, stopMS)
		}
		select {
		case <-f.console.blocked:
		case <-time.After(time.Second):
			t.Fatal("real console backpressure not established")
		}
		if runtime.GOOS == "windows" {
			deadline := time.NewTimer(time.Second)
			defer deadline.Stop()
			tick := time.NewTicker(time.Millisecond)
			defer tick.Stop()
			for !f.console.presentationSaturated() {
				select {
				case <-deadline.C:
					t.Fatal("bounded presentation queue did not fill")
				case <-tick.C:
				}
			}
			t.Log("P06_PRESENTATION queue_bytes=4096 queue_full=true consumer_blocked=true ConPTY_transport_drained=true")
		}
		if e = f.handle.Resize(process.Terminal{Name: "xterm", Columns: 5, Rows: 5}); e != nil {
			t.Fatal(e)
		}
		// Stop from arbitrary search focus, while output cannot drain and metrics
		// reflect no new samples. Ctrl-C bypasses that independent local queue.
		rss := p06HostRSS(t, f.binary)
		if rss > 256<<20 {
			t.Fatal("compiled host RSS exceeded256MiB")
		}
		t.Logf("P06_RSS process_resident_bytes=%d heap_and_sys_are_separate=true", rss)
		f.stopChecked(t, "\t/needle\x03", admission)
		cancel()
		writer.Close()
		input.Close()
		select {
		case r := <-done:
			if r.HasExit && r.Exit == 0 {
				t.Fatal("interrupted operation invented success")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("remote operation did not join")
		}
		if output.count.Load() < 100<<20 {
			t.Fatal("actual output below pressure contract")
		}
	})
}

// p06Outcome classifies a finished standard SSH session: an exit status, or
// an unknown outcome (channel ended without one), or another error.
type p06Outcome struct {
	HasExit, Unknown, Err bool
	Exit                  int
}

func p06Wait4(e error) p06Outcome {
	var exit *ssh.ExitError
	var missing *ssh.ExitMissingError
	switch {
	case e == nil:
		return p06Outcome{HasExit: true}
	case errors.As(e, &exit):
		return p06Outcome{HasExit: exit.Signal() == "", Exit: exit.ExitStatus()}
	case errors.As(e, &missing):
		return p06Outcome{Unknown: true}
	}
	return p06Outcome{Err: true}
}

// p06HostRSS observes resident OS pages of this exact compiled host, separately
// from Go heap/system reservations and without retaining process command lines.
func p06HostRSS(t *testing.T, binary string) uint64 {
	t.Helper()
	if runtime.GOOS == "linux" {
		resolved, e := filepath.EvalSymlinks(binary)
		if e != nil {
			t.Fatal("bound binary unavailable")
		}
		return p06LinuxResidentBytes(t, func(_ int, path string) bool { return path == resolved })
	}
	var command *exec.Cmd
	if runtime.GOOS == "windows" {
		command = exec.CommandContext(t.Context(), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "@(Get-Process -Name syt -ErrorAction Stop | Where-Object { $_.Path -eq "+p06Quote(binary)+" } | ForEach-Object { $_.WorkingSet64 }) -join [Environment]::NewLine")
	} else {
		command = exec.CommandContext(t.Context(), "ps", "-axo", "rss=,comm=")
	}
	raw, e := command.Output()
	if e != nil {
		t.Fatal("OS RSS observation unavailable")
	}
	values := []uint64{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if runtime.GOOS != "windows" && (len(fields) < 2 || strings.Join(fields[1:], " ") != binary) {
			continue
		}
		n, e := strconv.ParseUint(fields[0], 10, 64)
		if e != nil {
			t.Fatal("invalid RSS observation")
		}
		if runtime.GOOS != "windows" {
			n *= 1024
		}
		values = append(values, n)
	}
	if len(values) != 1 || values[0] == 0 {
		t.Fatal("RSS did not bind exactly one compiled host")
	}
	return values[0]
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
