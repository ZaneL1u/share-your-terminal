package integration

import (
	"context"
	"errors"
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
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"golang.org/x/crypto/ssh"
)

type cancelSink struct {
	bytes                             atomic.Uint64
	ready, exited                     chan struct{}
	once                              sync.Once
	exitOnce                          sync.Once
	started, resultAvailable, hasExit atomic.Bool
	exit                              atomic.Uint32
}

func (s *cancelSink) TryPublish(e activity.Event) bool {
	if e.Kind == activity.Started {
		s.started.Store(true)
	}
	if e.Kind == activity.Chunk && s.bytes.Add(uint64(len(e.Data))) >= 2<<20 {
		s.once.Do(func() { close(s.ready) })
	}
	if e.Kind == activity.Exited {
		s.exit.Store(e.Exit)
		s.hasExit.Store(e.HasExit)
		s.resultAvailable.Store(true)
		s.exitOnce.Do(func() { close(s.exited) })
	}
	return true
}
func p03Owner(t *testing.T, f *fixture, url string, clock *clocktest.Clock, sink activity.Sink, cwd string, clientOptions ...*recoveryBridge) *session.Target {
	t.Helper()
	d := config.Defaults()
	d.Server.PublicURL = url
	client := f.server.Client()
	if len(clientOptions) > 0 {
		client = clientOptions[0].server.Client()
	}
	o := process.Options{Sink: sink, Cwd: cwd}
	if runtime.GOOS != "windows" {
		o.Shell = "/bin/sh"
	}
	owner, e := session.NewExecutionTarget(context.Background(), d, client, clock, o)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(owner.Stop)
	if e = owner.Authorize(true, nil); e != nil {
		t.Fatal(e)
	}
	if e = owner.Start(f.invite()); e != nil {
		t.Fatal(e)
	}
	waitTarget(t, owner, func(s session.Status) bool { return s.State == session.Waiting })
	return owner
}

// p03Dial connects the fixture's registered helper to owner exactly as
// `ssh -J` would and returns the inner connection.
func p03Dial(t *testing.T, f *fixture, owner *session.Target) *ssh.Client {
	t.Helper()
	id, e := owner.Identity()
	if e != nil {
		t.Fatal(e)
	}
	return f.route(t, id).dial(t).Inner()
}
func p03Await(t *testing.T, done <-chan struct{}, budget time.Duration, label string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(budget):
		t.Fatal(label)
	}
}

func TestP03ProcessCleanup(t *testing.T) {
	t.Run("public-host-saturated-diagnostics", publicHostSaturatedDiagnostics)
	for _, mode := range []string{"channel-close", "connection-drop", "target-stop"} {
		for _, pty := range []bool{false, true} {
			t.Run(mode+map[bool]string{false: "/exec", true: "/pty"}[pty], func(t *testing.T) {
				stage, class := "setup", "unobserved"
				startedAt := time.Now()
				var sink *cancelSink
				var owner *session.Target
				var f *fixture
				selected := (mode == "target-stop" || mode == "connection-drop") && pty
				observedAvailable, observed := false, false
				timerAvailable := false
				timerCount := 0
				await := func(done <-chan struct{}, budget time.Duration, label string) {
					if !selected {
						p03Await(t, done, budget, label)
						return
					}
					observedAvailable = true
					observed = false
					select {
					case <-done:
						observed = true
					case <-time.After(budget):
						t.Fatal(label)
					}
				}
				defer func() {
					available, started, hasExit := false, false, false
					code, count, bytes := int64(-1), 0, uint64(0)
					if sink != nil {
						available = sink.resultAvailable.Load()
						started = sink.started.Load()
						hasExit = sink.hasExit.Load()
						bytes = sink.bytes.Load()
						if available && hasExit {
							code = int64(sink.exit.Load())
						}
					}
					if owner != nil {
						snapshot, _ := owner.Snapshot()
						count = snapshot.AuthenticatedConnections
					}
					if selected {
						if f != nil {
							f.bodyFailed = t.Failed()
							f.bodyObservationAvailable = true
						}
						t.Logf("P03_STOP stage=%s observed_available=%t observed=%t timers_available=%t timers=%d elapsed_ms=%d", stage, observedAvailable, observed, timerAvailable, timerCount, fixtureElapsed(startedAt))
					}
					t.Logf("P03_FIXTURE source=activity-events stage=%s result_available=%t code=%d class=%s elapsed_ms=%d authenticated=%d started_available=true started=%t bytes_available=true bytes=%d has_exit=%t", stage, available, code, class, fixtureElapsed(startedAt), count, started, bytes, hasExit)
				}()
				f = newFixture(t)
				clock := clocktest.New()
				sink = &cancelSink{ready: make(chan struct{}), exited: make(chan struct{})}
				owner = p03Owner(t, f, f.server.URL, clock, sink, t.TempDir())
				id, _ := owner.Identity()
				b := f.route(t, id)
				gs := f.helper.Signer
				ls := f.helper.Signer
				stage = "gateway-authenticate"
				gateway, e := gatewayClient(t, f, b, gs)
				if e != nil {
					class = fixtureErrorClass(e)
					t.Fatal("fixture boundary", class)
				}
				defer gateway.Close()
				stage = "inner-authenticate"
				inner, e := innerClient(t, gateway, b, ls)
				if e != nil {
					class = fixtureErrorClass(e)
					t.Fatal("fixture boundary", class)
				}
				defer inner.Close()
				stage = "channel-open"
				ch, requests, e := inner.OpenChannel("session", nil)
				if e != nil {
					class = fixtureErrorClass(e)
					t.Fatal("fixture boundary", class)
				}
				requestDone := make(chan struct{})
				go func() {
					defer close(requestDone)
					for range requests {
					}
				}()
				if pty {
					stage = "pty-request"
					ok, e := ch.SendRequest("pty-req", true, ssh.Marshal(struct {
						Name                  string
						Columns, Rows, PX, PY uint32
						Modes                 string
					}{"xterm", 80, 24, 0, 0, "\x00"}))
					if e != nil || !ok {
						class = fixtureErrorClass(e)
						if e == nil {
							class = "rejected"
						}
						t.Fatal("pty", class)
					}
				}
				command := "while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done"
				if runtime.GOOS == "windows" {
					// Amortize PowerShell dispatch over a bounded block. The native
					// diagnostic observed only 1,220,874 bytes from 32-byte calls
					// before the unchanged five-second saturation assertion. This
					// changes fixture generation, not SSH windows or cleanup budgets.
					command = "$chunk='x' * 4096;while ($true) {[Console]::Write($chunk)}"
				}
				stage = "start"
				ok, e := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{command}))
				if e != nil || !ok {
					class = fixtureErrorClass(e)
					if e == nil {
						class = "rejected"
					}
					t.Fatal("start", class)
				}
				// No channel reader: actual RFC4254 window backpressure saturates the target.
				stage = "saturation"
				await(sink.ready, 5*time.Second, "SSH output never saturated")
				begin := time.Now()
				stage = "cancel"
				switch mode {
				case "channel-close":
					if e = ch.Close(); e != nil {
						class = fixtureErrorClass(e)
						t.Fatal("fixture boundary", class)
					}
				case "connection-drop":
					inner.Close()
				case "target-stop":
					stopped := make(chan struct{})
					go func() { owner.Stop(); close(stopped) }()
					revoked := make(chan struct{})
					go func() {
						for {
							if id.Check() != nil {
								close(revoked)
								return
							}
							runtime.Gosched()
						}
					}()
					if selected {
						stage = "admission-revocation"
					}
					await(revoked, time.Second, "Stop did not revoke admission within one second")
					if selected {
						stage = "stop-join"
					}
					await(stopped, 5*time.Second, "Stop failed to join saturated process")
				}
				stage = "exit"
				await(sink.exited, 5*time.Second, "cancelled process never exited")
				stage = "join"
				if selected {
					stage = "request-join"
				}
				await(requestDone, 5*time.Second, "SSH request worker not joined")
				stage = "final-cleanup"
				owner.Stop()
				cleanupElapsed := time.Since(begin)
				if selected {
					stage = "cleanup-budget"
					observedAvailable = true
					observed = cleanupElapsed <= 5*time.Second
				}
				if cleanupElapsed > 5*time.Second {
					t.Fatal("controlled cleanup exceeded five seconds")
				}
				if selected {
					stage = "resume-rejection"
					observed = owner.Resume() != nil
					if !observed {
						t.Fatal("stopped session revived")
					}
					stage = "start-rejection"
					observed = owner.Start([32]byte{}) != nil
					if !observed {
						t.Fatal("stopped session revived")
					}
					stage = "identity-revocation"
					observed = id.Check() != nil
					if !observed {
						t.Fatal("stopped session revived")
					}
				} else {
					if owner.Resume() == nil || owner.Start([32]byte{}) == nil || id.Check() == nil {
						t.Fatal("stopped session revived")
					}
				}
				ds, _ := clock.Snapshot()
				if selected {
					stage = "timer-join"
					timerAvailable = true
					timerCount = len(ds)
					observed = timerCount == 0
				}
				if len(ds) != 0 {
					t.Fatal("target retained clock workers")
				}
				stage = "complete"
			})
		}
	}
	t.Run("descendant-and-stop-close-race", p03Descendant)
}

type barrierWriter struct {
	once  sync.Once
	ready chan struct{}
}

func (w *barrierWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "READY") {
		w.once.Do(func() { close(w.ready) })
	}
	return len(p), nil
}
func p03Descendant(t *testing.T) {
	f := newFixture(t)
	clock := clocktest.New()
	dir := t.TempDir()
	owner := p03Owner(t, f, f.server.URL, clock, nil, dir)
	c := p03Dial(t, f, owner)
	command := "sleep 600 & echo $! > child-pid;printf READY;wait"
	if runtime.GOOS == "windows" {
		command = "$p=Start-Process powershell.exe -ArgumentList '-NoLogo','-NoProfile','-Command','Start-Sleep -Seconds 600' -PassThru;[IO.File]::WriteAllText('child-pid',[string]$p.Id);[Console]::Write('READY');$p.WaitForExit()"
	}
	w := &barrierWriter{ready: make(chan struct{})}
	result := make(chan helperclient.Result, 1)
	go func() {
		result <- p03Exec(context.Background(), c, command, strings.NewReader(""), w, io.Discard)
	}()
	p03Await(t, w.ready, 5*time.Second, "descendant start barrier")
	raw, e := os.ReadFile(filepath.Join(dir, "child-pid"))
	if e != nil {
		t.Fatal(e)
	}
	pid, e := strconv.Atoi(strings.TrimSpace(string(raw)))
	if e != nil || pid <= 0 {
		t.Fatal("invalid synthetic pid")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); owner.Stop() }()
	}
	wg.Add(1)
	go func() { defer wg.Done(); c.Close() }()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	p03Await(t, done, 5*time.Second, "concurrent stop/close join")
	select {
	case r := <-result:
		if !r.Missing || r.HasExit || r.Signal != "" {
			t.Fatal("cancel invented exit", r)
		}
	case <-time.After(time.Second):
		t.Fatal("controller worker not joined")
	}
	args := []string{"-p", strconv.Itoa(pid), "-o", "stat="}
	tool := "ps"
	if runtime.GOOS == "windows" {
		tool = "powershell.exe"
		args = []string{"-NoProfile", "-NonInteractive", "-Command", "if (Get-Process -Id " + strconv.Itoa(pid) + " -ErrorAction SilentlyContinue) {exit 1}"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, tool, args...).Output()
	if runtime.GOOS == "windows" {
		if e != nil {
			t.Fatal("controlled Job descendant alive")
		}
	} else if e == nil && len(strings.TrimSpace(string(out))) > 0 && !strings.HasPrefix(strings.TrimSpace(string(out)), "Z") {
		t.Fatal("controlled group descendant alive")
	}
}

func TestP03NoReplay(t *testing.T) {
	f := newFixture(t)
	proxy := newRecoveryBridge(t, f)
	clock := clocktest.New()
	dir := t.TempDir()
	owner := p03Owner(t, f, proxy.server.URL, clock, nil, dir, proxy)
	id, _ := owner.Identity()
	tuple, _ := id.Tuple()
	c := p03Dial(t, f, owner)
	command := "printf x >> effects;printf READY;sleep 600"
	fresh := "printf x >> effects;exit 19"
	if runtime.GOOS == "windows" {
		command = "[IO.File]::AppendAllText('effects','x');[Console]::Write('READY');Start-Sleep -Seconds 600"
		fresh = "[IO.File]::AppendAllText('effects','x');exit 19"
	}
	w := &barrierWriter{ready: make(chan struct{})}
	result := make(chan helperclient.Result, 1)
	go func() {
		result <- p03Exec(context.Background(), c, command, strings.NewReader(""), w, io.Discard)
	}()
	p03Await(t, w.ready, 5*time.Second, "side effect barrier")
	epoch := proxy.activeEpoch(t)
	// A logical 25-hour jump exercises ownership and absence of reauthorization;
	// this is explicitly not P08's real 24-hour desktop/console acceptance.
	clock.Advance(25 * time.Hour)
	if id.Check() != nil {
		t.Fatal("logical age revoked grant")
	}
	f.restart()
	proxy.awaitClosed(t, epoch)
	proxy.mu.Lock()
	proxy.url = f.server.URL
	proxy.client = f.server.Client()
	proxy.mu.Unlock()
	waitTarget(t, owner, func(s session.Status) bool {
		return s.State == session.Reconnecting && s.Losses == 1 && s.AuthenticatedConnections == 0 && s.Generation == 1
	})
	select {
	case r := <-result:
		if !r.Missing || r.HasExit || r.Signal != "" {
			t.Fatal("lost result treated as success", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lost controller not joined")
	}
	waitClock(t, clock, func(d time.Duration) bool { return d < 250*time.Millisecond })
	clock.Advance(250 * time.Millisecond)
	waitTarget(t, owner, func(s session.Status) bool {
		return s.State == session.Waiting && s.Generation == 2 && s.AuthenticatedConnections == 0
	})
	if after, _ := id.Tuple(); after != tuple {
		t.Fatal("recovery replaced original identity")
	}
	if current, e := owner.Identity(); e != nil || current != id || id.Check() != nil {
		t.Fatal("recovery replaced grant")
	}
	raw, e := os.ReadFile(filepath.Join(dir, "effects"))
	if e != nil || string(raw) != "x" {
		t.Fatal("unknown operation replayed")
	}
	r := p03Exec(context.Background(), c, fresh, strings.NewReader(""), io.Discard, io.Discard)
	if !r.Missing || r.HasExit {
		t.Fatal("old authenticated connection revived")
	}
	next := p03Dial(t, f, owner)
	r = p03Exec(context.Background(), next, fresh, strings.NewReader(""), io.Discard, io.Discard)
	if !r.HasExit || r.Exit != 19 || r.Missing {
		t.Fatal("fresh authenticated channel failed", r)
	}
	raw, e = os.ReadFile(filepath.Join(dir, "effects"))
	if e != nil || string(raw) != "xx" {
		t.Fatal("side effect count not exactly one per explicit command")
	}
	owner.Stop()
	if owner.Resume() == nil || id.Check() == nil {
		t.Fatal("stopped recovery revived")
	}
	if ds, _ := clock.Snapshot(); len(ds) != 0 {
		t.Fatal("recovery timers not joined")
	}
}

// Fixture diagnostics contain only fixed classes and bounded monotonic scalars.
func fixtureElapsed(start time.Time) int64 {
	ms := time.Since(start).Milliseconds()
	if ms < 0 {
		return 0
	}
	if ms > 600000 {
		return 600000
	}
	return ms
}
func fixtureErrorClass(err error) string {
	if err == nil {
		return "none"
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline"
	}
	if errors.Is(err, io.EOF) {
		return "eof"
	}
	if errors.Is(err, os.ErrPermission) {
		return "permission"
	}
	return "other"
}
