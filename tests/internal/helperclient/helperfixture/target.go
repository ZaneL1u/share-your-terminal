package helperfixture

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
)

// TargetOptions select how a target runs.
type TargetOptions struct {
	// Binary is a compiled syt. Empty runs the same execution target
	// in-process (session.NewExecutionTarget with launch consent), which is
	// what `syt host` assembles.
	Binary string
	// Dir is the target working directory; a fresh temporary directory when
	// empty. Exec, shell and SFTP relative paths resolve here.
	Dir string
	// Env is appended to the compiled target's sanitized environment.
	Env []string
	// Timeout bounds waiting for the helper command line (default 30s).
	Timeout time.Duration
}

// Target is one running target sharing session.
type Target struct {
	// Line is the exact helper command printed by the target, without the
	// trailing newline.
	Line string
	// Endpoint is Line parsed independently of product code.
	Endpoint helperclient.Endpoint
	// Dir is the target working directory.
	Dir string

	cmd            *exec.Cmd
	stdout, stderr lockedBuffer
	done           chan struct{}
	waitErr        error
	inProcess      *session.Target
	stopOnce       sync.Once
	stopErr        error
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// StartTarget launches a consented target against p and waits until it has
// printed its helper command line. The target is stopped by t.Cleanup.
func (p *Platform) StartTarget(t testing.TB, o TargetOptions) *Target {
	t.Helper()
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	tg := &Target{Dir: o.Dir, done: make(chan struct{})}
	if tg.Dir == "" {
		tg.Dir = t.TempDir()
	}
	if o.Binary != "" {
		tg.startCompiled(t, p, o)
	} else {
		tg.startInProcess(t, p)
	}
	t.Cleanup(func() { _ = tg.Stop() })
	deadline := time.NewTimer(o.Timeout)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if line, ok := tg.commandLine(); ok {
			tg.Line = line
			break
		}
		select {
		case <-tg.done:
			t.Fatalf("target exited before printing its command: %v stdout %q stderr %q", tg.waitErr, tg.stdout.String(), tg.stderr.String())
		case <-deadline.C:
			t.Fatalf("no helper command: stdout %q stderr %q", tg.stdout.String(), tg.stderr.String())
		case <-tick.C:
		}
	}
	var e error
	if tg.Endpoint, e = helperclient.ParseCommand(tg.Line); e != nil {
		t.Fatalf("printed command %q: %v", tg.Line, e)
	}
	return tg
}

// commandLine reports the first complete stdout line.
func (tg *Target) commandLine() (string, bool) {
	if tg.inProcess != nil {
		line := tg.inProcess.Share().Command()
		return line, line != ""
	}
	out := tg.stdout.String()
	line, _, ok := strings.Cut(out, "\n")
	return line, ok
}

func (tg *Target) startCompiled(t testing.TB, p *Platform, o TargetOptions) {
	t.Helper()
	tg.cmd = exec.Command(o.Binary, "host", "--yes", "--show-tui=false", "--lang", "en", "--relay", p.URL, "--tls-ca-file", p.CAFile)
	tg.cmd.Dir = tg.Dir
	tg.cmd.Stdout, tg.cmd.Stderr = &tg.stdout, &tg.stderr
	env := CleanEnvironment()
	if runtime.GOOS != "windows" {
		env = append(env, "SHELL=/bin/sh")
	}
	tg.cmd.Env = append(env, o.Env...)
	if e := tg.cmd.Start(); e != nil {
		t.Fatal("target start failed: ", e)
	}
	go func() { tg.waitErr = tg.cmd.Wait(); close(tg.done) }()
}

func (tg *Target) startInProcess(t testing.TB, p *Platform) {
	t.Helper()
	d := config.Defaults()
	d.Server.PublicURL = p.URL
	o := process.Options{Cwd: tg.Dir}
	if runtime.GOOS != "windows" {
		o.Shell = "/bin/sh"
	}
	target, e := session.NewExecutionTarget(context.Background(), d, nil, nil, o)
	if e != nil {
		t.Fatal(e)
	}
	tg.inProcess = target
	if e = target.Authorize(true, nil); e != nil {
		target.Stop()
		t.Fatal(e)
	}
	if e = target.ConfigureClient(p.Client); e != nil {
		target.Stop()
		t.Fatal(e)
	}
	if e = target.Start(protocol.NoInvitation); e != nil {
		target.Stop()
		t.Fatal(e)
	}
	go func() { <-target.Done(); close(tg.done) }()
}

// Stdout and Stderr return the compiled target's exact output so far.
func (tg *Target) Stdout() string { return tg.stdout.String() }

// Stderr returns the compiled target's exact standard error so far.
func (tg *Target) Stderr() string { return tg.stderr.String() }

// Done is closed when the target has exited.
func (tg *Target) Done() <-chan struct{} { return tg.done }

// Status returns the in-process target status; compiled targets report
// their state on stderr instead.
func (tg *Target) Status() (session.Status, bool) {
	if tg.inProcess == nil {
		return session.Status{}, false
	}
	s, _ := tg.inProcess.Snapshot()
	return s, true
}

// ErrStopTimeout reports a target that did not exit after the stop request.
var ErrStopTimeout = errors.New("target did not exit")

// Stop ends sharing the way a user does: Ctrl-C (SIGINT) for a compiled
// target on Unix, process termination on Windows, Stop in-process. It joins
// the target and returns its exit error (nil for a clean exit 0).
func (tg *Target) Stop() error {
	tg.stopOnce.Do(func() {
		if tg.inProcess != nil {
			tg.inProcess.Stop()
			<-tg.done
			return
		}
		if runtime.GOOS == "windows" {
			_ = tg.cmd.Process.Kill()
		} else {
			_ = tg.cmd.Process.Signal(os.Interrupt)
		}
		select {
		case <-tg.done:
			tg.stopErr = tg.waitErr
		case <-time.After(15 * time.Second):
			_ = tg.cmd.Process.Kill()
			<-tg.done
			tg.stopErr = ErrStopTimeout
		}
	})
	return tg.stopErr
}

// CleanEnvironment is the caller's environment without any SYT_ variable,
// SSH agent or askpass, so neither product nor OpenSSH picks up developer
// configuration.
func CleanEnvironment() []string {
	out := []string{}
	for _, e := range os.Environ() {
		key, _, _ := strings.Cut(e, "=")
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "SYT_") || strings.HasPrefix(upper, "SSH_") || upper == "DISPLAY" || upper == "SHELL" {
			continue
		}
		out = append(out, e)
	}
	return out
}

var builds struct {
	sync.Mutex
	paths map[string]string
}

// Binary returns a compiled product command (for example "syt"). With
// SYT_NATIVE_BIN_DIR set it uses that frozen candidate binary; otherwise it
// builds the current source once per test binary into dir, which the caller
// owns (normally a top-level test's TempDir).
func Binary(t testing.TB, name, dir string) string {
	t.Helper()
	file := name
	if runtime.GOOS == "windows" {
		file += ".exe"
	}
	if frozen := os.Getenv("SYT_NATIVE_BIN_DIR"); frozen != "" {
		path := filepath.Join(frozen, file)
		if info, e := os.Stat(path); e != nil || !info.Mode().IsRegular() {
			t.Fatal("frozen candidate binary missing")
		}
		return path
	}
	builds.Lock()
	defer builds.Unlock()
	key := dir + "\x00" + name
	if path, ok := builds.paths[key]; ok {
		if _, e := os.Stat(path); e == nil {
			return path
		}
	}
	root, e := moduleRoot()
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, file)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-o", path, "./cmd/"+name)
	cmd.Dir = root
	cmd.Env = append(CleanEnvironment(), "CGO_ENABLED=0", "GOTOOLCHAIN="+toolchain.Name(), "GOFLAGS=-mod=readonly -buildvcs=false", "GOWORK=off")
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("build %s: %v\n%s", name, e, out)
	}
	if builds.paths == nil {
		builds.paths = map[string]string{}
	}
	builds.paths[key] = path
	return path
}

// moduleRoot finds the repository's go.mod upward from the working directory.
func moduleRoot() (string, error) {
	dir, e := os.Getwd()
	if e != nil {
		return "", e
	}
	for {
		if _, e = os.Stat(filepath.Join(dir, "go.mod")); e == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("go.mod not found")
		}
		dir = parent
	}
}
