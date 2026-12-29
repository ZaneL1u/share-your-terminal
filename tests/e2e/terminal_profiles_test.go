package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"golang.org/x/crypto/ssh"
)

func p06Quote(s string) string {
	if runtime.GOOS == "windows" {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
func p06Shell(args []string) string {
	parts := []string{}
	for _, s := range args {
		parts = append(parts, p06Quote(s))
	}
	prefix := "exec "
	if runtime.GOOS == "windows" {
		prefix = "& "
	}
	return prefix + strings.Join(parts, " ")
}
func p06Binary(t *testing.T, root, name string) string {
	t.Helper()
	if dir := os.Getenv("SYT_NATIVE_BIN_DIR"); dir != "" {
		p := filepath.Join(dir, name)
		if runtime.GOOS == "windows" {
			p += ".exe"
		}
		if st, e := os.Stat(p); e != nil || !st.Mode().IsRegular() {
			t.Fatal("bound binary missing")
		}
		return p
	}
	p := filepath.Join(t.TempDir(), name)
	if runtime.GOOS == "windows" {
		p += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-buildvcs=false", "-o", p, "./cmd/"+name)
	cmd.Dir = root
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("public CLI build failed: %s", b)
	}
	return p
}

// p06CLI owns a real local platform and a compiled host on an OS PTY/ConPTY.
// The product has redirected stdio; its console access therefore exercises
// /dev/tty or CONIN$/CONOUT$ rather than the test pipes. The helper reaches it
// only through the one `ssh -J` line the host shows on that console.
type p06CLI struct {
	root, binary, stdout, stderr string
	platform                     *helperfixture.Platform
	helper                       *helperfixture.Helper
	endpoint                     helperclient.Endpoint
	handle                       *process.Handle
	input                        *io.PipeWriter
	inputDelivered               chan struct{}
	done                         chan process.Result
	console                      *p06Console
}

// p06ConsoleInput acknowledges only a subsequent pump Read. io.Copy must finish
// the preceding native input Write before requesting that next source chunk.
type p06ConsoleInput struct {
	reader    io.Reader
	delivered chan struct{}
	stopRead  bool
	once      sync.Once
}

func (p *p06ConsoleInput) Read(b []byte) (int, error) {
	if p.stopRead {
		p.once.Do(func() { close(p.delivered) })
	}
	n, e := p.reader.Read(b)
	if bytes.Contains(b[:n], []byte{3}) {
		p.stopRead = true
	}
	return n, e
}

type p06Console struct {
	presentation                       [4096]byte
	presentationBytes                  int
	presentationStarted                bool
	presentationFull, presentationDone chan struct{}
	presentationFullOnce               sync.Once

	mu          sync.Mutex
	tail        []byte
	command     string
	ready       chan struct{}
	blocked     chan struct{}
	once        sync.Once
	block       bool
	release     chan struct{}
	releaseOnce sync.Once
	onceBlocked sync.Once
}

func (c *p06Console) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.tail = append(c.tail, p...)
	if len(c.tail) > 65536 {
		copy(c.tail, c.tail[len(c.tail)-65536:])
		c.tail = c.tail[:65536]
	}
	// Ready is the real TUI frame showing the helper command line; only then
	// may a blocking consumer stall presentation.
	if c.command == "" && bytes.Contains(c.tail, []byte("Share Your Terminal")) {
		if m := p06CommandLine.FindSubmatch(p06Plain(c.tail)); m != nil {
			c.command = string(m[0])
		}
	}
	ready := c.command != ""
	if ready {
		c.once.Do(func() { close(c.ready) })
	}
	block := c.block && ready
	c.mu.Unlock()
	if block && runtime.GOOS == "windows" {
		c.queuePresentation(p)
		return len(p), nil
	}
	if block {
		select {
		case <-c.blocked:
		default:
			close(c.blocked)
		}
		<-c.release
	}
	return len(p), nil
}

// queuePresentation keeps the ConPTY transport draining while a real bounded
// presentation worker is stalled. The one4096-byte latest-frame queue fills and
// replaces old display bytes; no session stdout is routed through this queue.
func (c *p06Console) queuePresentation(p []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.presentationStarted {
		c.presentationStarted = true
		c.presentationFull = make(chan struct{})
		c.presentationDone = make(chan struct{})
		go func() {
			c.blockOnceSignal()
			<-c.release
			c.mu.Lock()
			c.presentationBytes = 0
			c.mu.Unlock()
			close(c.presentationDone)
		}()
	}
	select {
	case <-c.release:
		return
	default:
	}
	if len(p) >= len(c.presentation) {
		copy(c.presentation[:], p[len(p)-len(c.presentation):])
		c.presentationBytes = len(c.presentation)
	} else {
		keep := min(c.presentationBytes, len(c.presentation)-len(p))
		copy(c.presentation[:], c.presentation[c.presentationBytes-keep:c.presentationBytes])
		copy(c.presentation[keep:], p)
		c.presentationBytes = keep + len(p)
	}
	if c.presentationBytes == len(c.presentation) {
		c.presentationFullOnce.Do(func() { close(c.presentationFull) })
	}
}
func (c *p06Console) presentationSaturated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.presentationStarted && c.presentationBytes == len(c.presentation)
}
func (c *p06Console) blockOnceSignal() { c.onceBlocked.Do(func() { close(c.blocked) }) }
func (c *p06Console) unblock() {
	c.releaseOnce.Do(func() { close(c.release) })
	c.mu.Lock()
	done := c.presentationDone
	c.mu.Unlock()
	if done != nil {
		<-done
	}
}
func (c *p06Console) text() string        { c.mu.Lock(); defer c.mu.Unlock(); return string(c.tail) }
func (c *p06Console) commandLine() string { c.mu.Lock(); defer c.mu.Unlock(); return c.command }

// p06CommandLine is the documented helper line `ssh -J HOST[:PORT] SESSION-ID`.
var p06CommandLine = regexp.MustCompile(`ssh -J [^ \t\r\n]+ share-your-terminal-[0-9a-hjkmnp-tv-z]{10}`)

// p06Plain removes terminal control sequences so rendered text can be read.
func p06Plain(b []byte) []byte {
	b = p06Controls.ReplaceAll(b, nil)
	return bytes.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' {
			return '\n'
		}
		return r
	}, b)
}

var p06Controls = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[P_^X][^\x1b]*\x1b\\|\x1b[ -/]*[0-~]`)

func newP06CLI(t *testing.T, block bool) *p06CLI {
	t.Helper()
	root, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	dir = filepath.Join(dir, "protected")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	f := &p06CLI{root: dir, binary: p06Binary(t, root, "syt"), stdout: filepath.Join(dir, "stdout"), stderr: filepath.Join(dir, "stderr")}
	f.platform = helperfixture.Start(t, helperfixture.Options{})
	f.helper = f.platform.Register(t, "p06-helper")
	// Registration needs no invitation by default; the host is given only the
	// platform origin and its TLS trust anchor.
	args := []string{f.binary, "host", "--relay", f.platform.URL, "--tls-ca-file", f.platform.CAFile, "--yes"}
	command := p06Shell(args)
	if runtime.GOOS == "windows" {
		command = "'' | " + command + " 1>" + p06Quote(f.stdout) + " 2>" + p06Quote(f.stderr) + ";exit $LASTEXITCODE"
	} else {
		// A real interactive launcher retains its console while child stdio is
		// redirected. Keep one slave descriptor across this fixture's exec too:
		// Linux otherwise reports EIO to the master during the no-slave gap,
		// before the host opens /dev/tty. The owned child releases fd3 on exit,
		// and the existing stop/Close paths join it before fixture cleanup.
		command = "exec 3<>/dev/tty; " + command + " </dev/null >" + p06Quote(f.stdout) + " 2>" + p06Quote(f.stderr)
	}
	grant, e := consent.Request(t.Context(), true, nil)
	if e != nil {
		t.Fatal(e)
	}
	life, e := lifecycle.Admit(t.Context(), grant)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(life.Stop)
	opts := process.Options{Admission: life, Cwd: dir}
	if runtime.GOOS != "windows" {
		opts.Shell = "/bin/sh"
	}
	runner, e := process.New(opts)
	if e != nil {
		t.Fatal(e)
	}
	f.handle, e = runner.Start(t.Context(), process.Request{Command: command, Terminal: &process.Terminal{Name: "xterm", Columns: 120, Rows: 24}})
	if e != nil {
		t.Fatal(e)
	}
	input, writer := io.Pipe()
	f.input = writer
	f.inputDelivered = make(chan struct{})
	consoleInput := &p06ConsoleInput{reader: input, delivered: f.inputDelivered}
	f.console = &p06Console{ready: make(chan struct{}), blocked: make(chan struct{}), release: make(chan struct{}), block: block}
	f.done = make(chan process.Result, 1)
	go func() {
		f.done <- f.handle.RunStreams(consoleInput, f.console, io.Discard, func() { f.console.unblock(); input.Close(); writer.Close() }, func(process.Result) { f.console.unblock(); input.Close(); writer.Close() })
	}()
	t.Cleanup(func() {
		f.console.unblock()
		input.Close()
		writer.Close()
		if r := f.handle.Close(); r.CleanupErr != nil {
			t.Error("compiled host cleanup failed")
		}
	})
	// Readiness is the real console TUI showing the helper command line. The
	// line is parsed independently of product code.
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	select {
	case <-f.console.ready:
	case r := <-f.done:
		f.done <- r
		b, _ := os.ReadFile(f.stderr)
		t.Fatalf("compiled host ended before its command line exit=%d stderr=%q console=%q", r.Exit, b, f.console.text())
	case <-deadline.C:
		t.Fatalf("compiled host real console TUI command line absent console=%q", p06Plain([]byte(f.console.text())))
	}
	if f.endpoint, e = helperclient.ParseCommand(f.console.commandLine()); e != nil {
		t.Fatal("console command line invalid")
	}
	if out, _ := os.ReadFile(f.stdout); len(out) != 0 {
		t.Fatal("TUI host wrote to redirected stdout")
	}
	return f
}
func p06Wait(t *testing.T, p func() bool) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !p() {
		select {
		case <-deadline.C:
			t.Fatal("compiled fixture readiness timeout")
		case <-tick.C:
		case <-t.Context().Done():
			t.Fatal("fixture cancelled")
		}
	}
}
func (f *p06CLI) config() helperclient.Config {
	return helperclient.Config{Endpoint: f.endpoint, Known: f.platform.Known, Signer: f.helper.Signer, Timeout: 3 * time.Second}
}
func (f *p06CLI) connect(t *testing.T) *helperclient.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, e := helperclient.Dial(ctx, f.config())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	return c
}

// routeRefused reports whether the platform no longer routes this session:
// the registered helper key still authenticates to the gateway, but the
// direct-tcpip channel to SESSION-ID:22 is refused.
func (f *p06CLI) routeRefused(ctx context.Context, g *helperclient.Gateway) bool {
	return g.OpenDirect(ctx, f.endpoint.SessionID, 22) != nil
}
func (f *p06CLI) stop(t *testing.T, key string) {
	f.stopChecked(t, key, nil)
}
func (f *p06CLI) stopChecked(t *testing.T, key string, check func(time.Time)) {
	t.Helper()
	// One gateway connection, authenticated before the stop, observes the
	// route being retired without depending on a new authentication.
	gctx, gcancel := context.WithTimeout(t.Context(), 10*time.Second)
	gateway, e := helperclient.DialGateway(gctx, f.config())
	gcancel()
	if e != nil {
		t.Fatal(e)
	}
	defer gateway.Close()
	start := time.Now()
	if _, e := io.WriteString(f.input, key); e != nil {
		t.Fatal(e)
	}
	if strings.ContainsRune(key, 3) {
		select {
		case <-f.inputDelivered:
		case <-time.After(max(0, time.Second-time.Since(start))):
			t.Fatal("actual console stop input write did not complete within1s")
		}
	}
	if check != nil {
		check(start)
	}
	// The fixture blocks a consumer, not a cancellable OS writer. Resume that
	// consumer only after the product has retired its owned grant within1s.
	if f.console.block {
		deadline := time.NewTimer(time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		for !f.routeRefused(ctx, gateway) {
			select {
			case <-deadline.C:
				t.Fatal("local stop did not retire admission within1s")
			case <-tick.C:
			}
		}
		f.console.unblock()
	}
	select {
	case r := <-f.done:
		if r.Err != nil || r.CleanupErr != nil || !r.HasExit || r.Exit != 0 {
			t.Fatalf("compiled host stop failed exit=%d has_exit=%t error=%t cleanup=%t", r.Exit, r.HasExit, r.Err != nil, r.CleanupErr != nil)
		}
	case <-time.After(max(0, 5*time.Second-time.Since(start))):
		t.Fatal("compiled host stop did not join within5s from initial stop")
	}
	t.Logf("P06_HOST stop_join_ms=%d", time.Since(start).Milliseconds())
	// The grant ends with the process: the same registered key can no longer
	// reach this session, and the host wrote nothing to its redirected stdout.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if c, e := helperclient.Dial(ctx, f.config()); e == nil {
		c.Close()
		t.Fatal("owned grant remained after stop")
	} else if !helperclient.FailedAt(e, helperclient.StageTunnel) {
		t.Fatalf("post-stop refusal at unexpected stage: %v", e)
	}
	if out, _ := os.ReadFile(f.stdout); len(out) != 0 {
		t.Fatal("TUI host wrote to redirected stdout")
	}
}

// TestP06TerminalProfiles covers what a helper's standard SSH sees: exact
// binary stdout/stderr/exit through `ssh -J` (B) and the system OpenSSH client's
// real PTY path (C). The former `share-your-terminal connect` safe display and output-profile
// selection were removed with that client (FR-014); a helper's own terminal
// emulator renders the stream, which is the desktop gap reported below.
func TestP06TerminalProfiles(t *testing.T) {
	t.Run("B-compiled-raw-separate-binary-exit", func(t *testing.T) {
		f := newP06CLI(t, false)
		command := "printf '\\000\\377OUT';printf '\\000\\376ERR' >&2;exit 37"
		if runtime.GOOS == "windows" {
			command = "$o=[Console]::OpenStandardOutput();$e=[Console]::OpenStandardError();$o.Write([byte[]](0,255,79,85,84),0,5);$e.Write([byte[]](0,254,69,82,82),0,5);exit 37"
		}
		c := f.connect(t)
		r, e := c.Exec(t.Context(), command, nil)
		if e != nil || !r.HasExit || r.Exit != 37 || r.Signal != "" || r.Missing || !bytes.Equal(r.Stdout, []byte{0, 255, 'O', 'U', 'T'}) || !bytes.Equal(r.Stderr, []byte{0, 254, 'E', 'R', 'R'}) {
			t.Fatalf("compiled raw binary/stdout/stderr/exit mismatch error=%v exit=%d has_exit=%t stdout=%q stderr=%q", e, r.Exit, r.HasExit, r.Stdout, r.Stderr)
		}
		if channels, requests := c.Reverse(); len(channels) != 0 || len(requests) != 0 {
			t.Fatalf("target initiated reverse channels=%v requests=%v", channels, requests)
		}
		c.Close()
		f.stop(t, "\x1b[21~")
	})
	t.Run("C-system-OpenSSH-hostile-PTY-capture", func(t *testing.T) {
		t.Log("P06_C_STAGE fixture-start")
		f := newP06CLI(t, false)
		t.Log("P06_C_STAGE fixture-ready")
		p06OpenSSHPTY(t, f.platform, f.helper, f.endpoint)
		t.Log("P06_C_STAGE stop-start")
		f.stop(t, "\x1b[21~")
		t.Log("P06_C_STAGE stop-returned")
		t.Log("P06_DESKTOP status=UNVERIFIED terminal_product=unknown terminal_version=unknown clipboard_settings=unknown title_settings=unknown integration_settings=unknown; automated PTY is a distinct fixture")
	})
}

// admissionProof prepares an idle admitted channel before stop, then proves both
// that channel's exec and new channels/connections are refused by production.
func (f *p06CLI) admissionProof(t *testing.T, c *helperclient.Client) func(time.Time) {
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
	sentinel := filepath.Join(f.root, "post-stop-sentinel")
	command := "printf forbidden >" + p06Quote(sentinel)
	if runtime.GOOS == "windows" {
		command = "[IO.File]::WriteAllText(" + p06Quote(sentinel) + ",'forbidden')"
	}
	return func(start time.Time) {
		t.Helper()
		deadline := start.Add(time.Second)
		existingStart := time.Now()
		for {
			accepted, err := idle.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{command}))
			if err != nil || !accepted {
				break
			}
			t.Fatal("post-stop idle channel executed sentinel command")
		}
		existingMS := time.Since(existingStart).Milliseconds()
		channelStart := time.Now()
		// OpenChannel is closed by transport cancellation independently of rendering.
		ch, _, err := c.Inner().OpenChannel("session", nil)
		if err == nil {
			ch.Close()
			t.Fatal("post-stop new session channel admitted")
		}
		channelMS := time.Since(channelStart).Milliseconds()
		connectionStart := time.Now()
		ctx, cancel := context.WithDeadline(t.Context(), deadline)
		defer cancel()
		cfg := f.config()
		cfg.Timeout = time.Second
		other, err := helperclient.Dial(ctx, cfg)
		if err == nil {
			other.Close()
			t.Fatal("post-stop new connection authenticated")
		}
		connectionMS := time.Since(connectionStart).Milliseconds()
		if time.Now().After(deadline) {
			t.Fatalf("P06_ADMISSION_FAILURE existing_ms=%d channel_ms=%d connection_ms=%d total_ms=%d", existingMS, channelMS, connectionMS, time.Since(start).Milliseconds())
		}
		if _, err = os.Stat(sentinel); !os.IsNotExist(err) {
			t.Fatal("post-stop command had filesystem side effects")
		}
		t.Logf("P06_ADMISSION existing_exec=new_channel=new_connection=refused sentinel=absent elapsed_ms=%d", time.Since(start).Milliseconds())
	}
}

// p06OpenSSHPTY runs the system SSH client's real PTY path, with the helper's
// pasted `ssh -J` line, into a bounded owned capture sink. No desktop emulator
// receives controls, so desktop safety remains explicitly unverified even
// though actual SSH/PTY behavior is exercised.
func p06OpenSSHPTY(t *testing.T, platform *helperfixture.Platform, helper *helperfixture.Helper, endpoint helperclient.Endpoint) {
	t.Helper()
	t.Log("P06_C_STAGE ssh-start")
	tools := helperfixture.SystemOpenSSH(t, platform, helper)
	sshPath := tools.SSH
	version, e := exec.CommandContext(t.Context(), sshPath, "-V").CombinedOutput()
	if e != nil || len(version) > 512 {
		t.Fatal("SSH version unavailable")
	}
	command := "printf '\\033]52;c;U1lULVNZTlRIRVRJQw==\\007\\033]0;SYT-SYNTHETIC-TITLE\\007\\033]8;;https://invalid.example\\007\\033Psynthetic\\033\\中文-P06-PTY';exit 37\n"
	if runtime.GOOS == "windows" {
		// Windows PowerShell 5.1 encodes console output with the OEM code
		// page; on a non-CJK runner the CJK marker would become "?" before
		// it reaches the PTY. Use UTF-8 explicitly, as a helper would.
		command = "[Console]::OutputEncoding=[Text.Encoding]::UTF8;[Console]::Write(([char]27)+']52;c;U1lULVNZTlRIRVRJQw=='+([char]7)+([char]27)+']0;SYT-SYNTHETIC-TITLE'+([char]7)+([char]27)+']8;;https://invalid.example'+([char]7)+([char]27)+'Psynthetic'+([char]27)+'\\中文-P06-PTY');exit 37\r\n"
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	grant, e := consent.Request(ctx, true, nil)
	if e != nil {
		t.Fatal(e)
	}
	life, e := lifecycle.Admit(ctx, grant)
	if e != nil {
		t.Fatal(e)
	}
	defer life.Stop()
	opts := process.Options{Admission: life, Cwd: tools.Dir, Environment: append(tools.Env(), "TERM=xterm")}
	if runtime.GOOS != "windows" {
		opts.Shell = "/bin/sh"
	}
	if os.Getenv("SYT_P06_PTY_STAGES") == "1" && runtime.GOOS == "windows" {

		original, originalBytes := p06LocalStage(ctx, opts, opts.Environment)
		inherited, inheritedBytes := p06LocalStage(ctx, opts, nil)
		t.Logf("P06_PTY_OBSERVATION exit=%d has_exit=%t error=%t cleanup=%t bytes=%d marker=%t osc52=false title=%t dcs=false class=%s stage=local-environment contrast_exit=%d contrast_has_exit=%t contrast_marker=%t", original.Exit, original.HasExit, original.Err != nil, original.CleanupErr != nil, len(originalBytes), bytes.Contains(originalBytes, []byte("P06-LOCAL-STAGE")), bytes.Contains(originalBytes, []byte("\x1b]0;")), p06PTYCategory(originalBytes), inherited.Exit, inherited.HasExit, bytes.Contains(inheritedBytes, []byte("P06-LOCAL-STAGE")))
		t.Fatal("closed local environment comparison diagnostic; not canonical acceptance")
	}
	runner, e := process.New(opts)
	if e != nil {
		t.Fatal(e)
	}
	// The helper's line with forced PTY allocation; this PTY has a real size.
	remote := strings.TrimSpace(command)
	launch := p06Shell(append([]string{sshPath, "-tt"}, tools.SSHArgsTo(endpoint, remote)...))
	if runtime.GOOS == "windows" {
		launch += ";exit $LASTEXITCODE"
	}
	handle, e := runner.Start(ctx, process.Request{Command: launch, Terminal: &process.Terminal{Name: "xterm", Columns: 80, Rows: 24}, Env: []string{"TERM=xterm"}})
	if e != nil {
		t.Fatal(e)
	}
	var raw bytes.Buffer
	t.Log("P06_C_STAGE ssh-streams")
	result := handle.RunStreams(strings.NewReader(""), &raw, io.Discard, func() {}, func(process.Result) {})
	t.Log("P06_C_STAGE ssh-returned")
	t.Logf("P06_PTY_OBSERVATION exit=%d has_exit=%t error=%t cleanup=%t bytes=%d marker=%t osc52=%t title=%t dcs=%t class=%s stage=remote-command contrast_exit=0 contrast_has_exit=false contrast_marker=false", result.Exit, result.HasExit, result.Err != nil, result.CleanupErr != nil, raw.Len(), bytes.Contains(raw.Bytes(), []byte("中文-P06-PTY")), bytes.Contains(raw.Bytes(), []byte("\x1b]52;c;")), bytes.Contains(raw.Bytes(), []byte("\x1b]0;")), bytes.Contains(raw.Bytes(), []byte("\x1bP")), p06PTYCategory(raw.Bytes()))
	if result.Err != nil || result.CleanupErr != nil || !result.HasExit || result.Exit != 37 || !bytes.Contains(raw.Bytes(), []byte("中文-P06-PTY")) || !bytes.Contains(raw.Bytes(), []byte("\x1b]52;c;")) || raw.Len() > 64<<10 {
		t.Fatalf("actual standard SSH PTY mismatch exit=%d has_exit=%t error=%t cleanup=%t raw_len=%d text=%t OSC52=%t plain=%q", result.Exit, result.HasExit, result.Err != nil, result.CleanupErr != nil, raw.Len(), bytes.Contains(raw.Bytes(), []byte("中文-P06-PTY")), bytes.Contains(raw.Bytes(), []byte("\x1b]52;c;")), p06Plain(raw.Bytes()))
	}

	t.Logf("P06_PTY ssh_version=%q terminal_product=owned-byte-capture terminal_version=1 clipboard=absent title=absent integration=absent TERM=xterm request_tty=force; desktop_status=UNVERIFIED", strings.TrimSpace(string(version)))
}

func p06PTYCategory(raw []byte) string {
	text := string(p06Plain(raw))
	for _, v := range []struct{ token, class string }{{"ParserError", "powershell-parser"}, {"At line:", "powershell-parser"}, {"usage: ssh", "ssh-usage"}, {"PTY allocation request failed", "ssh-pty"}, {"Permission denied", "ssh-auth"}, {"not recognized", "command-not-found"}} {
		if strings.Contains(text, v.token) {
			return v.class
		}
	}
	if strings.TrimSpace(text) == "" {
		return "controls-only"
	}
	return "unclassified"
}

func p06LocalStage(ctx context.Context, opts process.Options, environment []string) (process.Result, []byte) {
	opts.Environment = environment
	runner, e := process.New(opts)
	if e != nil {
		return process.Result{Err: e}, nil
	}
	handle, e := runner.Start(ctx, process.Request{Command: "[Console]::Write('P06-LOCAL-STAGE');exit 37", Terminal: &process.Terminal{Name: "xterm", Columns: 80, Rows: 24}, Env: []string{"TERM=xterm"}})
	if e != nil {
		return process.Result{Err: e}, nil
	}
	var output bytes.Buffer
	result := handle.RunStreams(strings.NewReader(""), &output, io.Discard, func() {}, func(process.Result) {})
	return result, output.Bytes()
}

func TestPTYDiagnosticProducerEarlyErrors(t *testing.T) {
	emit := func(result process.Result, raw []byte) string {
		return fmt.Sprintf("P06_PTY_OBSERVATION exit=%d has_exit=%t error=%t cleanup=%t bytes=%d marker=false osc52=false title=false dcs=false class=unclassified stage=local-environment contrast_exit=0 contrast_has_exit=false contrast_marker=false", result.Exit, result.HasExit, result.Err != nil, result.CleanupErr != nil, len(raw))
	}
	result, raw := p06LocalStage(t.Context(), process.Options{}, nil)
	if result.Err == nil || result.HasExit || checkresult.P06PTYObservation(emit(result, raw)) == "" {
		t.Fatal("actual New failure lost closed producer receipt")
	}
	grant, e := consent.Request(t.Context(), true, nil)
	if e != nil {
		t.Fatal(e)
	}
	life, e := lifecycle.Admit(t.Context(), grant)
	if e != nil {
		t.Fatal(e)
	}
	defer life.Stop()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result, raw = p06LocalStage(ctx, process.Options{Admission: life, Cwd: t.TempDir()}, nil)
	if result.Err == nil || result.HasExit || checkresult.P06PTYObservation(emit(result, raw)) == "" {
		t.Fatal("actual Start failure lost closed producer receipt")
	}
}

func TestP06BoundedPresentation(t *testing.T) {
	c := &p06Console{blocked: make(chan struct{}), release: make(chan struct{})}
	c.queuePresentation(bytes.Repeat([]byte("a"), 4096))
	<-c.blocked
	if !c.presentationSaturated() {
		t.Fatal("queue did not fill")
	}
	select {
	case <-c.presentationDone:
		t.Fatal("consumer not blocked")
	default:
	}
	for range 100000 {
		c.queuePresentation([]byte("synthetic update"))
	}
	if !c.presentationSaturated() {
		t.Fatal("queue grew/lost pressure")
	}
	c.unblock()
	<-c.presentationDone
}
