package integration

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
)

// publicExecution is the compiled public assembly: `syt-server serve`, a
// consented headless `syt host` and the helper's standard OpenSSH tools
// configured only with the published known_hosts and one registered key.
type publicExecution struct {
	bin, dir, ca, address, url string
	server, host               *compiledProcess
	client                     *http.Client
	endpoint                   helperclient.Endpoint
	helper                     helperclient.Config
	tools                      *helperfixture.OpenSSH
}

func compiledExecution(t *testing.T) *publicExecution { return compiledExecutionWithWriter(t, nil) }
func compiledExecutionWithWriter(t *testing.T, diagnostics io.Writer) *publicExecution {
	return compiledExecutionWithParent(t, diagnostics, nil)
}

// The optional parent owns the public host process; it must preserve inheritance.
func compiledExecutionWithParent(t *testing.T, diagnostics io.Writer, parent func(*exec.Cmd)) *publicExecution {
	t.Helper()
	f := newFixture(t)
	origin := f.server.URL
	address := f.server.Listener.Addr().String()
	f.close()
	f.document.Server.PublicURL = origin
	f.document.Server.HTTPListen = address
	f.document.Server.SSHListen = freeAddress(t)
	advertise(t, &f.document, f.document.Server.SSHListen)
	f.document.Limits.MaxLoginAttemptsPerMinutePerSource = 1000
	raw, e := config.Encode(f.document)
	if e != nil {
		t.Fatal(e)
	}
	cfg := filepath.Join(f.dir, "server.toml")
	if e = os.WriteFile(cfg, raw, 0600); e != nil {
		t.Fatal(e)
	}
	serverBin, bin := compiledBinary(t, "syt-server"), compiledBinary(t, "syt")
	endpoint := issuerEndpoint(t, f.dir)
	p := &publicExecution{bin: bin, dir: f.dir, ca: f.document.TLS.CertificateFile, address: f.document.Server.SSHListen, url: origin}
	p.server = startCompiled(t, serverBin, "serve", "--config", cfg, "--issuer", endpoint)
	p.client, e = controller.TrustedTLSClient(p.ca)
	if e != nil {
		t.Fatal(e)
	}
	p.client.Timeout = time.Second
	awaitPublic(t, func() bool {
		r, e := p.client.Get(origin + "/health")
		if e != nil {
			return false
		}
		defer r.Body.Close()
		io.Copy(io.Discard, r.Body)
		return r.StatusCode == 200
	})
	invitation := filepath.Join(f.dir, "public-invite")
	issue := exec.Command(serverBin, "admin", "invite", "--config", cfg, "--issuer", endpoint, "--output", invitation)
	issue.Env = cleanFixtureEnvironment()
	if b, e := issue.CombinedOutput(); e != nil || len(b) != 0 {
		t.Fatal("public issuer failed")
	}
	// Cwd and shell originate only from this consenting target's local launch.
	p.host = &compiledProcess{cmd: exec.Command(bin, "host", "--yes", "--show-tui=false", "--lang", "en", "--relay", origin, "--invitation-file", invitation, "--tls-ca-file", p.ca), done: make(chan error, 1)}
	p.host.cmd.Dir = f.dir
	p.host.cmd.Env = cleanFixtureEnvironment()
	if runtime.GOOS != "windows" {
		p.host.cmd.Env = append(p.host.cmd.Env, "SHELL=/bin/sh")
	}
	p.host.cmd.Stdout = &compiledLockedOutput{mu: &p.host.outputMu, out: &p.host.out}
	p.host.cmd.Stderr = &compiledLockedOutput{mu: &p.host.outputMu, out: &p.host.err}
	if diagnostics != nil {
		p.host.cmd.Stderr = diagnostics
	}
	if parent != nil {
		parent(p.host.cmd)
	}
	stop, wait, e := controller.StartOpenSSH(p.host.cmd)
	if e != nil {
		t.Fatal(e)
	}
	p.host.stop = stop
	go func() { p.host.done <- wait() }()
	t.Cleanup(func() {
		if !p.host.joined {
			p.host.join(t)
		}
	})
	p.endpoint = p.host.awaitHelperLine(t, 15*time.Second)
	if p.endpoint.Gateway != p.address {
		t.Fatal("printed gateway is not the platform gateway")
	}
	knownText := publicKnownHostsText(t, p.client, origin)
	known, e := helperclient.ParseKnownHosts(knownText)
	if e != nil {
		t.Fatal(e)
	}
	p.helper = helperclient.Config{Endpoint: p.endpoint, Known: known, Signer: f.helper.Signer, Timeout: 5 * time.Second}
	p.tools = helperfixture.NewOpenSSH(t, knownText, f.helper)
	return p
}

// publicKnownHostsText reads the platform's public helper known_hosts lines.
func publicKnownHostsText(t *testing.T, client *http.Client, origin string) []byte {
	t.Helper()
	resp, e := client.Get(origin + relay.KnownHostsPath)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if e != nil || resp.StatusCode != http.StatusOK {
		t.Fatal("known_hosts unavailable", resp.StatusCode, e)
	}
	return raw
}

func awaitPublic(t *testing.T, condition func() bool) {
	t.Helper()
	awaitPublicWithin(t, 15*time.Second, condition)
}

// awaitPublicWithin is awaitPublic with an explicit bound.
func awaitPublicWithin(t *testing.T, bound time.Duration, condition func() bool) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(bound)
	for !condition() {
		select {
		case <-ticker.C:
		case <-deadline:
			t.Fatal("compiled public assembly not ready")
		}
	}
}

// origin is the platform's HTTPS origin.
func (p *publicExecution) origin() string { return p.url }

// ssh runs the helper's own `ssh [options] -J JUMP SESSION-ID command` and
// returns its exact stdout, stderr and exit status.
func (p *publicExecution) ssh(t *testing.T, stdin []byte, options []string, command string) ([]byte, []byte, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := append(append([]string(nil), options...), p.tools.SSHArgsTo(p.endpoint, command)...)
	if command == "" {
		args = append(append([]string(nil), options...), p.tools.SSHArgsTo(p.endpoint)...)
	}
	r, e := p.tools.Run(ctx, p.dir, stdin, p.tools.SSH, args...)
	if e != nil {
		t.Fatal("helper OpenSSH did not complete", e)
	}
	return r.Stdout, r.Stderr, r.Exit
}

// dial connects the registered helper key through the printed line.
func (p *publicExecution) dial(t *testing.T) *helperclient.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, e := helperclient.Dial(ctx, p.helper)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	return c
}

// TestP03RawOutput uses the compiled public platform and host over a real TLS
// relay and drives them with the helper's standard OpenSSH client (and the
// test helper client where exact SSH semantics beyond an exit code matter).
// It never substitutes a manually wired target or fake executor. The removed
// `syt connect` display, summary, result-file and local-input behaviours have
// no successor; standard OpenSSH writes remote bytes unmodified.
func TestP03RawOutput(t *testing.T) {
	p := compiledExecution(t)
	t.Run("binary-concurrent-nonzero", func(t *testing.T) {
		var wg sync.WaitGroup
		for _, exit := range []int{19, 37} {
			wg.Add(1)
			go func(exit int) {
				defer wg.Done()
				out, errout, code := p.ssh(t, nil, nil, exactCommand(exit))
				if !bytes.Equal(out, []byte{0, 255, 'o'}) || !bytes.Equal(errout, []byte{0, 254, 'e'}) || code != exit {
					t.Errorf("binary separate bytes/status failed: %d %d %d", len(out), len(errout), code)
				}
			}(exit)
		}
		wg.Wait()
	})
	t.Run("independent-stdin-backpressure", func(t *testing.T) {
		input := bytes.Repeat([]byte{0, 255, 1, 2, 3, 10}, 180000)
		command := "cat; printf 'stderr-marker' >&2; exit 0"
		if runtime.GOOS == "windows" {
			command = "[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput());[Console]::Error.Write('stderr-marker');exit 0"
		}
		out, errout, code := p.ssh(t, input, nil, command)
		if !bytes.Equal(out, input) || string(errout) != "stderr-marker" || code != 0 {
			t.Fatalf("execution stdin consumed/mixed: %d %d %d", len(out), len(errout), code)
		}
	})
	if runtime.GOOS != "windows" {
		t.Run("signal-outcome", func(t *testing.T) {
			// The target reports exit-signal, never an invented exit status.
			c := p.dial(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r, e := c.Exec(ctx, "kill -TERM $$", nil)
			if e != nil || r.HasExit || r.Signal != "TERM" || r.Missing || len(r.Stdout) != 0 || len(r.Stderr) != 0 {
				t.Fatalf("remote signal result %+v %v", r, e)
			}
			// OpenSSH maps a remote signal to its own failure status 255.
			out, _, code := p.ssh(t, nil, nil, "kill -TERM $$")
			if len(out) != 0 || code != 255 {
				t.Fatal("OpenSSH remote signal status", code)
			}
		})
	}
	t.Run("known-exit-held-open-stdin", func(t *testing.T) { publicHeldStdin(t, p) })
	t.Run("large-separate-output", func(t *testing.T) {
		command := "dd if=/dev/zero bs=4096 count=512 2>/dev/null; dd if=/dev/zero bs=4096 count=513 >&2 2>/dev/null; exit 0"
		if runtime.GOOS == "windows" {
			command = "$b=New-Object byte[] 4096;$o=[Console]::OpenStandardOutput();$e=[Console]::OpenStandardError();for($i=0;$i -lt 513;$i++){if($i -lt 512){$o.Write($b,0,$b.Length)};$e.Write($b,0,$b.Length)};exit 0"
		}
		out, errout, code := p.ssh(t, nil, nil, command)
		if len(out) != 4096*512 || len(errout) != 4096*513 || bytes.Count(out, []byte{0}) != len(out) || bytes.Count(errout, []byte{0}) != len(errout) || code != 0 {
			t.Fatalf("large exact streams: %d %d %d", len(out), len(errout), code)
		}
	})
	t.Run("raw-terminal-control-bytes", func(t *testing.T) {
		// The shared synthetic fixture (OSC 52, DCS, NUL, invalid UTF-8) reaches
		// the helper byte for byte; nothing in the product rewrites it.
		raw, rawErr, code := p.ssh(t, nil, nil, safeDisplayCommand(runtime.GOOS, safeDisplayFixture))
		if !bytes.Equal(raw, safeDisplayFixture) || len(rawErr) != 0 || code != 0 {
			t.Fatalf("raw fixture: length=%d want=%d stderr=%d code=%d", len(raw), len(safeDisplayFixture), len(rawErr), code)
		}
	})
	t.Run("target-local-cwd", func(t *testing.T) {
		command := "pwd"
		if runtime.GOOS == "windows" {
			command = "[Console]::Write((Get-Location).Path);exit 0"
		}
		out, _, code := p.ssh(t, nil, nil, command)
		actual, ae := os.Stat(strings.TrimSpace(string(out)))
		expected, ee := os.Stat(p.dir)
		if ae != nil || ee != nil || !os.SameFile(actual, expected) || code != 0 {
			t.Fatal("target cwd was not retained")
		}
	})
	t.Run("pty-public-shell", func(t *testing.T) {
		// An interactive PTY shell of the requested size through the printed
		// line. (System `ssh -tt` from a real local terminal is covered by
		// TestP03ExactExec/actual-openssh-pty-modes.)
		input := "stty size; echo public-pty-marker\nexit 19\n"
		if runtime.GOOS == "windows" {
			input = "[Console]::Write('public-pty-marker');exit 19\r\n"
		}
		c := p.dial(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var out, errout bytes.Buffer
		r, e := c.Run(ctx, helperclient.RunOptions{Terminal: &helperclient.TerminalOptions{Term: "xterm", Cols: 91, Rows: 33}, Stdin: strings.NewReader(input), Stdout: &out, Stderr: &errout})
		if e != nil || !r.HasExit || r.Exit != 19 || !bytes.Contains(out.Bytes(), []byte("public-pty-marker")) || runtime.GOOS != "windows" && !bytes.Contains(out.Bytes(), []byte("33 91")) || errout.Len() != 0 {
			t.Fatalf("public PTY streams/result: %+v %v %d %q", r, e, out.Len(), errout.String())
		}
	})
	if runtime.GOOS == "windows" {
		t.Run("unsigned-exit", func(t *testing.T) {
			c := p.dial(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r, e := c.Exec(ctx, "exit -2147483647", nil)
			if e != nil || !r.HasExit || r.Exit != 2147483649 || len(r.Stdout) != 0 || len(r.Stderr) != 0 {
				t.Fatal("uint32 status", r, e)
			}
		})
	}
	if runtime.GOOS != "windows" {
		t.Run("cancel-preserves-partial-bytes", func(t *testing.T) { publicCancel(t, p) })
	}
	t.Run("unknown-partial-loss-no-replay", func(t *testing.T) { publicUnknown(t, p) })
	p.host.join(t)
	if !p.server.joined {
		p.server.join(t)
	}
	if p.host.out.String() != "ssh -J "+p.endpoint.Jump+" "+p.endpoint.SessionID+"\n" {
		t.Fatal("target emitted session bytes")
	}
}

// safeDisplayFixture is the single synthetic terminal byte definition from
// which every platform command is generated: a BEL-terminated OSC 52, an
// ST-terminated DCS, visible text, NUL and one invalid UTF-8 byte.
var safeDisplayFixture = []byte("\x1b]52;c;Y2xpcGJvYXJk\x07\x1bPfake-hook\x1b\\safe\x00\xff")

// safeDisplayCommand writes exactly fixture to stdout and exits 0. Unix uses
// only octal printf escapes; Windows writes one raw byte array.
func safeDisplayCommand(goos string, fixture []byte) string {
	var b strings.Builder
	if goos == "windows" {
		values := make([]string, len(fixture))
		for i, c := range fixture {
			values[i] = strconv.Itoa(int(c))
		}
		b.WriteString("[Console]::OpenStandardOutput().Write([byte[]](")
		b.WriteString(strings.Join(values, ","))
		b.WriteString("),0," + strconv.Itoa(len(fixture)) + ");exit 0")
		return b.String()
	}
	b.WriteString("printf '")
	for _, c := range fixture {
		fmt.Fprintf(&b, "\\%03o", c)
	}
	b.WriteString("'; exit 0")
	return b.String()
}

// decodeSafeDisplayCommand independently recovers the bytes a generated
// command encodes, so both platform encodings are proven equivalent.
func decodeSafeDisplayCommand(goos, command string) ([]byte, bool) {
	if goos == "windows" {
		const prefix = "[Console]::OpenStandardOutput().Write([byte[]]("
		if !strings.HasPrefix(command, prefix) {
			return nil, false
		}
		body, tail, ok := strings.Cut(strings.TrimPrefix(command, prefix), "),0,")
		if !ok {
			return nil, false
		}
		var out []byte
		for _, field := range strings.Split(body, ",") {
			v, e := strconv.Atoi(field)
			if e != nil || v < 0 || v > 255 {
				return nil, false
			}
			out = append(out, byte(v))
		}
		return out, tail == strconv.Itoa(len(out))+");exit 0"
	}
	if !strings.HasPrefix(command, "printf '") || !strings.HasSuffix(command, "'; exit 0") {
		return nil, false
	}
	body := strings.TrimSuffix(strings.TrimPrefix(command, "printf '"), "'; exit 0")
	if len(body)%4 != 0 {
		return nil, false
	}
	var out []byte
	for i := 0; i < len(body); i += 4 {
		if body[i] != '\\' {
			return nil, false
		}
		v, e := strconv.ParseUint(body[i+1:i+4], 8, 8)
		if e != nil {
			return nil, false
		}
		out = append(out, byte(v))
	}
	return out, true
}

// TestP03SafeDisplayFixture proves the shared terminal-control fixture against
// the actual local platform shell. (The removed `syt connect` SafeDisplay
// view of it has no successor; helpers see the raw bytes.)
func TestP03SafeDisplayFixture(t *testing.T) {
	t.Run("platform-shell-bytes", func(t *testing.T) {
		for _, goos := range []string{"windows", "linux"} {
			decoded, ok := decodeSafeDisplayCommand(goos, safeDisplayCommand(goos, safeDisplayFixture))
			if !ok || !bytes.Equal(decoded, safeDisplayFixture) {
				t.Fatalf("%s command does not encode the shared fixture", goos)
			}
		}
		command := safeDisplayCommand(runtime.GOOS, safeDisplayFixture)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			shell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
			cmd = exec.CommandContext(ctx, shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command)
		} else {
			cmd = exec.CommandContext(ctx, "/bin/sh", "-c", command)
		}
		cmd.Env = cleanFixtureEnvironment()
		var out, errout bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errout
		if e := cmd.Run(); e != nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 0 {
			t.Fatalf("platform shell fixture command failed: %v", e)
		}
		if !bytes.Equal(out.Bytes(), safeDisplayFixture) || errout.Len() != 0 {
			t.Fatalf("platform shell bytes differ: length=%d want=%d stderr=%d", out.Len(), len(safeDisplayFixture), errout.Len())
		}
	})
}

// publicUnknown: the relay disappears while a command is running and has
// already produced output and a side effect. The helper keeps the exact
// partial bytes, gets no exit status (unknown, never success), and the side
// effect happened exactly once: nothing is replayed.
func publicUnknown(t *testing.T, p *publicExecution) {
	t.Helper()
	command := "printf 'partial-out';printf 'partial-err' >&2;printf x >> unknown-once;dd if=/dev/zero bs=4096 count=256 2>/dev/null;printf ready > unknown-ready;sleep 60"
	if runtime.GOOS == "windows" {
		command = "[Console]::Write('partial-out');[Console]::Error.Write('partial-err');[IO.File]::AppendAllText('unknown-once','x');$b=New-Object byte[] 4096;$o=[Console]::OpenStandardOutput();for($i=0;$i -lt 256;$i++){$o.Write($b,0,$b.Length)};[IO.File]::WriteAllText('unknown-ready','ready');Start-Sleep -Seconds 60"
	}
	c := p.dial(t)
	x, e := c.Start(command, strings.NewReader(""))
	if e != nil {
		t.Fatal(e)
	}
	awaitPublic(t, func() bool {
		b, e := os.ReadFile(filepath.Join(p.dir, "unknown-ready"))
		return e == nil && string(b) == "ready"
	})
	p.server.join(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, e := x.Wait(ctx)
	if e != nil {
		t.Fatal("unknown transport did not end the helper channel", e)
	}
	once, oe := os.ReadFile(filepath.Join(p.dir, "unknown-once"))
	tail := bytes.TrimPrefix(r.Stdout, []byte("partial-out"))
	if r.HasExit || r.Signal != "" || !r.Missing || !bytes.HasPrefix(r.Stdout, []byte("partial-out")) || bytes.Count(tail, []byte{0}) != len(tail) || string(r.Stderr) != "partial-err" || oe != nil || string(once) != "x" {
		t.Fatalf("raw partial loss/replay/result corrupted: %+v", r)
	}
}

// publicCancel: the helper cancels a running command after it produced
// output on both streams. The bytes already received are kept exactly, no
// status is invented, and the target's process is ended (no late output).
func publicCancel(t *testing.T, p *publicExecution) {
	c := p.dial(t)
	x, e := c.Start("printf 'cancel-out';printf 'cancel-err' >&2;sleep 60;printf late", strings.NewReader(""))
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if e = x.WaitOutput(ctx, "cancel-out"); e != nil {
		t.Fatal(e)
	}
	for !bytes.Equal(x.Stderr(), []byte("cancel-err")) {
		select {
		case <-ctx.Done():
			t.Fatal("stderr prefix not received")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	r, e := x.Wait(ctx)
	if e == nil || r.HasExit || r.Signal != "" || !r.Missing || string(r.Stdout) != "cancel-out" || string(r.Stderr) != "cancel-err" {
		t.Fatalf("cancel raw/result %+v %v", r, e)
	}
	// Since P03 (87ff340) the target aborts the whole inner connection when an
	// unfinished channel is cancelled, so no half-cancelled process can keep
	// writing into it; a fresh connection works at once.
	select {
	case <-c.InnerDone():
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled unfinished channel did not abort its inner connection")
	}
	again := p.dial(t)
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if r, e := again.Exec(ctx, exactCommand(19), nil); e != nil || !r.HasExit || r.Exit != 19 || !bytes.Equal(r.Stdout, []byte{0, 255, 'o'}) || !bytes.Equal(r.Stderr, []byte{0, 254, 'e'}) {
		t.Fatalf("fresh connection after cancel: %+v %v", r, e)
	}
}

// publicHeldStdin: a known remote exit is reported as soon as the command
// ends, although the helper's local stdin is still open.
func publicHeldStdin(t *testing.T, p *publicExecution) {
	release := filepath.Join(p.dir, "held-release")
	command := "printf ready;while [ ! -f held-release ];do :;done;exit 19"
	if runtime.GOOS == "windows" {
		command = "[Console]::Write('ready');while(!(Test-Path -LiteralPath 'held-release')){[Threading.Thread]::Sleep(10)};exit 19"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.tools.SSH, p.tools.SSHArgsTo(p.endpoint, command)...)
	cmd.Env = p.tools.Env()
	input, send, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer input.Close()
	defer send.Close()
	cmd.Stdin = input
	output, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	var errout bytes.Buffer
	cmd.Stderr = &errout
	if cmd.Start() != nil {
		t.Fatal("held stdin helper")
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	ready := make([]byte, 5)
	if _, e = io.ReadFull(output, ready); e != nil {
		t.Fatal(e)
	}
	if os.WriteFile(release, []byte("release"), 0600) != nil {
		t.Fatal("held release")
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case e = <-done:
	case <-time.After(3 * time.Second):
		send.Close()
		<-done
		t.Fatal("known result waited for local stdin EOF")
	}
	exit, ok := e.(*exec.ExitError)
	if !ok || exit.ExitCode() != 19 || string(ready) != "ready" || errout.Len() != 0 {
		t.Fatal("known remote status lost while local stdin stayed open", e)
	}
}
