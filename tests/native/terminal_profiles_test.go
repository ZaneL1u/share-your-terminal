package native_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
)

type p06FixtureProof struct {
	Stop                *p06StopProof   `json:"stop"`
	SchemaVersion       int             `json:"schema_version"`
	OS                  string          `json:"os"`
	Arch                string          `json:"arch"`
	AutomatedTerminal   string          `json:"automated_terminal"`
	OpenSSHVersion      string          `json:"openssh_version"`
	AutomatedSettings   string          `json:"automated_settings"`
	DesktopStatus       string          `json:"desktop_status"`
	DesktopProduct      string          `json:"desktop_product"`
	DesktopVersion      string          `json:"desktop_version"`
	ClipboardSettings   string          `json:"clipboard_settings"`
	TitleSettings       string          `json:"title_settings"`
	IntegrationSettings string          `json:"integration_settings"`
	Publisher           string          `json:"publisher"`
	BootstrapURL        string          `json:"bootstrap_url"`
	Launcher            string          `json:"launcher"`
	LauncherSHA256      string          `json:"launcher_sha256"`
	Script              []byte          `json:"script"`
	Manifest            []byte          `json:"manifest"`
	Signature           []byte          `json:"signature"`
	Modulus             string          `json:"modulus"`
	Exponent            string          `json:"exponent"`
	Bindings            []p05Binding    `json:"bindings"`
	Shells              []p05ShellProof `json:"shells"`
	Cases               []string        `json:"cases"`
}

func TestP06TerminalProfiles(t *testing.T) {
	h := p06BootstrapHost(t, false)
	sshVersion := ""
	t.Run("B-exact-raw-SSH", func(t *testing.T) {
		code, out, errout := h.fixture.runController(h.endpoint, p05ExactCommand())
		if code != 19 || string(out) != "P05-OUT" || string(errout) != "P05-ERR" {
			t.Fatal("native compiled exact separate streams/exit")
		}
	})
	t.Run("C-standard-SSH-native-PTY-fixture", func(t *testing.T) {
		sshVersion = p06OpenSSHPTY(t, h.fixture, h.endpoint)
		t.Log("P06_DESKTOP status=UNVERIFIED product=unknown version=unknown clipboard=unknown title=unknown integration=unknown; native PTY fixture does not authorize desktop control")
	})
	h.stop(t, "\x1b[21~")
	f := h.fixture
	terminal := "POSIX-PTY"
	if runtime.GOOS == "windows" {
		terminal = "Windows-ConPTY"
	}
	proof := p06FixtureProof{SchemaVersion: 1, OS: runtime.GOOS, Arch: runtime.GOARCH, AutomatedTerminal: terminal, OpenSSHVersion: sshVersion, AutomatedSettings: "TERM=xterm;120x24;owned-console;redirected-stdio;default-No;Right-Enter;dark-TUI", DesktopStatus: "UNVERIFIED", DesktopProduct: "unknown", DesktopVersion: "unknown", ClipboardSettings: "unknown", TitleSettings: "unknown", IntegrationSettings: "unknown", Publisher: f.policy.Publisher, BootstrapURL: f.bootstrapURL, Launcher: f.trustedLauncher, LauncherSHA256: p05Hash([]byte(f.trustedLauncher)), Script: f.script, Manifest: f.manifest, Signature: f.signature, Modulus: base64.StdEncoding.EncodeToString(f.policy.PublicKey.N.Bytes()), Exponent: base64.StdEncoding.EncodeToString([]byte{1, 0, 1}), Bindings: f.bindings, Cases: []string{"redirected-bootstrap-Chinese-consent-to-TUI", "B-exact-raw-SSH", "C-standard-SSH-native-PTY-fixture", "F10-stop-restoration-owned-cleanup"}}
	for _, shell := range p05Shells(t) {
		proof.Shells = append(proof.Shells, p06ShellVersion(t, shell))
	}
	if path := os.Getenv("SYT_P06_FIXTURE_PROOF"); path != "" {
		raw, e := json.Marshal(proof)
		if e != nil {
			t.Fatal(e)
		}
		if e = controller.WritePrivate(path, raw); e != nil {
			t.Fatal("native P06 proof write failed", e)
		}
	}
}

// p06OpenSSHPTY runs the system SSH client's real PTY path, with the helper's
// pasted `ssh -J` line and the platform's published known_hosts, into a
// bounded owned capture sink. No desktop emulator receives controls, so
// desktop safety remains explicitly unverified even though actual SSH/PTY
// behavior is exercised.
func p06OpenSSHPTY(t *testing.T, f *p05Fixture, endpoint helperclient.Endpoint) string {
	t.Helper()
	tools := helperfixture.NewOpenSSH(t, f.knownText, f.helper)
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
	parts := []string{}
	for _, a := range append([]string{sshPath, "-tt"}, tools.SSHArgsTo(endpoint, remote)...) {
		parts = append(parts, p05Quote(a))
	}
	launch := "exec " + strings.Join(parts, " ")
	if runtime.GOOS == "windows" {
		launch = "& " + strings.Join(parts, " ") + ";exit $LASTEXITCODE"
	}
	handle, e := runner.Start(ctx, process.Request{Command: launch, Terminal: &process.Terminal{Name: "xterm", Columns: 80, Rows: 24}, Env: []string{"TERM=xterm"}})
	if e != nil {
		t.Fatal(e)
	}
	var raw bytes.Buffer
	result := handle.RunStreams(strings.NewReader(""), &raw, io.Discard, func() {}, func(process.Result) {})
	t.Logf("P06_PTY_OBSERVATION exit=%d has_exit=%t error=%t cleanup=%t bytes=%d marker=%t osc52=%t title=%t dcs=%t class=%s stage=remote-command contrast_exit=0 contrast_has_exit=false contrast_marker=false", result.Exit, result.HasExit, result.Err != nil, result.CleanupErr != nil, raw.Len(), bytes.Contains(raw.Bytes(), []byte("中文-P06-PTY")), bytes.Contains(raw.Bytes(), []byte("\x1b]52;c;")), bytes.Contains(raw.Bytes(), []byte("\x1b]0;")), bytes.Contains(raw.Bytes(), []byte("\x1bP")), p06PTYCategory(raw.Bytes()))
	if result.Err != nil || result.CleanupErr != nil || !result.HasExit || result.Exit != 37 || !bytes.Contains(raw.Bytes(), []byte("中文-P06-PTY")) || !bytes.Contains(raw.Bytes(), []byte("\x1b]52;c;")) || raw.Len() > 64<<10 {
		t.Fatalf("actual standard SSH PTY mismatch exit=%d has_exit=%t error=%t cleanup=%t raw_len=%d text=%t OSC52=%t", result.Exit, result.HasExit, result.Err != nil, result.CleanupErr != nil, raw.Len(), bytes.Contains(raw.Bytes(), []byte("中文-P06-PTY")), bytes.Contains(raw.Bytes(), []byte("\x1b]52;c;")))
	}

	t.Logf("P06_PTY ssh_version=%q terminal_product=owned-byte-capture terminal_version=1 clipboard=absent title=absent integration=absent TERM=xterm request_tty=force; desktop_status=UNVERIFIED", strings.TrimSpace(string(version)))
	return strings.TrimSpace(string(version))
}

// p06ShellVersion retains accepted macOS/Windows shell probes. The fixed Linux
// image uses dash, whose actual Debian package version and executable digest
// are observed without requiring or pretending a BASH_VERSION.
func p06ShellVersion(t *testing.T, shell string) p05ShellProof {
	t.Helper()
	if runtime.GOOS != "linux" {
		return p05ShellVersion(t, shell)
	}
	resolved, e := filepath.EvalSymlinks(shell)
	if e != nil || shell != "/bin/sh" || filepath.Base(resolved) != "dash" {
		t.Fatal("unsupported native Linux shell identity")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${Version}", "dash")
	command.Env = p05Environment()
	raw, e := command.Output()
	version := strings.TrimSpace(string(raw))
	if e != nil || version == "" || len(version) > 48 || strings.ContainsAny(version, "\r\n\x00 \t") {
		t.Fatal("native Linux dash package version unavailable")
	}
	binary, e := os.ReadFile(shell)
	if e != nil || len(binary) == 0 {
		t.Fatal("native Linux shell executable unavailable")
	}
	return p05ShellProof{Name: "sh", Version: "dash " + version, SHA256: p05Hash(binary)}
}

func p06PTYCategory(raw []byte) string {
	text := p05Plain(string(raw))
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
