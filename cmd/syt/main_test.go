package main

import (
	"bytes"
	"context"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/notice"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const rootHelp = `Usage: share-your-terminal <command> [options]

Commands:
  version      Print version
  host         Consent-gated target registration
  cache clean  Clean unused verified cache assets

Use share-your-terminal help <command> for command help.
Options: -h, --help; --version
`

func TestP01CompiledCLI(t *testing.T) {
	buildDir := t.TempDir()
	binary := filepath.Join(buildDir, "syt")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	// A Windows child otherwise inherits the native runner's live console.
	// Only these explicit no-console cases use an isolated test launcher;
	// real local No remains covered by the P05 native console fixture.
	noConsoleLauncher := ""
	if runtime.GOOS == "windows" {
		source := filepath.Join(buildDir, "no-console-launcher.go")
		if err := os.WriteFile(source, []byte(noConsoleLauncherSource), 0600); err != nil {
			t.Fatal(err)
		}
		noConsoleLauncher = filepath.Join(buildDir, "no-console-launcher.exe")
		build := exec.CommandContext(ctx, "go", "build", "-o", noConsoleLauncher, source)
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("no-console launcher build: %v\n%s", err, output)
		}
	}
	secret := "synthetic-cli-secret-must-not-appear"
	invalid := "share-your-terminal: INVALID_ARGUMENTS: invalid arguments; use --help\n"
	// The child runs with LC_ALL=C, which names no language, so its wording
	// follows the remaining variables and this host's UI language.
	childLocale := consent.ResolveLocale("auto", func(k string) string {
		if k == "LC_ALL" {
			return "C"
		}
		return os.Getenv(k)
	})
	unsupported := "share-your-terminal: UNSUPPORTED: command is not implemented in this build\n"
	registration := "share-your-terminal: " + registrationRequired + "\n"
	cases := []struct {
		name           string
		args           []string
		stdout, stderr string
		exit           int
	}{
		{"no-args", nil, "", invalid, 2},
		{"empty-argument", []string{""}, "", invalid, 2},
		{"unknown-command", []string{secret}, "", invalid, 2},
		{"unknown-flag", []string{"host", "--" + secret}, "", invalid, 2},
		{"unexpected-tail", []string{"host", secret}, "", invalid, 2},
		{"empty-tail", []string{"host", ""}, "", invalid, 2},
		// Without a terminal the selector refuses and suggests --yes (FR-005).
		{"no-console-default", []string{"host"}, "", consent.NoTerminalHint(childLocale) + "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n", 3},
		{"no-console-false", []string{"host", "--yes=false"}, "", consent.NoTerminalHint(childLocale) + "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n", 3},
		// Operator notices are launch inputs, not configuration: a valid one
		// reaches the consent step, a malformed one refuses the arguments.
		{"no-console-notice", []string{"host", "--notice-zh", notice.Encode("本次仅授权 Example Assist 进行远程协助"), "--notice-en", notice.Encode("Authorize Example Assist")}, "", consent.NoTerminalHint(childLocale) + "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n", 3},
		{"no-console-invalid-notice", []string{"host", "--notice-zh", "!!!", "--notice-en", "!!!"}, "", invalid, 2},
		{"version", []string{"version"}, "share-your-terminal dev\n", "", 0},
		{"version-alias", []string{"--version"}, "share-your-terminal dev\n", "", 0},
		{"version-extra", []string{"version", secret}, "", invalid, 2},
		{"help", []string{"help"}, rootHelp, "", 0},
		{"help-long", []string{"--help"}, rootHelp, "", 0},
		{"help-short", []string{"-h"}, rootHelp, "", 0},
		{"help-extra", []string{"--help", secret}, "", invalid, 2},
		{"help-cannot-hide-error", []string{"host", "--help", secret}, "", invalid, 2},
		{"version-help", []string{"version", "--help"}, "Usage: share-your-terminal version\n\nPrint version. Options: -h, --help\n", "", 0},
		{"oversized", []string{strings.Repeat("x", 4097)}, "", invalid, 2},
		// `share-your-terminal connect` is removed: helpers use standard OpenSSH, so it is an
		// unknown command with the fixed diagnostic, before or after help.
		{"connect-removed", []string{"connect"}, "", invalid, 2},
		{"connect-removed-flags", []string{"connect", "--bundle-file", secret, "--action", "exec"}, "", invalid, 2},
		{"connect-removed-help", []string{"help", "connect"}, "", invalid, 2},
		{"connect-removed-help-flag", []string{"connect", "--help"}, "", invalid, 2},
	}
	for _, command := range []string{"host", "cache clean"} {
		args := strings.Split(command, " ")
		expected := unsupported
		expectedExit := 1
		if command == "host" {
			args = append(args, "--yes")
			expected = registration
		}
		if command == "cache clean" {
			expected = ""
			expectedExit = 0
		}
		cases = append(cases, struct {
			name           string
			args           []string
			stdout, stderr string
			exit           int
		}{command, args, "", expected, expectedExit})
	}
	cases = append(cases, struct {
		name           string
		args           []string
		stdout, stderr string
		exit           int
	}{"parsed-private-value", []string{"host", "--yes", "--cache-dir=" + secret}, "", registration, 1},
		struct {
			name           string
			args           []string
			stdout, stderr string
			exit           int
		}{"duplicate-private-value", []string{"host", "--cache-dir=" + secret, "--cache-dir=other"}, "", invalid, 2},
		struct {
			name           string
			args           []string
			stdout, stderr string
			exit           int
		}{"missing-cache-action", []string{"cache"}, "", invalid, 2})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			// Generous for a first launch that antivirus scans on hosted
			// Windows runners; a hung CLI still fails.
			commandCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()
			cmd := exec.CommandContext(commandCtx, binary, tc.args...)
			witness := ""
			if noConsoleLauncher != "" && strings.HasPrefix(tc.name, "no-console-") {
				witness = filepath.Join(buildDir, tc.name+"-witness")
				args := append([]string{witness, binary}, tc.args...)
				cmd = exec.CommandContext(commandCtx, noConsoleLauncher, args...)
			} else if strings.HasPrefix(tc.name, "no-console-") {
				detachControllingTerminal(cmd)
			}
			cmd.Dir = state
			cmd.Env = append(os.Environ(), "LC_ALL=C", "SYT_CONFIG="+filepath.Join(state, secret), "SYT_ADMIN_PASSWORD="+secret, "SYT_SESSION_KEY="+secret, "SYT_CACHE_DIR="+filepath.Join(state, "absent-cache"))
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			exit := 0
			if err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatal(err)
				}
				exit = exitErr.ExitCode()
			}
			if commandCtx.Err() != nil {
				t.Fatal("CLI did not terminate promptly")
			}
			if witness != "" {
				observed, err := os.ReadFile(witness)
				if err != nil || string(observed) != "console_cp=0;console_processes=0\n" {
					t.Fatalf("no-console fixture witness: %q (%v)", observed, err)
				}
			}
			if exit != tc.exit || stdout.String() != tc.stdout || stderr.String() != tc.stderr {
				t.Fatalf("exit/stdout/stderr = %d / %q / %q; want %d / %q / %q", exit, stdout.String(), stderr.String(), tc.exit, tc.stdout, tc.stderr)
			}
			if strings.Contains(stdout.String()+stderr.String(), secret) {
				t.Fatal("secret disclosed")
			}
			entries, err := os.ReadDir(state)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatal("CLI persisted runtime state")
			}
		})
	}
}

func TestP01EntryPoint(t *testing.T) {
	for _, tc := range []struct {
		args           []string
		stdout, stderr string
		code           int
	}{
		{[]string{"version"}, "share-your-terminal dev\n", "", 0},
		{[]string{"host"}, "", consentRefusedLine, 3},
		{[]string{"unexpected"}, "", "share-your-terminal: INVALID_ARGUMENTS: invalid arguments; use --help\n", 2},
	} {
		var stdout, stderr bytes.Buffer
		ctx := context.Background()
		if tc.code == 3 {
			// Denied/canceled authorization must also finish with a real console.
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
			defer cancel()
		}
		started := time.Now()
		code := runContext(ctx, tc.args, &stdout, &stderr)
		if time.Since(started) > 2*time.Second {
			t.Fatal("entry point exceeded the cancellation bound")
		}
		if code != tc.code || stdout.String() != tc.stdout || (stderr.String() != tc.stderr && (tc.code != 3 || !consentRefusal("auto", stderr.String()))) {
			t.Fatalf("entry point: %d / %q / %q", code, stdout.String(), stderr.String())
		}
	}
}

// This launcher isolates only its child fixture and never detaches the test
// process's console. The stage observes the actual Win32 console APIs before
// launching the unchanged compiled CLI with no console allocation.
const noConsoleLauncherSource = `package main
import (
 "context"
 "fmt"
 "os"
 "os/exec"
 "syscall"
 "time"
 "unsafe"
)
func main() {
 args := os.Args[1:]
 stage := len(args)>0 && args[0]=="--no-console-stage"
 if stage { args=args[1:] }
 if len(args)<2 { os.Exit(97) }
 exe, childArgs := args[1], args[2:]
 if stage {
  kernel:=syscall.NewLazyDLL("kernel32.dll")
  cp,_,_:=kernel.NewProc("GetConsoleCP").Call()
  var members [2]uint32
  count,_,_:=kernel.NewProc("GetConsoleProcessList").Call(uintptr(unsafe.Pointer(&members[0])),2)
  witness:=fmt.Sprintf("console_cp=%d;console_processes=%d\n",cp,count)
  if os.WriteFile(args[0],[]byte(witness),0600)!=nil { os.Exit(99) }
  if cp!=0 || count!=0 { os.Exit(98) }
 } else {
  exe=os.Args[0]
  childArgs=append([]string{"--no-console-stage"},args...)
 }
 timeout:=3*time.Second
 if stage { timeout=2*time.Second }
 ctx,cancel:=context.WithTimeout(context.Background(),timeout)
 defer cancel()
 cmd:=exec.CommandContext(ctx,exe,childArgs...)
 cmd.SysProcAttr=&syscall.SysProcAttr{CreationFlags:0x00000008} // DETACHED_PROCESS
 // nil stdin supplies NUL rather than inheriting a console input handle.
 cmd.Stdout=os.Stdout;cmd.Stderr=os.Stderr
 err:=cmd.Run()
 if ctx.Err()!=nil { os.Exit(96) }
 if err!=nil { if e,ok:=err.(*exec.ExitError);ok { os.Exit(e.ExitCode()) };os.Exit(95) }
}
`
