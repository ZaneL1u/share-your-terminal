package native_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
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
	"unicode/utf16"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

type p05HeadlessVersionProof struct {
	Name              string `json:"name"`
	SourceModesSHA256 string `json:"source_modes_sha256"`
	NativeSHA256      string `json:"native_sha256"`
	ShellSHA256       string `json:"shell_sha256"`
	TerminalAbsent    bool   `json:"terminal_absent"`
	ExactStdout       bool   `json:"exact_stdout"`
	EmptyStderr       bool   `json:"empty_stderr"`
	ExitZero          bool   `json:"exit_zero"`
	SignedFetches     bool   `json:"signed_fetches"`
	OwnedCleanup      bool   `json:"owned_cleanup"`
	Run               bool   `json:"run"`
	Passed            bool   `json:"passed"`
}

func TestP05NativeOneLine(t *testing.T) {
	p05Exit259Child()
	p05ResultChild()
	if os.Getenv("SYT_P05_NATIVE") != "1" {
		t.Skip("P05 real native fixture requires explicit SYT_P05_NATIVE=1; canonical checker rejects this skip")
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Fatal("P05 native matrix target unavailable")
	}
	selected := p05Shells(t)
	shells := []p05ShellProof{}
	for _, shell := range selected {
		shells = append(shells, p05ShellVersion(t, shell))
	}
	f := newP05Fixture(t)
	resultFixtures := p05ResultFixtures(t, f)
	cases := []string{}
	headless := []p05HeadlessVersionProof{}
	cached := []p05CachedVersionFact{}
	run := func(name string, fn func(*testing.T)) {
		if t.Run(name, fn) {
			cases = append(cases, name)
		}
	}
	run("local-console-contract", TestP05NativeConsent)
	for _, shell := range selected {
		shell := shell
		label := filepath.Base(shell)
		run(label+"-malicious-script-not-executed", func(t *testing.T) {
			f.malicious.Store(true)
			defer f.malicious.Store(false)
			cmd := f.launcher("cached", f.cache, shell, "version")
			if e := cmd.Run(); e == nil {
				t.Fatal("malicious script accepted")
			}
			if _, e := os.Stat(filepath.Join(f.root, "malicious-executed")); !os.IsNotExist(e) {
				t.Fatal("untrusted script executed")
			}
		})
		run(label+"-native-verifier-policy-fail-closed", func(t *testing.T) { p05VerifierRejection(t, f, shell) })
		run(label+"-concurrent-cold-download-once", func(t *testing.T) { p05Concurrent(t, f, shell) })
		run(label+"-cache-link-replacement-refused", func(t *testing.T) { p05CacheLink(t, f, shell) })
		run(label+"-no-tty-exact-refusal", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			cache := p05Directory(t, f.root, "no-tty-cache-"+label)
			original := f.launcher("cached", cache, shell, "host", "--lang", "en")
			cmd := exec.CommandContext(ctx, original.Args[0], original.Args[1:]...)
			cmd.Env, cmd.Dir = original.Env, original.Dir
			if os.Getenv("SYT_P05_NOTTY_LOCAL_OBSERVER") == "1" {
				cmd.Env = append(cmd.Env, "SYT_SYNTHETIC_LOCAL_OBSERVER=1")
			}
			cmd.WaitDelay = 2 * time.Second
			marker := filepath.Join(f.root, "no-tty-initializer-"+label)
			p05Write(t, marker, []byte("0"))
			beforeBootstrap, beforeManifest, beforeSignature, beforeAsset := f.bootstrapRequests.Load(), f.manifestRequests.Load(), f.signatureRequests.Load(), f.downloads.Load()
			p05NoTTY(cmd, marker)
			cmd.Stdin = strings.NewReader("yes\n")
			var out, errout bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &errout
			code := p05Exit(p05RunNoTTY(t, ctx, cmd, f.client, marker+".child"))
			if os.Getenv("SYT_P05_NOTTY_LOCAL_OBSERVER") == "1" {
				initial, retired, valid := false, false, true
				count := 0
				for _, line := range bytes.Split(errout.Bytes(), []byte("\n")) {
					const prefix = "SYT_SYNTHETIC_LOCAL "
					if !bytes.HasPrefix(line, []byte(prefix)) {
						continue
					}
					count++
					var record struct{ Version, Role, Phase uint8 }
					if count > 32 || len(line) > 8192 || json.Unmarshal(line[len(prefix):], &record) != nil || record.Version != 1 || record.Role != 1 || (record.Phase != 0 && record.Phase != 1 && record.Phase != 2) {
						valid = false
						continue
					}
					initial = initial || record.Phase == 0
					retired = retired || record.Phase == 2
				}
				t.Logf("P05_TARGET_PHASE initial=%t retired=%t records_valid=%t observed=%t", initial, retired, valid, count > 0)
			}
			marked, markerErr := controller.ReadPrivate(marker, 1)
			if markerErr != nil || (string(marked) != "0" && string(marked) != "1") {
				t.Fatal("private initializer marker unavailable")
			}
			initializerMarked := string(marked) == "1"
			bootstrapObserved, manifestObserved, signatureObserved := f.bootstrapRequests.Load() > beforeBootstrap, f.manifestRequests.Load() > beforeManifest, f.signatureRequests.Load() > beforeSignature
			assetObserved := f.downloads.Load() > beforeAsset
			if ctx.Err() != nil || (runtime.GOOS == "windows" && !initializerMarked) || !bootstrapObserved || !manifestObserved || !signatureObserved || !assetObserved || code != 3 || out.Len() != 0 || errout.String() != p05NoTTYRefusal {
				exit := "other-nonzero"
				if code == 3 {
					exit = "expected3"
				} else if code == 0 {
					exit = "zero"
				} else if code < 0 {
					exit = "unavailable"
				}
				t.Logf("P05_NO_TTY exit=%s stdout_empty=%t stderr_empty=%t stderr_exact=%t stderr_refusal_present=%t initializer_marked=%t bootstrap_requested=%t manifest_requested=%t signature_requested=%t asset_requested=%t bounded_cancel=%t stderr_shape=%s", exit, out.Len() == 0, errout.Len() == 0, errout.String() == p05NoTTYRefusal, strings.Contains(errout.String(), "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n"), initializerMarked, bootstrapObserved, manifestObserved, signatureObserved, assetObserved, ctx.Err() != nil, checkresult.ClassifyP05NoTTYStderr(errout.Bytes()))
				t.Fatal("exact no-tty refusal assertion failed")
			}
			t.Log("P05_NO_TTY_COMPLETE exact_refusal=true bootstrap_requested=true manifest_requested=true signature_requested=true asset_requested=true owned_subtree_joined=true")
		})
		run(label+"-headless-version-exact-result", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			cache := p05Directory(t, f.root, "headless-version-cache-"+label)
			original := f.launcher("cached", cache, shell, "version")
			cmd := exec.CommandContext(ctx, original.Args[0], original.Args[1:]...)
			cmd.Env, cmd.Dir = original.Env, original.Dir
			cmd.WaitDelay = 2 * time.Second
			marker := filepath.Join(f.root, "headless-version-initializer-"+label)
			p05Write(t, marker, []byte("0"))
			p05NoTTY(cmd, marker)
			cmd.Stdin = strings.NewReader("yes\n")
			var out, errout bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errout
			beforeB, beforeM, beforeS, beforeA := f.bootstrapRequests.Load(), f.manifestRequests.Load(), f.signatureRequests.Load(), f.downloads.Load()
			code := p05Exit(p05RunNoTTY(t, ctx, cmd, f.client, marker+".child"))
			marked, e := controller.ReadPrivate(marker, 1)
			absent := runtime.GOOS != "windows" || (e == nil && string(marked) == "1")
			fetched := f.bootstrapRequests.Load() > beforeB && f.manifestRequests.Load() > beforeM && f.signatureRequests.Load() > beforeS && f.downloads.Load() > beforeA
			if ctx.Err() != nil || !absent || !fetched || code != 0 || out.String() != "share-your-terminal dev\n" || errout.Len() != 0 {
				exit := "other-nonzero"
				if code == 0 {
					exit = "zero"
				} else if code < 0 {
					exit = "unavailable"
				}
				t.Logf("P05_HEADLESS_VERSION exit=%s stdout_empty=%t stdout_exact=%t stderr_empty=%t initializer_marked=%t terminal_absent=%t bootstrap_requested=%t manifest_requested=%t signature_requested=%t asset_requested=%t bounded_cancel=%t stderr_shape=%s", exit, out.Len() == 0, out.String() == "share-your-terminal dev\n", errout.Len() == 0, e == nil && string(marked) == "1", absent, f.bootstrapRequests.Load() > beforeB, f.manifestRequests.Load() > beforeM, f.signatureRequests.Load() > beforeS, f.downloads.Load() > beforeA, ctx.Err() != nil, checkresult.ClassifyP05NoTTYStderr(errout.Bytes()))
				t.Fatal("signed headless version exact result failed")
			}
			p05NoRuns(t, cache)
			if os.Getenv("SYT_P05_FIXTURE_PROOF") != "" {
				native, e := os.ReadFile(os.Args[0])
				if e != nil {
					t.Fatal("headless native binary binding unavailable")
				}
				headless = append(headless, p05HeadlessVersionProof{Name: label + "-headless-version-exact-result", SourceModesSHA256: p05RedirectSourceModes(t), NativeSHA256: p05Hash(native), ShellSHA256: p05ShellVersion(t, shell).SHA256, TerminalAbsent: true, ExactStdout: true, EmptyStderr: true, ExitZero: true, SignedFetches: true, OwnedCleanup: true, Run: true, Passed: true})
			}
			t.Log("P05_HEADLESS_VERSION_COMPLETE terminal_absent=true stdout_exact=true stderr_empty=true exit_zero=true signed_fetches=true owned_subtree_joined=true")
		})
		run(label+"-cached-version-no-redownload", func(t *testing.T) {
			// Each signed no-TTY control has its own cold cache. Establish this
			// case's warm precondition explicitly, independent of case ordering.
			cache := p05Directory(t, f.root, "cached-version-"+label)
			cold := f.downloads.Load()
			version := func(stage string) {
				cmd := f.launcher("cached", cache, shell, "version")
				var out, errout bytes.Buffer
				cmd.Stdout, cmd.Stderr = &out, &errout
				before := f.downloads.Load()
				e := cmd.Run()
				exit := "other-nonzero"
				if p05Exit(e) == 0 {
					exit = "zero"
				} else if p05Exit(e) < 0 {
					exit = "unavailable"
				}
				fetch := "other"
				if delta := f.downloads.Load() - before; delta == 0 {
					fetch = "none"
				} else if delta == 1 {
					fetch = "one"
				}
				shape := "empty"
				if errout.Len() != 0 {
					shape = checkresult.ClassifyP05NoTTYStderr(errout.Bytes())
				}
				t.Logf("P05_CACHED_VERSION stage=%s exit=%s stdout_empty=%t stdout_exact=%t stderr_empty=%t stderr_shape=%s asset_fetch=%s", stage, exit, out.Len() == 0, out.String() == "share-your-terminal dev\n", errout.Len() == 0, shape, fetch)
				assertion := "exact-result"
				defer func() {
					if fact := p05WriteCachedFact(t, f, shell, stage, exit, out.Len() == 0, out.String() == "share-your-terminal dev\n", errout.Len() == 0, shape, fetch, assertion); fact != nil && assertion == "passed" {
						cached = append(cached, *fact)
					}
				}()
				if e != nil || out.String() != "share-your-terminal dev\n" || errout.Len() != 0 {
					t.Fatal("actual compiled version exact result failed")
				}
				assertion = "owned-residue"
				p05NoRuns(t, cache)
				// Complete the original count contract before publishing a passed
				// receipt; retain the outer cold/warm assertions as well.
				assertion = stage + "-fetch"
				fetch = "other"
				if delta := f.downloads.Load() - before; delta == 0 {
					fetch = "none"
				} else if delta == 1 {
					fetch = "one"
				}
				if stage == "cold" && fetch != "one" {
					t.Fatal("cold version did not fetch exactly one signed asset")
				}
				if stage == "warm" && fetch != "none" {
					t.Fatal("warm cache downloaded asset")
				}
				assertion = "passed"
			}
			version("cold")
			if f.downloads.Load() != cold+1 {
				t.Fatal("cold version did not fetch exactly one signed asset")
			}
			before := f.downloads.Load()
			version("warm")
			if f.downloads.Load() != before {
				t.Fatal("warm cache downloaded asset")
			}
		})
		run(label+"-ephemeral-parent-wait-cleanup", func(t *testing.T) {
			cache := p05Directory(t, f.root, "ephemeral-"+label)
			cmd := f.launcher("ephemeral", cache, shell, "version")
			if e := cmd.Run(); e != nil {
				t.Fatal(e)
			}
			p05NoRuns(t, cache)
		})
		run(label+"-explicit-yes-SSH-stop-reconnect-no-replay", func(t *testing.T) { p05Lifecycle(t, f, shell) })
		if runtime.GOOS == "windows" {
			run(label+"-native-result-contract", func(t *testing.T) {
				p05NativeResultContract(t, f, resultFixtures, shell)
				p05HeadlessExit259(t, resultFixtures[0].fixture, shell)
			})
		}
		run(label+"-real-terminal-consent", func(t *testing.T) { p05TerminalConsent(t, f, shell) })
	}
	if t.Failed() {
		return
	}
	// Publish only after all real cases and owned resource joins have succeeded.
	f.serverProcess.join(t)
	if len(f.serverProcess.out.bytes()) != 0 || len(f.serverProcess.err.bytes()) != 0 {
		t.Fatal("relay process emitted session diagnostics or content")
	}
	if p := os.Getenv("SYT_P05_FIXTURE_PROOF"); p != "" {
		if !filepath.IsAbs(p) {
			t.Fatal("proof requires bound absolute destination")
		}
		mod, exp, e := f.policy.PublicParameters()
		if e != nil {
			t.Fatal(e)
		}
		proof := p05FixtureProof{BootstrapURL: f.bootstrapURL, Launcher: f.trustedLauncher, LauncherSHA256: p05Hash([]byte(f.trustedLauncher)), Shells: shells, SchemaVersion: 1, OS: runtime.GOOS, Arch: runtime.GOARCH, Publisher: f.policy.Publisher, Bindings: f.bindings, Cases: cases, Script: f.script, Manifest: f.manifest, Signature: f.signature, Template: f.template, Modulus: mod, Exponent: exp, ResultFixtures: resultFixtures}
		raw, e := json.Marshal(struct {
			p05FixtureProof
			HeadlessVersions []p05HeadlessVersionProof `json:"headless_versions"`
			CachedVersions   []p05CachedVersionFact    `json:"cached_versions"`
		}{proof, headless, cached})
		if e != nil {
			t.Fatal(e)
		}
		p05Write(t, p, raw)
	}
}
func p05NoRuns(t *testing.T, root string) {
	t.Helper()
	entries, e := os.ReadDir(root)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range entries {
		if strings.HasPrefix(v.Name(), ".run-") || strings.HasPrefix(v.Name(), ".stage-") {
			t.Fatal("owned ephemeral or staging residue")
		}
	}
}
func p05Lifecycle(t *testing.T, f *p05Fixture, shell string) {
	stage := "invite"
	defer func() {
		if t.Failed() {
			t.Logf("P05_LIFECYCLE stage=%s", stage)
		}
	}()
	args := f.hostArgs(true)
	stage = "host-start"
	parent := p05Start(t, f.launcher("cached", f.cache, shell, args...))
	stage = "bundle-ready"
	endpoint := p05Endpoint(t, &parent.out)
	stage = "bundle-read"
	original := parent.out.bytes()
	p05OnlyCommand(t, original, endpoint)
	stage = "cache-clean-active"
	p05ActiveClean(t, f)
	stage = "ssh-exact"
	code, out, errout := f.runController(endpoint, p05ExactCommand())
	if code != 19 || string(out) != "P05-OUT" || string(errout) != "P05-ERR" {
		t.Fatalf("exact compiled controller streams/status status_exact=%t stdout_exact=%t stderr_exact=%t", code == 19, string(out) == "P05-OUT", string(errout) == "P05-ERR")
	}
	stage = "connection-ready"
	c := f.connect(t, endpoint)
	marker := filepath.Join(f.root, "effects-"+filepath.Base(shell))
	ctx, cancel := context.WithCancel(t.Context())
	input, writer := io.Pipe()
	defer input.Close()
	defer writer.Close()
	long, e := c.Start(p05LongCommand(marker), input)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan helperclient.Result, 1)
	go func() {
		r, _ := long.Wait(ctx)
		done <- r
	}()
	stage = "long-exec-ready"
	p05Await(t, func() bool { return strings.Contains(string(long.Stdout()), "READY") })
	// Dropping the actual server makes the result unknown; restarting with the
	// same infrastructure must restore authorization and must never replay exec.
	stage = "relay-stop"
	f.serverProcess.join(t)
	if len(f.serverProcess.out.bytes()) != 0 || len(f.serverProcess.err.bytes()) != 0 {
		t.Fatal("relay process emitted session diagnostics or content")
	}
	stage = "unknown-result"
	select {
	case r := <-done:
		if !r.Missing || r.HasExit {
			t.Fatal("interrupted exec lacks unknown result")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("interrupted operation did not join")
	}
	cancel()
	c.Close()
	stage = "relay-restart"
	f.issuer = p05Issuer(f.t, f.root)
	f.startServer()
	stage = "reconnect"
	p05Await(t, func() bool {
		client, e := f.connectAttempt(t.Context(), endpoint, time.Second)
		if e != nil {
			return false
		}
		client.Close()
		return true
	})
	stage = "authorization-retained"
	// Recovery keeps the session: the printed command is never reissued.
	if after := parent.out.bytes(); !bytes.Equal(original, after) {
		t.Fatal("recovery changed the session's helper command")
	}
	stage = "no-replay"
	effects, e := os.ReadFile(marker)
	if e != nil || string(effects) != "x" {
		t.Fatal("unknown command replayed")
	}
	stage = "stop-connection"
	c = f.connect(t, endpoint)

	stage = "stop-signal"
	p05SignalStop(t, parent)
	stage = "stop-refusal"
	began := time.Now()
	opCtx, opCancel := context.WithTimeout(t.Context(), time.Second)
	defer opCancel()
	r, _ := c.Exec(opCtx, "exit 0", nil)
	c.Close()
	if r.HasExit && r.Exit == 0 {
		t.Fatal("stopped target accepted newoperation")
	}
	if time.Since(began) > time.Second {
		t.Fatal("stop did not reject newoperation within1s")
	}
	stage = "parent-join"
	select {
	case <-parent.done:
		parent.joined = true
	case <-time.After(5*time.Second - time.Since(began)):
		t.Fatal("launcher cleanup exceeded5s")
	}
	stage = "bundle-cleanup"
	f.p05Retired(t, endpoint)
	stage = "cache-residue"
	p05NoRuns(t, f.cache)
	stage = "host-output"
	p05OnlyCommand(t, parent.out.bytes(), endpoint)
	// A second genuine launcher creates a different session identity.
	stage = "fresh-invite"
	stage = "fresh-host-start"
	second := p05Start(t, f.launcher("cached", f.cache, shell, f.hostArgs(true)...))
	stage = "fresh-bundle-ready"
	fresh := p05Endpoint(t, &second.out)
	stage = "fresh-identity"
	if fresh.SessionID == endpoint.SessionID {
		t.Fatal("new launch reused session identity")
	}
	stage = "fresh-stop"
	p05Graceful(t, second)
}

// p05TerminalEndpoint waits for the helper command shown on a target's
// terminal after consent: printed headless (--show-tui=false) or drawn by
// the TUI. Terminal controls are removed before matching.
func p05TerminalEndpoint(t *testing.T, out interface{ String() string }) helperclient.Endpoint {
	t.Helper()
	var e helperclient.Endpoint
	p05Await(t, func() bool {
		m := p05CommandPattern.FindString(p05Plain(out.String()))
		if m == "" {
			return false
		}
		var err error
		e, err = helperclient.ParseCommand(m)
		return err == nil
	})
	return e
}

// p05CommandPattern is the documented helper line `ssh -J HOST[:PORT] SESSION-ID`.
var p05CommandPattern = regexp.MustCompile(`ssh -J [^ \t\r\n]+ share-your-terminal-[0-9a-hjkmnp-tv-z]{10}`)
var p05Controls = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[P_^X][^\x1b]*\x1b\\|\x1b[ -/]*[0-~]`)

// p05Plain removes terminal control sequences so rendered text can be read.
func p05Plain(s string) string {
	s = p05Controls.ReplaceAllString(s, "")
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' {
			return '\n'
		}
		return r
	}, s)
}

func p05TerminalConsent(t *testing.T, f *p05Fixture, shell string) {
	for _, tc := range []struct {
		name, lang, input string
		yes               bool
	}{{"en-No", "en", consentRight + "\r", false}, {"zh-CN-escape", "zh-CN", "\x1b", false}, {"en-EOF", "en", "\x04", false}, {"zh-CN-cancel", "zh-CN", "\x03", false}, {"en-default-Yes", "en", "\r", true}, {"zh-CN-Yes", "zh-CN", "\t\t\r", true}} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"host", "--lang", tc.lang}
			if tc.yes {
				args = append(f.hostArgs(false), "--lang", tc.lang)
			}
			cmd := f.launcher("cached", f.cache, shell, args...)
			o := options(t)
			o.Cwd = f.root
			o.Environment = cmd.Env
			r, e := process.New(o)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			h, e := r.Start(ctx, process.Request{Command: p05TerminalCommand(cmd), Terminal: &process.Terminal{Name: "xterm", Columns: 120, Rows: 24}})
			if e != nil {
				t.Fatal(e)
			}
			defer h.Close()
			input, w := io.Pipe()
			defer input.Close()
			defer w.Close()
			out := &consentReadyWriter{ready: make(chan struct{})}
			done := make(chan process.Result, 1)
			go func() {
				done <- h.RunStreams(input, out, io.Discard, func() { input.Close(); w.Close() }, func(process.Result) { input.Close(); w.Close() })
			}()
			var endpoint helperclient.Endpoint
			stage := "prompt"
			promptSeen, inputSent, available, hasExit := false, false, false, false
			exit := "unavailable"
			defer func() {
				if t.Failed() {
					t.Logf("P05_TERMINAL stage=%s prompt_seen=%t input_sent=%t result_available=%t has_exit=%t exit=%s refusal_present=%t zh_prompt_present=%t timeout=%t", stage, promptSeen, inputSent, available, hasExit, exit, strings.Contains(out.String(), "CONSENT_REQUIRED"), strings.Contains(out.String(), "允许远程协助"), ctx.Err() != nil)
				}
			}()
			select {
			case <-out.ready:
				promptSeen = true
			case <-ctx.Done():
				t.Fatal("actual one-line tty prompt absent")
			}
			stage = "input"
			if _, e = io.WriteString(w, tc.input); e != nil {
				t.Fatal(e)
			}
			inputSent = true
			if tc.yes {
				stage = "accept-bundle"
				endpoint = p05TerminalEndpoint(t, out)
				stage = "SSH"
				code, stdout, stderr := f.runController(endpoint, p05ExactCommand())
				if code != 19 || string(stdout) != "P05-OUT" || string(stderr) != "P05-ERR" {
					t.Fatal("actual tty consent did not enable exact SSH")
				}
				stage = "stop"
				if _, e = io.WriteString(w, "\x03"); e != nil {
					t.Fatal(e)
				}
			}
			stage = "join"
			select {
			case result := <-done:
				available = true
				hasExit = result.HasExit
				if hasExit {
					exit = "other"
					if result.Exit == 3 {
						exit = "expected3"
					} else if result.Exit == 0 {
						exit = "zero"
					}
				}
				stage = "result"
				if tc.yes {
					f.p05Retired(t, endpoint)
				} else if !result.HasExit || result.Exit != 3 || !p05TerminalRefusalObservation([]byte(out.String()), runtime.GOOS == "windows") {
					t.Fatalf("actual tty refusal has_exit=%t status_exact=%t refusal_present=%t", result.HasExit, result.Exit == 3, strings.Contains(out.String(), "CONSENT_REQUIRED"))
				}
				stage = "locale"
				if tc.lang == "zh-CN" && !strings.Contains(out.String(), "允许远程协助") {
					t.Fatal("real zh-CN tty prompt absent")
				}
			case <-ctx.Done():
				t.Fatal("actual one-line tty refusal did not join")
			}
		})
	}
}

func p05Concurrent(t *testing.T, f *p05Fixture, shell string) {
	p05ConcurrentAttempt(t, f, shell, nil)
}
func p05ConcurrentAttempt(t *testing.T, f *p05Fixture, shell string, diagnostic func(int, *exec.Cmd)) {
	stage := "launch"
	before := f.downloads.Load()
	timeout := false
	ctx, cancel := context.WithCancel(t.Context())
	type childResult struct {
		index int
		err   error
	}
	done := make(chan childResult, 2)
	var mu sync.Mutex
	observed := [2]bool{}
	exits := [2]string{"unavailable", "unavailable"}
	codes := [2]string{"unavailable", "unavailable"}
	outputs := [2]*p05ConcurrentCounter{{}, {}}
	errors := [2]*p05ConcurrentCounter{{}, {}}
	launched := 0
	joined := 0
	defer func() {
		mu.Lock()
		completed := 0
		for _, ready := range observed {
			if ready {
				completed++
			}
		}
		savedExits, savedCodes := exits, codes
		mu.Unlock()
		delta := "other"
		switch f.downloads.Load() - before {
		case 0:
			delta = "zero"
		case 1:
			delta = "one"
		}
		streams := [4]string{"unavailable", "unavailable", "unavailable", "unavailable"}
		for i := 0; i < 2; i++ {
			if savedExits[i] != "unavailable" {
				streams[i*2] = outputs[i].class()
				streams[i*2+1] = errors[i].class()
			}
		}
		cancel()
		cleanup := true
		cleanupTimer := time.NewTimer(5 * time.Second)
		defer cleanupTimer.Stop()
		for joined < launched {
			select {
			case <-done:
				joined++
			case <-cleanupTimer.C:
				cleanup = false
				joined = launched
			}
		}
		if !cleanup {
			t.Error("concurrent diagnostic cleanup did not join")
		}
		if t.Failed() {
			count := []string{"zero", "one", "two"}[completed]
			t.Logf("P05_CONCURRENT stage=%s completed=%s first_exit=%s first_code=%s first_stdout=%s first_stderr=%s second_exit=%s second_code=%s second_stdout=%s second_stderr=%s timeout=%t download_delta=%s cleanup=%t", stage, count, savedExits[0], savedCodes[0], streams[0], streams[1], savedExits[1], savedCodes[1], streams[2], streams[3], timeout, delta, cleanup)
		}
	}()
	cache := p05Directory(t, f.root, "concurrent-"+filepath.Base(shell))
	for i := 0; i < 2; i++ {
		original := f.launcher("cached", cache, shell, "version")
		cmd := exec.CommandContext(ctx, original.Args[0], original.Args[1:]...)
		cmd.Env = original.Env
		cmd.Dir = original.Dir
		cmd.SysProcAttr = original.SysProcAttr
		cmd.Stdout = outputs[i]
		cmd.Stderr = errors[i]
		if diagnostic != nil {
			diagnostic(i, cmd)
		}
		launched++
		go func() {
			e := cmd.Run()
			exit, code := "start-error", "unavailable"
			if cmd.ProcessState != nil {
				exit, code = "nonzero", "other"
				if cmd.ProcessState.ExitCode() == 0 {
					exit, code = "zero", "expected0"
				}
			}
			mu.Lock()
			observed[i] = true
			exits[i] = exit
			codes[i] = code
			mu.Unlock()
			done <- childResult{i, e}
		}()
	}
	stage = "join"
	for i := 0; i < 2; i++ {
		select {
		case result := <-done:
			joined++
			if result.err != nil {
				t.Fatal("genuine concurrent launch")
			}
		case <-time.After(20 * time.Second):
			timeout = true
			t.Fatal("concurrent launch did not join")
		}
	}
	stage = "count"
	if f.downloads.Load() != before+1 {
		t.Fatal("cold concurrent asset downloaded more than once")
	}
}

// Counters retain no stdout/stderr bytes, only a bounded stream class.
type p05ConcurrentCounter struct {
	mu    sync.Mutex
	count int
}

func (w *p05ConcurrentCounter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	remaining := 65537 - w.count
	if len(data) > remaining {
		w.count = 65537
	} else {
		w.count += len(data)
	}
	return len(data), nil
}
func (w *p05ConcurrentCounter) class() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.count == 0 {
		return "empty"
	}
	if w.count > 65536 {
		return "overflow"
	}
	return "nonempty"
}

func p05CacheLink(t *testing.T, f *p05Fixture, shell string) {
	cache := p05Directory(t, f.root, "linked-"+filepath.Base(shell))
	if e := f.launcher("cached", cache, shell, "version").Run(); e != nil {
		t.Fatal(e)
	}
	entries, e := os.ReadDir(cache)
	if e != nil {
		t.Fatal(e)
	}
	version := ""
	for _, e := range entries {
		if e.IsDir() {
			version = filepath.Join(cache, e.Name())
			break
		}
	}
	if version == "" {
		t.Fatal("actual version absent")
	}
	outside := p05Directory(t, f.root, "outside-"+filepath.Base(shell))
	saved := version + "-saved"
	if e = os.Rename(version, saved); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(outside, version); e != nil {
		t.Fatal("native link/reparse creation unavailable", e)
	}
	defer os.Remove(version)
	if e = f.launcher("cached", cache, shell, "version").Run(); e == nil {
		t.Fatal("cache directory replacement executed")
	}
	if v, e := os.ReadDir(outside); e != nil || len(v) != 0 {
		t.Fatal("foreign link destination changed")
	}
}

func p05ActiveClean(t *testing.T, f *p05Fixture) {
	t.Helper()
	entries, e := os.ReadDir(f.cache)
	if e != nil {
		t.Fatal(e)
	}
	asset := ""
	name := "syt"
	if runtime.GOOS == "windows" {
		name = "syt.exe"
	}
	for _, v := range entries {
		if v.IsDir() {
			asset = filepath.Join(f.cache, v.Name(), name)
			break
		}
	}
	if asset == "" {
		t.Fatal("leased final binary absent")
	}
	orphan := p05Directory(t, f.cache, ".run-p05-native-orphan")
	version := filepath.Dir(asset)
	for _, name := range []string{filepath.Base(asset), "owner", "manifest", "signature"} {
		raw, e := os.ReadFile(filepath.Join(version, name))
		if e != nil {
			t.Fatal(e)
		}
		p05Write(t, filepath.Join(orphan, name), raw)
	}
	foreign := p05Directory(t, f.cache, "unowned-foreign")
	p05Write(t, filepath.Join(foreign, "foreign-data"), []byte("synthetic-foreign"))
	cmd := exec.CommandContext(t.Context(), f.client, "cache", "clean", "--cache-dir", f.cache)
	cmd.Env = p05Environment()
	var out, errout bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errout
	code := p05Exit(cmd.Run())
	if code != 1 || out.Len() != 0 || errout.String() != "share-your-terminal: INTERNAL: operation failed\n" {
		t.Fatalf("exact cleanup rejection status_exact=%t stdout_empty=%t stderr_exact=%t", code == 1, out.Len() == 0, errout.String() == "share-your-terminal: INTERNAL: operation failed\n")
	}
	if _, e = os.Stat(asset); e != nil {
		t.Fatal("leased final asset removed")
	}
	if _, e = os.Stat(orphan); !os.IsNotExist(e) {
		t.Fatal("owned orphan retained")
	}
	if data, e := os.ReadFile(filepath.Join(foreign, "foreign-data")); e != nil || string(data) != "synthetic-foreign" {
		t.Fatal("unowned directory changed")
	}
	if e = os.Remove(filepath.Join(foreign, "foreign-data")); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(foreign); e != nil {
		t.Fatal(e)
	}
	clean := exec.CommandContext(t.Context(), f.client, "cache", "clean", "--cache-dir", f.cache)
	clean.Env = p05Environment()
	if b, e := clean.CombinedOutput(); e != nil || len(b) != 0 {
		t.Fatal("active clean did not succeed after fixture-owned unknown removal")
	}
	if _, e = os.Stat(asset); e != nil {
		t.Fatal("positive clean removed active binary")
	}
	nativeOccupiedAssertion(t, asset)
}

// This opt-in diagnostic never substitutes for TestP05NativeOneLine acceptance.
func TestP05NativeTerminalDiagnostic(t *testing.T) {
	if os.Getenv("SYT_P05_TERMINAL_DIAGNOSTIC") != "1" {
		t.Skip("explicit signed-launcher terminal diagnostic required")
	}
	if runtime.GOOS != "windows" {
		t.Fatal("Windows diagnostic only")
	}
	shells := p05Shells(t)
	shell := shells[0]
	f := newP05Fixture(t)
	names := []string{}
	for _, width := range []uint32{120, 240} {
		for _, decision := range []string{"cancel", "No"} {
			name := fmt.Sprintf("zh-CN-%s-cols%d", decision, width)
			if t.Run(name, func(t *testing.T) {
				cmd := f.launcher("cached", f.cache, shell, "host", "--lang", "zh-CN")
				o := options(t)
				o.Cwd = f.root
				o.Environment = cmd.Env
				runner, e := process.New(o)
				if e != nil {
					t.Fatal("diagnostic runner unavailable")
				}
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				h, e := runner.Start(ctx, process.Request{Command: p05TerminalCommand(cmd), Terminal: &process.Terminal{Name: "xterm", Columns: width, Rows: 24}})
				if e != nil {
					t.Fatal("signed diagnostic process unavailable")
				}
				input, write := io.Pipe()
				out := &p05TerminalDiagnosticWriter{ready: make(chan struct{})}
				done := make(chan process.Result, 1)
				go func() {
					done <- h.RunStreams(input, out, io.Discard, func() { input.Close(); write.Close() }, func(process.Result) { input.Close(); write.Close() })
				}()
				prompt, inputSent, available := false, false, false
				result := process.Result{}
				defer func() {
					input.Close()
					write.Close()
					closed := h.Close()
					if !available {
						select {
						case result = <-done:
							available = true
						default:
						}
					}
					raw, overflow := out.snapshot()
					filtered, vtOK := p05DiagnosticRemoveVT(raw)
					vtOK = vtOK && !overflow
					const fixed = "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted"
					joined := strings.ReplaceAll(strings.ReplaceAll(filtered, "\r", ""), "\n", "")
					status := "unavailable"
					if available && result.HasExit {
						status = "other"
						if result.Exit == 3 {
							status = "expected3"
						}
					}
					cleanupOK := closed.CleanupErr == nil && result.CleanupErr == nil
					t.Logf("P05_CANCEL_DIAG prompt=%t input=%t result=%t has_exit=%t exit=%s stream_error=%t cleanup=%t timeout=%t overflow=%t vt_available=%t raw_message=%t raw_token=%t vt_message=%t vt_token=%t layout_message=%t layout_token=%t", prompt, inputSent, available, result.HasExit, status, result.Err != nil, cleanupOK, ctx.Err() != nil, overflow, vtOK, strings.Contains(string(raw), fixed), strings.Contains(string(raw), "CONSENT_REQUIRED"), vtOK && strings.Contains(filtered, fixed), vtOK && strings.Contains(filtered, "CONSENT_REQUIRED"), vtOK && strings.Contains(joined, fixed), vtOK && strings.Contains(joined, "CONSENT_REQUIRED"))
					if !prompt || !inputSent || !available || !result.HasExit || result.Exit != 3 || result.Err != nil || !cleanupOK || ctx.Err() != nil || overflow {
						t.Error("signed terminal diagnostic status or cleanup failed")
					}
				}()
				select {
				case <-out.ready:
					prompt = true
				case <-ctx.Done():
					t.Fatal("signed diagnostic prompt absent")
				case result = <-done:
					available = true
					t.Fatal("signed diagnostic exited before prompt")
				}
				data := "n\r"
				if decision == "cancel" {
					data = "\x03"
				}
				if _, e = io.WriteString(write, data); e != nil {
					t.Fatal("diagnostic input unavailable")
				}
				inputSent = true
				select {
				case result = <-done:
					available = true
				case <-ctx.Done():
					t.Fatal("signed diagnostic did not join")
				}
			}) {
				names = append(names, name)
			}
		}
	}
	if t.Failed() {
		return
	}
	f.serverProcess.join(t)
	if len(f.serverProcess.out.bytes()) != 0 || len(f.serverProcess.err.bytes()) != 0 {
		t.Fatal("diagnostic relay emitted content")
	}
	if destination := os.Getenv("SYT_P05_TERMINAL_DIAGNOSTIC_PROOF"); destination != "" {
		if !filepath.IsAbs(destination) {
			t.Fatal("diagnostic proof destination must be bound")
		}
		shellProof := p05ShellVersion(t, shell)
		proof := struct {
			SchemaVersion  int  `json:"schema_version"`
			DiagnosticOnly bool `json:"diagnostic_only"`
			OS, Arch       string
			Cases          []string      `json:"cases"`
			Bindings       []p05Binding  `json:"bindings"`
			LauncherSHA256 string        `json:"launcher_sha256"`
			Shell          p05ShellProof `json:"shell"`
		}{1, true, runtime.GOOS, runtime.GOARCH, names, f.bindings, p05Hash([]byte(f.trustedLauncher)), shellProof}
		encoded, e := json.Marshal(proof)
		if e != nil {
			t.Fatal("diagnostic proof unavailable")
		}
		p05Write(t, destination, encoded)
	}
}

type p05TerminalDiagnosticWriter struct {
	mu       sync.Mutex
	raw      []byte
	overflow bool
	ready    chan struct{}
	once     sync.Once
}

func (w *p05TerminalDiagnosticWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	const budget = 65536
	remain := budget - len(w.raw)
	if len(data) > remain {
		w.overflow = true
		w.raw = append(w.raw, data[:remain]...)
	} else {
		w.raw = append(w.raw, data...)
	}
	if consentPromptReady(string(w.raw)) {
		w.once.Do(func() { close(w.ready) })
	}
	return len(data), nil
}
func (w *p05TerminalDiagnosticWriter) snapshot() ([]byte, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Clone(w.raw), w.overflow
}

// Bounded diagnostic removal recognizes only complete CSI and OSC controls.
// Unknown/incomplete escapes make the normalized observations unavailable.
// These observations do not prove the final rendered screen.
func p05DiagnosticRemoveVT(raw []byte) (string, bool) {
	if len(raw) > 65536 {
		return "", false
	}
	result := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		if raw[i] != 27 {
			result = append(result, raw[i])
			i++
			continue
		}
		if i+1 >= len(raw) {
			return "", false
		}
		switch raw[i+1] {
		case '[':
			j := i + 2
			intermediate := false
			for ; j < len(raw) && j-i <= 4096; j++ {
				if raw[j] >= 0x40 && raw[j] <= 0x7e {
					break
				}
				if raw[j] < 0x20 || raw[j] > 0x3f || (intermediate && raw[j] >= 0x30) {
					return "", false
				}
				if raw[j] < 0x30 {
					intermediate = true
				}
			}
			if j >= len(raw) || j-i > 4096 {
				return "", false
			}
			i = j + 1
		case ']':
			j := i + 2
			closed := false
			for ; j < len(raw) && j-i <= 4096; j++ {
				if raw[j] == 7 {
					i = j + 1
					closed = true
					break
				}
				if raw[j] == 27 {
					if j+1 < len(raw) && raw[j+1] == '\\' {
						i = j + 2
						closed = true
						break
					}
					return "", false
				}
			}
			if !closed {
				return "", false
			}
		default:
			return "", false
		}
	}
	return string(result), true
}

// Only Windows terminal observations remove complete bounded controls and line
// wrapping. Non-TTY and separated raw stdout/stderr contracts never call this.
func p05TerminalRefusalObservation(raw []byte, windowsTerminal bool) bool {
	const fixed = "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted"
	if len(raw) > 65536 {
		return false
	}
	observed := string(raw)
	if windowsTerminal {
		var complete bool
		observed, complete = p05DiagnosticRemoveVT(raw)
		if !complete {
			return false
		}
		observed = strings.ReplaceAll(strings.ReplaceAll(observed, "\r", ""), "\n", "")
	}
	return strings.HasSuffix(strings.TrimSpace(observed), fixed)
}
func TestP05TerminalRefusalObservation(t *testing.T) {
	const fixed = "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted"
	split := strings.Replace(fixed, "CONSENT_REQUIRED", "CONSENT_\r\nREQUIRED", 1)
	csi := strings.Replace(split, "REQUIRED", "\x1b[2;1HREQUIRED", 1)
	for _, tc := range []struct {
		name, text      string
		windows, accept bool
	}{
		{"plain", fixed + "\r\n", true, true},
		{"CRLF-wrap", split + "\r\n", true, true},
		{"CSI-wrap", csi + "\x1b[?25h\r\n", true, true},
		{"OSC-title", "\x1b]0;synthetic-title\x07" + csi, true, true},
		{"raw-wrap-not-normalized", split, false, false},
		{"raw-full", fixed + "\r\n", false, true},
		{"missing", "synthetic prompt", true, false},
		{"token-only", "CONSENT_REQUIRED", true, false},
		{"truncated", fixed[:len(fixed)-1], true, false},
		{"altered", strings.Replace(fixed, "not granted", "granted", 1), true, false},
		{"appended", fixed + "ALTERED", true, false},
		{"interrupted", strings.Replace(split, "REQUIRED", "UNRELATED REQUIRED", 1), true, false},
		{"incomplete-CSI", fixed + "\x1b[", true, false},
		{"malformed-CSI", fixed + "\x1b[1 2m", true, false},
		{"incomplete-OSC", fixed + "\x1b]title", true, false},
		{"unknown-escape", fixed + "\x1bX", true, false},
		{"budget", strings.Repeat("x", 65537) + fixed, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if p05TerminalRefusalObservation([]byte(tc.text), tc.windows) != tc.accept {
				t.Fatal("full terminal refusal observation mismatch")
			}
		})
	}
}

func TestP05NativeConcurrentDiagnostic(t *testing.T) {
	if os.Getenv("SYT_P05_CONCURRENT_DIAGNOSTIC") != "1" {
		t.Skip("explicit signed concurrent diagnostic required")
	}
	if runtime.GOOS != "windows" {
		t.Fatal("Windows concurrent diagnostic only")
	}
	shells := p05Shells(t)
	shell := shells[1]
	f := newP05Fixture(t)
	observations := [2]*p05BootstrapErrorObserver{{}, {}}
	originalHashes, wrapperHashes := [2]string{}, [2]string{}
	payloadHashes, parserHashes, payloadPaths, parserPaths := [2]string{}, [2]string{}, [2]string{}, [2]string{}
	syntax := [2]string{"unavailable", "unavailable"}
	t.Run("pwsh.exe-concurrent-cold-download-once", func(t *testing.T) {
		defer func() {
			// Parsing is after both concurrent attempts join, preserving their
			// actual overlap rather than inserting a parser process between starts.
			for i := 0; i < 2; i++ {
				if payloadPaths[i] == "" || parserPaths[i] == "" {
					continue
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				cmd := exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-File", parserPaths[i], payloadPaths[i], payloadHashes[i])
				var output p05ParserOutput
				cmd.Stdout = &output
				cmd.Stderr = io.Discard
				e := cmd.Run()
				cancel()
				if e == nil && !output.overflow {
					exact := strings.TrimSpace(string(output.data[:output.count]))
					if exact == `{"syntax_ok":true}` {
						syntax[i] = "true"
					} else if exact == `{"syntax_ok":false}` {
						syntax[i] = "false"
					}
				}
			}
			first, second := observations[0].value(), observations[1].value()
			t.Logf("P05_CONCURRENT_ERROR first_available=%t first_syntax=%s first_fallback=%s first_type=%s first_native=%s first_token=%s first_category=%s first_command=%s second_available=%t second_syntax=%s second_fallback=%s second_type=%s second_native=%s second_token=%s second_category=%s second_command=%s", observations[0].available(), syntax[0], observations[0].fallback(), first[0], first[1], first[2], first[3], first[4], observations[1].available(), syntax[1], observations[1].fallback(), second[0], second[1], second[2], second[3], second[4])
		}()
		p05ConcurrentAttempt(t, f, shell, func(index int, cmd *exec.Cmd) {
			raw, e := base64.StdEncoding.Strict().DecodeString(cmd.Args[len(cmd.Args)-1])
			if e != nil || len(raw)%2 != 0 || len(raw) > 65536 {
				t.Fatal("diagnostic original script unavailable")
			}
			words := make([]uint16, len(raw)/2)
			for i := range words {
				words[i] = binary.LittleEndian.Uint16(raw[i*2:])
			}
			original := string(utf16.Decode(words))
			wrapper := "try{\n" + original + "\n}catch{\n" + p05ConcurrentExceptionCatch + "\nthrow\n}"
			originalHashes[index] = p05Hash([]byte(original))
			wrapperHashes[index] = p05Hash([]byte(wrapper))
			encoded := utf16.Encode([]rune(wrapper))
			bytes := make([]byte, len(encoded)*2)
			for i, word := range encoded {
				binary.LittleEndian.PutUint16(bytes[i*2:], word)
			}
			payloadPaths[index] = filepath.Join(f.root, fmt.Sprintf("diagnostic-payload-%d", index))
			parserPaths[index] = filepath.Join(f.root, fmt.Sprintf("diagnostic-parser-%d.ps1", index))
			payloadHashes[index] = p05Hash(bytes)
			parserHashes[index] = p05Hash([]byte(p05ConcurrentParserScript))
			p05Write(t, payloadPaths[index], bytes)
			p05Write(t, parserPaths[index], []byte(p05ConcurrentParserScript))
			cmd.Args[len(cmd.Args)-1] = base64.StdEncoding.EncodeToString(bytes)
			cmd.Stderr = io.MultiWriter(cmd.Stderr, observations[index])
		})
	})
	f.serverProcess.join(t)
	if len(f.serverProcess.out.bytes()) != 0 || len(f.serverProcess.err.bytes()) != 0 {
		t.Error("diagnostic relay emitted content")
	}
	if destination := os.Getenv("SYT_P05_CONCURRENT_DIAGNOSTIC_PROOF"); destination != "" {
		if !filepath.IsAbs(destination) {
			t.Fatal("diagnostic proof destination must be bound")
		}
		proof := struct {
			SchemaVersion  int           `json:"schema_version"`
			DiagnosticOnly bool          `json:"diagnostic_only"`
			Bindings       []p05Binding  `json:"bindings"`
			LauncherSHA256 string        `json:"launcher_sha256"`
			Shell          p05ShellProof `json:"shell"`
			OriginalHashes [2]string     `json:"original_hashes"`
			WrapperHashes  [2]string     `json:"wrapper_hashes"`
			PayloadHashes  [2]string     `json:"payload_hashes"`
			ParserHashes   [2]string     `json:"parser_hashes"`
			Syntax         [2]string     `json:"syntax"`
		}{1, true, f.bindings, p05Hash([]byte(f.trustedLauncher)), p05ShellVersion(t, shell), originalHashes, wrapperHashes, payloadHashes, parserHashes, syntax}
		raw, e := json.Marshal(proof)
		if e != nil {
			t.Fatal("diagnostic proof unavailable")
		}
		p05Write(t, destination, raw)
	}
}

// This diagnostic catch preserves the actual original error with bare throw.
// It inspects at most four exceptions and emits no message, path, stack or code.
const p05ConcurrentExceptionCatch = `
$sytDiagRecord=$_
$sytDiagType='unavailable';$sytDiagNative='unavailable';$sytDiagToken='unavailable';$sytDiagCategory='unavailable';$sytDiagCommand='unavailable';$sytDiagException=$sytDiagRecord.Exception
$sytDiagTokens=@{'release trust rejected'='trust';'bootstrap path rejected'='path';'bootstrap file ACL rejected'='file-acl';'bootstrap ancestor ACL rejected'='ancestor-acl';'bootstrap lock failed'='lock';'bootstrap directory identity rejected'='directory-identity';'bootstrap download rejected'='download';'bootstrap archive rejected'='archive';'bootstrap cleanup incomplete'='cleanup';'trusted bootstrap result unavailable'='result';'release ACL primitive unavailable'='acl-primitive'}
switch -CaseSensitive ($sytDiagRecord.CategoryInfo.Category.ToString()){'NotSpecified'{$sytDiagCategory='not-specified'}'OpenError'{$sytDiagCategory='open-error'}'CloseError'{$sytDiagCategory='close-error'}'InvalidArgument'{$sytDiagCategory='invalid-argument'}'InvalidData'{$sytDiagCategory='invalid-data'}'InvalidOperation'{$sytDiagCategory='invalid-operation'}'InvalidType'{$sytDiagCategory='invalid-type'}'ObjectNotFound'{$sytDiagCategory='object-not-found'}'OperationStopped'{$sytDiagCategory='operation-stopped'}'OperationTimeout'{$sytDiagCategory='operation-timeout'}'PermissionDenied'{$sytDiagCategory='permission-denied'}'ResourceBusy'{$sytDiagCategory='resource-busy'}'ResourceExists'{$sytDiagCategory='resource-exists'}'ResourceUnavailable'{$sytDiagCategory='resource-unavailable'}'SecurityError'{$sytDiagCategory='security-error'}'ReadError'{$sytDiagCategory='read-error'}'WriteError'{$sytDiagCategory='write-error'}'SyntaxError'{$sytDiagCategory='syntax-error'}'ParserError'{$sytDiagCategory='parser-error'}'NotImplemented'{$sytDiagCategory='not-implemented'}'MetadataError'{$sytDiagCategory='metadata-error'}}
switch -CaseSensitive ($sytDiagRecord.InvocationInfo.MyCommand.Name){'Add-Type'{$sytDiagCommand='add-type'}'Get-FileHash'{$sytDiagCommand='file-hash'}'Get-Acl'{$sytDiagCommand='get-acl'}'Assert-SytExecutionDirectory'{$sytDiagCommand='assert-execution-dir'}'New-SytExecutionDirectory'{$sytDiagCommand='new-execution-dir'}'Verify-SytManifest'{$sytDiagCommand='verify-manifest'}'Assert-SytBinary'{$sytDiagCommand='assert-binary'}'Get-SytACL'{$sytDiagCommand='get-acl-fn'}'Assert-SytDirectory'{$sytDiagCommand='assert-directory'}'New-SytDirectory'{$sytDiagCommand='new-directory'}'Test-SytAncestorSID'{$sytDiagCommand='test-ancestor-sid'}'Assert-SytAncestors'{$sytDiagCommand='assert-ancestors'}'Get-SytDownload'{$sytDiagCommand='get-download'}'Assert-SytFile'{$sytDiagCommand='assert-file'}'New-SytFile'{$sytDiagCommand='new-file'}'Copy-SytFile'{$sytDiagCommand='copy-file'}'Write-SytMetadata'{$sytDiagCommand='write-metadata'}'Open-SytLock'{$sytDiagCommand='open-lock'}'Pin-SytAncestors'{$sytDiagCommand='pin-ancestors'}}
for($sytDiagDepth=0;$sytDiagDepth -lt 4 -and $null -ne $sytDiagException;$sytDiagDepth++){
 switch($sytDiagException.GetType().FullName){'System.UnauthorizedAccessException'{$sytDiagType='access-denied'}'System.IO.IOException'{$sytDiagType='io'}'System.Net.WebException'{$sytDiagType='web'}'System.ComponentModel.Win32Exception'{$sytDiagType='win32'}'System.Management.Automation.MethodInvocationException'{$sytDiagType='method-invocation'}'System.Management.Automation.RuntimeException'{$sytDiagType='runtime'}'System.Security.SecurityException'{$sytDiagType='security'}'System.ArgumentException'{$sytDiagType='argument'}'System.InvalidOperationException'{$sytDiagType='invalid-operation'}'System.Management.Automation.CommandNotFoundException'{$sytDiagType='command-not-found'}'System.Management.Automation.ParameterBindingException'{$sytDiagType='parameter-binding'}'System.Management.Automation.ParseException'{$sytDiagType='parse'}'System.Management.Automation.PSInvalidOperationException'{$sytDiagType='ps-invalid-operation'}'System.Management.Automation.PSInvalidCastException'{$sytDiagType='ps-invalid-cast'}'System.Management.Automation.ItemNotFoundException'{$sytDiagType='item-not-found'}'System.Management.Automation.ActionPreferenceStopException'{$sytDiagType='action-preference-stop'}'System.Management.Automation.PipelineStoppedException'{$sytDiagType='pipeline-stopped'}}
 if($sytDiagTokens.ContainsKey($sytDiagException.Message)){$sytDiagToken=$sytDiagTokens[$sytDiagException.Message]}
 $sytDiagHR=[long]$sytDiagException.HResult;$sytDiagCode=-1
 if($sytDiagException -is [System.ComponentModel.Win32Exception]){$sytDiagCode=$sytDiagException.NativeErrorCode}elseif(($sytDiagHR -band 4294901760) -eq 2147942400){$sytDiagCode=$sytDiagHR -band 0xffff}
 if($sytDiagCode -ge 0 -and $sytDiagCode -le 65535){$sytDiagNative='other';switch($sytDiagCode){0{$sytDiagNative='none'}5{$sytDiagNative='access-denied'}32{$sytDiagNative='sharing-violation'}33{$sytDiagNative='lock-violation'}2{$sytDiagNative='path-not-found'}3{$sytDiagNative='path-not-found'}80{$sytDiagNative='already-exists'}183{$sytDiagNative='already-exists'}}}
 $sytDiagException=$sytDiagException.InnerException
}
[Console]::Error.WriteLine('P05_BOOTSTRAP_ERROR type='+$sytDiagType+' native='+$sytDiagNative+' token='+$sytDiagToken+' category='+$sytDiagCategory+' command='+$sytDiagCommand)
`

// Only a complete ASCII enum marker is retained; all other stderr is discarded.
type p05BootstrapErrorObserver struct {
	mu              sync.Mutex
	prefix          int
	discard         bool
	line            []byte
	count           int
	invalid         bool
	parsed          [5]string
	tokenPrefix     [11]int
	tokensSeen      [11]bool
	budget          int
	fallbackInvalid bool
}

func (o *p05BootstrapErrorObserver) Write(data []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	const prefix = "P05_BOOTSTRAP_ERROR "
	for _, b := range data {
		o.budget++
		if o.budget > 65536 {
			o.fallbackInvalid = true
		} else {
			for i, token := range p05ConcurrentFixedTokens {
				if b == token.literal[o.tokenPrefix[i]] {
					o.tokenPrefix[i]++
				} else if b == token.literal[0] {
					o.tokenPrefix[i] = 1
				} else {
					o.tokenPrefix[i] = 0
				}
				if o.tokenPrefix[i] == len(token.literal) {
					o.tokensSeen[i] = true
					o.tokenPrefix[i] = 0
				}
			}
		}
		if b == '\n' {
			if o.prefix == len(prefix) {
				o.count++
				value, ok := p05ParseBootstrapError(string(o.line))
				if !ok || o.count != 1 {
					o.invalid = true
				} else {
					o.parsed = value
				}
			}
			o.prefix = 0
			o.discard = false
			o.line = nil
			continue
		}
		if o.discard {
			continue
		}
		if o.prefix < len(prefix) {
			if b == prefix[o.prefix] {
				o.prefix++
			} else {
				o.discard = true
			}
			continue
		}
		if len(o.line) >= 256 {
			o.invalid = true
			o.discard = true
			continue
		}
		o.line = append(o.line, b)
	}
	return len(data), nil
}
func (o *p05BootstrapErrorObserver) value() [5]string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.invalid || o.count != 1 || (!o.discard && o.prefix != 0) {
		return [5]string{"unavailable", "unavailable", "unavailable", "unavailable", "unavailable"}
	}
	return o.parsed
}
func p05ParseBootstrapError(line string) ([5]string, bool) {
	unavailable := [5]string{"unavailable", "unavailable", "unavailable", "unavailable", "unavailable"}
	line = strings.TrimSuffix(line, "\r")
	parts := strings.Split(line, " ")
	if len(parts) != 5 {
		return unavailable, false
	}
	values := [5]string{}
	keys := []string{"type=", "native=", "token=", "category=", "command="}
	allowed := []string{"|unavailable|access-denied|io|web|win32|method-invocation|runtime|security|argument|invalid-operation|command-not-found|parameter-binding|parse|ps-invalid-operation|ps-invalid-cast|item-not-found|action-preference-stop|pipeline-stopped|", "|unavailable|none|access-denied|sharing-violation|lock-violation|path-not-found|already-exists|other|", "|unavailable|trust|path|file-acl|ancestor-acl|lock|directory-identity|download|archive|cleanup|result|acl-primitive|", p05BootstrapCategories, p05BootstrapCommands}
	for i, part := range parts {
		if !strings.HasPrefix(part, keys[i]) {
			return unavailable, false
		}
		value := strings.TrimPrefix(part, keys[i])
		for _, c := range value {
			if !((c >= 'a' && c <= 'z') || c == '-') {
				return unavailable, false
			}
		}
		known := false
		for _, candidate := range strings.Split(allowed[i], "|") {
			if candidate == value && value != "" {
				known = true
				break
			}
		}
		if !known {
			return unavailable, false
		}
		values[i] = value
	}
	return values, true
}
func TestP05BootstrapErrorObservationClosure(t *testing.T) {
	valid := "P05_BOOTSTRAP_ERROR type=io native=sharing-violation token=unavailable category=unavailable command=unavailable\n"
	for _, tc := range []struct {
		name, data string
		accept     bool
	}{{"valid", valid, true}, {"chunked", valid, true},
		{"raw-after", valid + "Parameter synthetic discarded", true},
		{"union", strings.Replace(valid, "type=io", "type=io|web", 1), false}, {"duplicate", valid + valid, false}, {"unknown", strings.Replace(valid, "type=io", "type=SECRET", 1), false}, {"malformed", strings.Replace(valid, "native=sharing-violation", "native=null", 1), false}, {"truncated", strings.TrimSuffix(valid, "\n"), false}, {"over-budget", "P05_BOOTSTRAP_ERROR " + strings.Repeat("x", 257) + "\n", false}, {"raw-path", "synthetic private path\n", false}, {"prefixed", "extra " + valid, false}} {
		t.Run(tc.name, func(t *testing.T) {
			o := &p05BootstrapErrorObserver{}
			for _, b := range []byte(tc.data) {
				o.Write([]byte{b})
			}
			got := o.value()
			if (got[0] != "unavailable") != tc.accept {
				t.Fatal("bootstrap error marker closure")
			}
		})
	}
}

// The payload is parsed, never executed, by the same pinned PS7 executable.
const p05ConcurrentParserScript = `param([string]$Payload,[string]$ExpectedSHA)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$ok=$false
try{
 if((Get-FileHash -LiteralPath $Payload -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $ExpectedSHA){
  $tokens=$null;$errors=$null
  [Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($Payload)),[ref]$tokens,[ref]$errors)|Out-Null
  $ok=($errors.Count -eq 0)
 }
}catch{$ok=$false}
[Console]::Out.Write((@{syntax_ok=$ok}|ConvertTo-Json -Compress))
`

var p05ConcurrentFixedTokens = [11]struct{ literal, label string }{
	{"release trust rejected", "trust"}, {"bootstrap path rejected", "path"}, {"bootstrap file ACL rejected", "file-acl"}, {"bootstrap ancestor ACL rejected", "ancestor-acl"}, {"bootstrap lock failed", "lock"}, {"bootstrap directory identity rejected", "directory-identity"}, {"bootstrap download rejected", "download"}, {"bootstrap archive rejected", "archive"}, {"bootstrap cleanup incomplete", "cleanup"}, {"trusted bootstrap result unavailable", "result"}, {"release ACL primitive unavailable", "acl-primitive"},
}

func (o *p05BootstrapErrorObserver) available() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return !o.invalid && o.count == 1 && (o.discard || o.prefix == 0)
}
func (o *p05BootstrapErrorObserver) fallback() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fallbackInvalid {
		return "unavailable"
	}
	result := "unavailable"
	found := 0
	for i, seen := range o.tokensSeen {
		if seen {
			found++
			result = p05ConcurrentFixedTokens[i].label
		}
	}
	if found != 1 {
		return "unavailable"
	}
	return result
}
func TestP05BootstrapErrorAvailabilityAndFallback(t *testing.T) {
	unknown := "P05_BOOTSTRAP_ERROR type=unavailable native=unavailable token=unavailable category=unavailable command=unavailable\n"
	for _, tc := range []struct {
		name, data string
		available  bool
		fallback   string
	}{{"unknown-valid", unknown, true, "unavailable"}, {"missing", "synthetic omitted", false, "unavailable"}, {"duplicate", unknown + unknown, false, "unavailable"}, {"malformed", strings.Replace(unknown, "type=unavailable", "type=null", 1), false, "unavailable"}, {"literal", "bootstrap lock failed\n", false, "lock"}, {"multiple", "bootstrap lock failed bootstrap path rejected", false, "unavailable"}, {"overflow", strings.Repeat("x", 65537) + "bootstrap lock failed", false, "unavailable"}} {
		t.Run(tc.name, func(t *testing.T) {
			o := &p05BootstrapErrorObserver{}
			for _, b := range []byte(tc.data) {
				o.Write([]byte{b})
			}
			if o.available() != tc.available || o.fallback() != tc.fallback {
				t.Fatal("closed marker availability or fallback mismatch")
			}
		})
	}
}

type p05ParserOutput struct {
	data     [128]byte
	count    int
	overflow bool
}

func (o *p05ParserOutput) Write(data []byte) (int, error) {
	remain := len(o.data) - o.count
	take := len(data)
	if take > remain {
		take = remain
		o.overflow = true
	}
	copy(o.data[o.count:], data[:take])
	o.count += take
	return len(data), nil
}

const p05BootstrapCategories = "|unavailable|not-specified|open-error|close-error|invalid-argument|invalid-data|invalid-operation|invalid-type|object-not-found|operation-stopped|operation-timeout|permission-denied|resource-busy|resource-exists|resource-unavailable|security-error|read-error|write-error|syntax-error|parser-error|not-implemented|metadata-error|"
const p05BootstrapCommands = "|unavailable|add-type|file-hash|get-acl|assert-execution-dir|new-execution-dir|verify-manifest|assert-binary|get-acl-fn|assert-directory|new-directory|test-ancestor-sid|assert-ancestors|get-download|assert-file|new-file|copy-file|write-metadata|open-lock|pin-ancestors|"

func TestP05BootstrapPowerShellErrorClosure(t *testing.T) {
	line := "type=command-not-found native=unavailable token=unavailable category=object-not-found command=add-type"
	if _, ok := p05ParseBootstrapError(line); !ok {
		t.Fatal("known PowerShell classification rejected")
	}
	for _, bad := range []string{strings.Replace(line, "command=add-type", "command=PRIVATE_PATH", 1), strings.Replace(line, "category=object-not-found", "category=null", 1), strings.Replace(line, "type=command-not-found", "type=io|web", 1), line + " extra=SECRET", strings.Replace(line, "command=add-type", "command=add-type|file-hash", 1)} {
		if _, ok := p05ParseBootstrapError(bad); ok {
			t.Fatal("unknown PowerShell error field accepted")
		}
	}
}

// TestP05NativeCleanupDiagnostic isolates progress emitted by owned cleanup.
// It preserves the ordinary acceptance path and the caller preference at handoff.
func TestP05NativeCleanupDiagnostic(t *testing.T) {
	if os.Getenv("SYT_P05_CLEANUP_DIAGNOSTIC") != "1" {
		t.Skip("explicit signed cleanup diagnostic required")
	}
	if runtime.GOOS != "windows" {
		t.Fatal("Windows cleanup diagnostic only")
	}
	shell := p05Shells(t)[1]
	type observation struct {
		Name             string        `json:"name"`
		Bindings         []p05Binding  `json:"bindings"`
		OriginalScript   string        `json:"original_script_sha256"`
		SelectedScript   string        `json:"selected_script_sha256"`
		OriginalLauncher string        `json:"original_launcher_sha256"`
		SelectedLauncher string        `json:"selected_launcher_sha256"`
		Shell            p05ShellProof `json:"shell"`
	}
	proof := struct {
		SchemaVersion  int           `json:"schema_version"`
		DiagnosticOnly bool          `json:"diagnostic_only"`
		Variants       []observation `json:"variants"`
	}{SchemaVersion: 1, DiagnosticOnly: true}
	for _, variant := range []struct {
		name                string
		launcher, bootstrap bool
	}{{"baseline", false, false}, {"launcher-cleanup", true, false}, {"bootstrap-cleanup", false, true}, {"both-cleanups", true, true}} {
		t.Run(variant.name, func(t *testing.T) {
			f := newP05Fixture(t)
			originalScript, originalLauncher := p05Hash(f.script), p05Hash([]byte(f.trustedLauncher))
			if variant.bootstrap {
				changed, e := p05CleanupScope(string(f.script), false)
				if e != nil {
					t.Fatal("bootstrap cleanup anchor unavailable")
				}
				f.script = []byte(changed)
				f.policy.ScriptSHA256 = p05Hash(f.script)
				f.trustedLauncher, e = release.TrustedLauncher(f.script, f.bootstrapURL, f.policy, runtime.GOOS)
				if e != nil {
					t.Fatal("diagnostic script pin unavailable")
				}
				for i := range f.bindings {
					if f.bindings[i].Name == "bootstrap" {
						f.bindings[i].SHA256 = p05Hash(f.script)
					}
				}
			}
			line, e := release.TrustedLauncher(f.script, f.bootstrapURL, f.policy, runtime.GOOS)
			if e != nil || line != f.trustedLauncher {
				t.Fatal("diagnostic trusted launcher binding unavailable")
			}
			if variant.launcher {
				line, e = p05CleanupScope(line, true)
				if e != nil {
					t.Fatal("launcher cleanup anchor unavailable")
				}
			}
			cmd := p05Launcher(t, f, line, "cached", f.cache, shell, []string{"host", "--lang", "en"})
			p05AssertNoDevelopmentTools(t, cmd)
			marker := filepath.Join(f.root, "cleanup-initializer")
			p05Write(t, marker, []byte("0"))
			p05NoTTY(cmd, marker)
			beforeB, beforeM, beforeS := f.bootstrapRequests.Load(), f.manifestRequests.Load(), f.signatureRequests.Load()
			out, errout := &p05TerminalDiagnosticWriter{ready: make(chan struct{})}, &p05TerminalDiagnosticWriter{ready: make(chan struct{})}
			cmd.Stdin = strings.NewReader("")
			cmd.Stdout = out
			cmd.Stderr = errout
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			if e = cmd.Start(); e != nil {
				cancel()
				t.Fatal("diagnostic process start unavailable")
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			code, timeout, cleanup := -1, false, true
			select {
			case e = <-done:
				code = p05Exit(e)
			case <-ctx.Done():
				timeout = true
				_ = cmd.Process.Kill()
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					cleanup = false
				}
			}
			cancel()
			stdout, overOut := out.snapshot()
			stderr, overErr := errout.snapshot()
			marked, markerErr := controller.ReadPrivate(marker, 1)
			initialized := markerErr == nil && string(marked) == "1"
			f.serverProcess.join(t)
			cleanup = cleanup && f.serverProcess.joined
			if len(f.serverProcess.out.bytes()) != 0 || len(f.serverProcess.err.bytes()) != 0 {
				cleanup = false
			}
			exit := "other"
			if code == 3 {
				exit = "expected3"
			} else if code < 0 {
				exit = "unavailable"
			}
			fixed := p05NoTTYRefusal
			shape := checkresult.ClassifyP05NoTTYStderr(stderr)
			t.Logf("P05_CLEANUP_DIAG exit=%s stdout_empty=%t stderr_exact=%t refusal_present=%t initializer=%t bootstrap=%t manifest=%t signature=%t cleanup=%t timeout=%t overflow=%t shape=%s", exit, len(stdout) == 0, string(stderr) == fixed, bytes.Contains(stderr, []byte(fixed)), initialized, f.bootstrapRequests.Load() > beforeB, f.manifestRequests.Load() > beforeM, f.signatureRequests.Load() > beforeS, cleanup, timeout, overOut || overErr, shape)
			proof.Variants = append(proof.Variants, observation{variant.name, f.bindings, originalScript, p05Hash(f.script), originalLauncher, p05Hash([]byte(line)), p05ShellVersion(t, shell)})
			// Exactness is an observation, never a substitute for ordinary acceptance.
			if code != 3 || len(stdout) != 0 || !bytes.Contains(stderr, []byte(fixed)) || !initialized || timeout || !cleanup || overOut || overErr || f.bootstrapRequests.Load() <= beforeB || f.manifestRequests.Load() <= beforeM || f.signatureRequests.Load() <= beforeS {
				t.Error("signed cleanup diagnostic contract failed")
			}
		})
	}
	if destination := os.Getenv("SYT_P05_CLEANUP_DIAGNOSTIC_PROOF"); destination != "" {
		if !filepath.IsAbs(destination) {
			t.Fatal("diagnostic proof destination must be bound")
		}
		raw, e := json.Marshal(proof)
		if e != nil {
			t.Fatal("diagnostic proof unavailable")
		}
		p05Write(t, destination, raw)
	}
}

func p05CleanupScope(source string, launcher bool) (string, error) {
	if launcher {
		const anchor = "finally{if($owned){Assert-SytExecutionDirectory $d; Remove-Item -LiteralPath $d -Recurse -Force}}"
		if strings.Count(source, anchor) != 1 {
			return "", fmt.Errorf("cleanup anchor unavailable")
		}
		return strings.Replace(source, anchor, "finally{$sytDiagLauncherCleanupProgress=$ProgressPreference;try{$ProgressPreference='SilentlyContinue';if($owned){Assert-SytExecutionDirectory $d; Remove-Item -LiteralPath $d -Recurse -Force}}finally{$ProgressPreference=$sytDiagLauncherCleanupProgress}}", 1), nil
	}
	const begin = "}finally{\n # Join the owned native child"
	const end = "\n}\nexit $result\n"
	if strings.Count(source, begin) != 1 || strings.Count(source, end) != 1 {
		return "", fmt.Errorf("cleanup anchor unavailable")
	}
	source = strings.Replace(source, begin, "}finally{\n $sytDiagBootstrapCleanupProgress=$ProgressPreference;try{$ProgressPreference='SilentlyContinue'\n # Join the owned native child", 1)
	return strings.Replace(source, end, "\n}finally{$ProgressPreference=$sytDiagBootstrapCleanupProgress}\n}\nexit $result\n", 1), nil
}

func TestP05CleanupScopeAnchors(t *testing.T) {
	// Keep the historical diagnostic transform fixture independent of repaired production anchors.
	bootstrap := []byte("$ProgressPreference=$sytStartupProgress;native-handoff;}finally{\n # Join the owned native child\n cleanup\n}\nexit $result\n")
	for _, launcher := range []bool{false, true} {
		source := string(bootstrap)
		if launcher {
			source = "before finally{if($owned){Assert-SytExecutionDirectory $d; Remove-Item -LiteralPath $d -Recurse -Force}} after"
		}
		changed, e := p05CleanupScope(source, launcher)
		if e != nil || changed == source {
			t.Fatal("unique cleanup scope rejected")
		}
		if !strings.Contains(changed, "finally{$ProgressPreference=$sytDiag") {
			t.Fatal("scoped preference restoration absent")
		}
		for _, bad := range []string{"", source + source} {
			if _, e := p05CleanupScope(bad, launcher); e == nil {
				t.Fatal("missing or duplicate cleanup anchor accepted")
			}
		}
	}
}

// Windows permits an exit value numerically equal to STILL_ACTIVE. The owned
// process must be signalled before reading its exit code; polling the code alone
// would hang this source-bound signed helper forever.
func p05Exit259Child() {
	if runtime.GOOS != "windows" || os.Getenv("SYT_P05_EXIT259_CHILD") != "1" {
		return
	}
	split := -1
	for i, arg := range os.Args {
		if arg == "--" {
			split = i
			break
		}
	}
	if split < 0 || len(os.Args[split+1:]) != len(p05ResultArgs) {
		os.Exit(97)
	}
	for i, arg := range p05ResultArgs {
		if os.Args[split+1+i] != arg {
			os.Exit(97)
		}
	}
	if _, e := os.Stdout.Write(p05ResultOut); e != nil {
		os.Exit(96)
	}
	if _, e := os.Stderr.Write(p05ResultErr); e != nil {
		os.Exit(96)
	}
	os.Exit(259)
}
func p05HeadlessExit259(t *testing.T, f *p05Fixture, shell string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	label := filepath.Base(shell)
	cache := p05Directory(t, f.root, "headless-exit259-"+label)
	args := append([]string{"-test.run=^TestP05NativeOneLine$", "--"}, p05ResultArgs...)
	original := f.launcher("cached", cache, shell, args...)
	cmd := exec.CommandContext(ctx, original.Args[0], original.Args[1:]...)
	cmd.Env, cmd.Dir = original.Env, original.Dir
	cmd.Env = append(cmd.Env, "SYT_P05_EXIT259_CHILD=1")
	cmd.WaitDelay = 2 * time.Second
	marker := filepath.Join(f.root, "headless-exit259-initializer-"+label)
	p05Write(t, marker, []byte("0"))
	p05NoTTY(cmd, marker)
	cmd.Stdin = strings.NewReader("yes\n")
	var out, errout bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errout
	code := p05Exit(p05RunNoTTY(t, ctx, cmd, os.Args[0], marker+".child"))
	marked, e := controller.ReadPrivate(marker, 1)
	if ctx.Err() != nil || e != nil || string(marked) != "1" || code != 259 || !bytes.Equal(out.Bytes(), p05ResultOut) || !bytes.Equal(errout.Bytes(), p05ResultErr) {
		t.Fatal("headless native exit259 exact result failed")
	}
	p05NoRuns(t, cache)
}

// A failed checker cannot publish its normal fixture proof. Keep this separate,
// bounded scalar receipt so the dispatcher can describe the actual failed
// cache assertion without retaining any original stream or launcher bytes.
type p05CachedVersionFact struct {
	SchemaVersion     int    `json:"schema_version"`
	Name              string `json:"name"`
	Stage             string `json:"stage"`
	SourceModesSHA256 string `json:"source_modes_sha256"`
	NativeSHA256      string `json:"native_sha256"`
	ShellSHA256       string `json:"shell_sha256"`
	ClientSHA256      string `json:"client_sha256"`
	Exit              string `json:"exit"`
	StdoutEmpty       bool   `json:"stdout_empty"`
	StdoutExact       bool   `json:"stdout_exact"`
	StderrEmpty       bool   `json:"stderr_empty"`
	StderrShape       string `json:"stderr_shape"`
	AssetFetch        string `json:"asset_fetch"`
	Assertion         string `json:"assertion"`
}

func p05WriteCachedFact(t *testing.T, f *p05Fixture, shell, stage, exit string, stdoutEmpty, stdoutExact, stderrEmpty bool, shape, fetch, assertion string) *p05CachedVersionFact {
	t.Helper()
	if os.Getenv("SYT_P05_FIXTURE_PROOF") == "" {
		return nil
	}
	bin := os.Getenv("SYT_NATIVE_BIN_DIR")
	if !filepath.IsAbs(bin) {
		t.Fatal("cached fact destination unavailable")
	}
	native, e := os.ReadFile(os.Args[0])
	if e != nil {
		t.Fatal("cached native binary binding unavailable")
	}
	client, e := os.ReadFile(f.client)
	if e != nil {
		t.Fatal("cached client binding unavailable")
	}
	label := filepath.Base(shell)
	fact := p05CachedVersionFact{1, "TestP05NativeOneLine/" + label + "-cached-version-no-redownload", stage, p05RedirectSourceModes(t), p05Hash(native), p05ShellVersion(t, shell).SHA256, p05Hash(client), exit, stdoutEmpty, stdoutExact, stderrEmpty, shape, fetch, assertion}
	raw, e := json.Marshal(fact)
	if e != nil || len(raw) > 2048 {
		t.Fatal("cached scalar fact bound failed")
	}
	p05Write(t, filepath.Join(bin, "p05-cached-"+label+"-"+stage+".json"), raw)
	return &fact
}
