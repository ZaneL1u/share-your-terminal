package native_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"golang.org/x/term"
)

// The bridge owns a real terminal while its child has three independent pipes.
// Synthetic terminal bytes stay in memory; evidence contains only fixed facts.
type p05RedirectCommand struct {
	Args, Env []string
	Dir       string
	Yes       bool
}

// OwnedCleanup records joined fixture processes and pipe/bridge cleanup. On
// Windows the full consumer also requires the linked, source-bound unit receipt
// proving each actual product input/output/restore handle closed.
type p05RedirectFact struct {
	Name              string `json:"name"`
	Decision          string `json:"decision"`
	StreamsRedirected bool   `json:"streams_redirected"`
	TerminalAvailable bool   `json:"terminal_available"`
	PipeUntouched     bool   `json:"pipe_untouched"`
	LocalOnly         bool   `json:"local_only"`
	ModesRestored     bool   `json:"modes_restored"`
	OwnedCleanup      bool   `json:"owned_cleanup"`
	ExactStreams      bool   `json:"exact_streams"`
	Run               bool   `json:"run"`
	Passed            bool   `json:"passed"`
}
type p05RedirectProof struct {
	SchemaVersion     int               `json:"schema_version"`
	OS                string            `json:"os"`
	Arch              string            `json:"arch"`
	SourceModesSHA256 string            `json:"source_modes_sha256"`
	CheckerSHA256     string            `json:"checker_sha256"`
	NativeSHA256      string            `json:"native_sha256"`
	Facts             []p05RedirectFact `json:"facts"`
	Fixtures          []p05FixtureProof `json:"fixtures"`
}

func p05RedirectHelper(t *testing.T) bool {
	if os.Getenv("SYT_P05_REDIRECT_INNER") == "1" {
		p05RedirectInner(t)
		return true
	}
	if os.Getenv("SYT_P05_REDIRECT_BRIDGE") != "1" {
		return false
	}
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	input, output := p05RedirectTerminals(t)
	defer input.Close()
	defer output.Close()
	p05RedirectNormalize(t, input)
	before, e := term.GetState(int(input.Fd()))
	if e != nil {
		t.Fatal("independent input mode unavailable")
	}
	outputBefore, e := term.GetState(int(output.Fd()))
	if e != nil {
		t.Fatal("independent output mode unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	var shipped p05RedirectCommand
	if raw := os.Getenv("SYT_P05_REDIRECT_COMMAND"); raw != "" {
		if json.Unmarshal([]byte(raw), &shipped) != nil || len(shipped.Args) == 0 {
			t.Fatal("redirect command unavailable")
		}
		cmd = exec.CommandContext(ctx, shipped.Args[0], shipped.Args[1:]...)
		cmd.Dir = shipped.Dir
		cmd.Env = shipped.Env
	} else {
		cmd = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestP05NativeConsent$")
		cmd.Env = append(os.Environ(), "SYT_P05_REDIRECT_BRIDGE=", "SYT_P05_REDIRECT_INNER=1")
	}
	pipeIn, pipeWrite, e := os.Pipe()
	if e != nil {
		t.Fatal("owned redirected stdin pipe unavailable")
	}
	defer pipeIn.Close()
	if _, e = io.WriteString(pipeWrite, "forged-pipe-yes\n"); e != nil {
		pipeWrite.Close()
		t.Fatal("owned pipe initialization failed")
	}
	pipeWrite.Close()
	modeControl := false
	if shipped.Yes && runtime.GOOS == "darwin" {
		modeControl = p05RedirectControl(t, input, output, interrupts)
	}
	cmd.Stdin = pipeIn
	out, errout := &p05RedirectBuffer{}, &p05RedirectBuffer{}
	cmd.Stdout = out
	cmd.Stderr = errout
	err := cmd.Run()
	if len(shipped.Args) > 0 {
		raw, e := io.ReadAll(io.LimitReader(pipeIn, 64))
		if e != nil || string(raw) != "forged-pipe-yes\n" {
			t.Fatal("shipped authorization consumed forged pipe")
		}
	}
	code := p05Exit(err)
	if len(shipped.Args) == 0 && code != 19 {
		// Only fixed child assertion labels and bounded numeric handle counts
		// leave the private redirected capture; terminal/secret bytes stay local.
		p05RedirectChildFailure(out.bytes())
	}
	after, e := term.GetState(int(input.Fd()))
	if e != nil || !p05RedirectRestored(before, after, modeControl) {
		if runtime.GOOS == "darwin" && before != nil && after != nil {
			t.Logf("REDIRECT_MODE before_lflag=%x after_lflag=%x", nativeDarwinLflag(before), nativeDarwinLflag(after))
		}
		t.Logf("REDIRECT_MODE canonical_restore_equal=%t", runtime.GOOS == "darwin" && nativeDarwinCanonicalRestored(before, after))
		t.Fatal("redirected child input mode not restored")
	}
	outputAfter, e := term.GetState(int(output.Fd()))
	if e != nil || !p05RedirectRestored(outputBefore, outputAfter, modeControl) {
		t.Fatal("redirected child output mode not restored")
	}
	if len(shipped.Args) > 0 {
		if shipped.Yes {
			if code != 0 || len(out.bytes()) != 0 || len(errout.bytes()) != 0 {
				t.Fatal("redirected shipped Yes exact result failed")
			}
		} else if code != 3 || len(out.bytes()) != 0 || string(errout.bytes()) != "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n" {
			t.Fatal("redirected shipped No exact result failed")
		}
	} else if code != 19 || string(out.bytes()) != "REDIRECT-OUT" || string(errout.bytes()) != "REDIRECT-ERR" {
		t.Fatalf("redirected local exact result failed exit=%d", code)
	}
	fmt.Print("REDIRECT-PASS")
	os.Exit(0)
	return true
}
func p05RedirectInner(t *testing.T) {
	original := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	for _, f := range original {
		if term.IsTerminal(int(f.Fd())) {
			t.Fatal("child standard stream is terminal")
		}
	}
	in, out := p05RedirectTerminals(t)
	defer in.Close()
	defer out.Close()
	p05RedirectNormalize(t, in)
	before, e := term.GetState(int(in.Fd()))
	if e != nil {
		t.Fatal("input state unavailable")
	}
	outputBefore, e := term.GetState(int(out.Fd()))
	if e != nil {
		t.Fatal("output state unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if consent.WriteLocal(ctx, nil) != nil {
		t.Fatal("owned handle warmup failed")
	}
	name, lang := os.Getenv("SYT_P05_REDIRECT_CASE"), os.Getenv("SYT_P05_REDIRECT_LANGUAGE")
	if strings.Contains(name, "pending-context-cancel") {
		ctx, cancel = context.WithTimeout(ctx, 150*time.Millisecond)
		defer cancel()
		if strings.HasPrefix(name, "non-key") {
			if queueNativeNonKeyEvent() != nil {
				t.Fatal("non-key queue unavailable")
			}
		}
	}
	if name == "hidden" {
		raw, e := consent.LocalInput(ctx, "REDIRECT-HIDDEN-READY", true, 64)
		if e != nil || string(raw) != "synthetic-invitation" {
			t.Fatal("hidden local invitation read failed")
		}
	} else if name == "output" {
		if consent.WriteLocal(ctx, []byte("REDIRECT-OUTPUT ASCII 中文 雪 Ω")) != nil {
			t.Fatal("local output failed")
		}
	} else {
		d, e := consent.PromptFor(lang)(ctx)
		wantYes := strings.HasSuffix(name, "Yes")
		wantError := name == "EOF" || name == "cancel" || name == "escape" || name == "input-bound" || strings.Contains(name, "pending-context-cancel")
		if (d == consent.Yes) != wantYes || (e != nil) != wantError {
			t.Fatal("redirected decision/error mismatch")
		}
	}
	after, e := term.GetState(int(in.Fd()))
	if e != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("input mode changed")
	}
	outputAfter, e := term.GetState(int(out.Fd()))
	if e != nil || !reflect.DeepEqual(outputBefore, outputAfter) {
		t.Fatal("output mode changed")
	}
	for i, f := range original {
		if f != []*os.File{os.Stdin, os.Stdout, os.Stderr}[i] {
			t.Fatal("standard stream replaced")
		}
		if _, e = f.Stat(); e != nil {
			t.Fatal("standard stream closed")
		}
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 64))
	if e != nil || string(raw) != "forged-pipe-yes\n" {
		t.Fatal("authorization consumed forged pipe")
	}
	fmt.Print("REDIRECT-OUT")
	fmt.Fprint(os.Stderr, "REDIRECT-ERR")
	os.Exit(19)
}

func p05RedirectRun(t *testing.T, tcName, lang, input string, cmd *exec.Cmd, accepted func(*p05RedirectCapture), readyText string) {
	t.Helper()
	env := p05Environment("SYT_P05_REDIRECT_BRIDGE=1", "SYT_P05_REDIRECT_INNER=", "SYT_P05_REDIRECT_CASE="+tcName, "SYT_P05_REDIRECT_LANGUAGE="+lang)
	if cmd != nil {
		raw, e := json.Marshal(p05RedirectCommand{cmd.Args, cmd.Env, cmd.Dir, strings.HasSuffix(tcName, "Yes")})
		if e != nil {
			t.Fatal(e)
		}
		env = append(env, "SYT_P05_REDIRECT_COMMAND="+string(raw))
	}
	o := options(t)
	o.Environment = env
	r, e := process.New(o)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	h, e := r.Start(ctx, process.Request{Command: nativeSelfCommand(t, "TestP05NativeConsent"), Terminal: &process.Terminal{Name: "xterm", Columns: 160, Rows: 40}})
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if h.Close().CleanupErr != nil {
			t.Error("redirect bridge cleanup failed")
		}
	}()
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	capture := &p05RedirectCapture{ready: make(chan struct{}), control: make(chan struct{}), needle: readyText}
	done := make(chan process.Result, 1)
	go func() {
		done <- h.RunStreams(reader, capture, io.Discard, func() { reader.Close(); writer.Close() }, func(process.Result) { reader.Close(); writer.Close() })
	}()
	if cmd != nil && strings.HasSuffix(tcName, "Yes") && runtime.GOOS == "darwin" {
		select {
		case <-capture.control:
		case <-ctx.Done():
			t.Fatal("independent cooked interrupt control absent")
		}
		if _, e = io.WriteString(writer, "\x03"); e != nil {
			t.Fatal(e)
		}
	}
	select {
	case <-capture.ready:
	case result := <-done:
		for _, marker := range p05RedirectFailurePattern.FindAllString(capture.String(), 1) {
			t.Log(marker)
		}
		t.Fatalf("redirect child ended before prompt has_exit=%t exit=%d stream_error=%t cleanup_error=%t", result.HasExit, result.Exit, result.Err != nil, result.CleanupErr != nil)
	case <-ctx.Done():
		t.Fatal("redirect independent terminal prompt absent")
	}
	if _, e = io.WriteString(writer, input); e != nil {
		t.Fatal(e)
	}
	if accepted != nil {
		accepted(capture)
		if _, e = io.WriteString(writer, "\x03"); e != nil {
			t.Fatal(e)
		}
	}
	select {
	case result := <-done:
		if result.Err != nil || result.CleanupErr != nil || !result.HasExit || result.Exit != 0 || !strings.Contains(capture.String(), "REDIRECT-PASS") {
			for _, line := range strings.Split(capture.String(), "\n") {
				if match := p05RedirectFailurePattern.FindString(line); match != "" {
					t.Log(match)
				}
				if i := strings.Index(line, "REDIRECT_MODE "); i >= 0 && len(line)-i < 120 {
					t.Log(line[i:])
				}
			}
			t.Fatalf("redirect actual child/cleanup failed has_exit=%t exit=%d stream_error=%t cleanup_error=%t marker=%t bridge_mode_failure=%t bridge_exact_failure=%t pending_transition=%t", result.HasExit, result.Exit, result.Err != nil, result.CleanupErr != nil, strings.Contains(capture.String(), "REDIRECT-PASS"), strings.Contains(capture.String(), "mode not restored"), strings.Contains(capture.String(), "exact result failed"), strings.Contains(capture.String(), "canonical_restore_equal=true"))
		}
	case <-ctx.Done():
		t.Fatal("redirect child did not join")
	}
	text := capture.String()
	if lang == "zh-CN" && readyText == "" && !strings.Contains(text, "允许远程协助") {
		t.Fatal("redirect Chinese prompt missing")
	}
	if tcName == "hidden" && strings.Contains(text, "synthetic-invitation") {
		t.Fatal("hidden invitation echoed")
	}
}

type p05RedirectCapture struct {
	consentReadyWriter
	needle      string
	ready       chan struct{}
	control     chan struct{}
	controlOnce sync.Once
}

func (w *p05RedirectCapture) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.b.Len()+len(p) > 65536 {
		return 0, fmt.Errorf("bounded terminal capture exceeded")
	}
	n, _ := w.b.Write(p)
	if strings.Contains(w.b.String(), "REDIRECT-CONTROL-READY") {
		w.controlOnce.Do(func() { close(w.control) })
	}
	// An empty needle waits for the consent selector's own prompt.
	if (w.needle == "" && consentPromptReady(w.b.String())) || (w.needle != "" && strings.Contains(w.b.String(), w.needle)) {
		w.once.Do(func() { close(w.ready) })
	}
	return n, nil
}

func p05RedirectTests(t *testing.T) {
	p05RedirectPortableModeNegatives(t)
	proof := p05RedirectProof{SchemaVersion: 1, OS: runtime.GOOS, Arch: runtime.GOARCH}
	binary, e := os.ReadFile(os.Args[0])
	if e != nil {
		t.Fatal(e)
	}
	proof.NativeSHA256 = p05Hash(binary)
	add := func(t *testing.T, name, decision string, terminal bool, fn func(*testing.T)) {
		asserted := false
		if t.Run(name, func(t *testing.T) { fn(t); asserted = true }) && asserted {
			proof.Facts = append(proof.Facts, p05RedirectFact{Name: p05RedirectFactName(t.Name() + "/" + name), Decision: decision, StreamsRedirected: true, TerminalAvailable: terminal, PipeUntouched: true, LocalOnly: true, ModesRestored: terminal, OwnedCleanup: true, ExactStreams: true, Run: true, Passed: true})
		}
	}
	t.Run("redirected-local-input", func(t *testing.T) {
		for _, tc := range p05RedirectCases() {
			tc := tc
			add(t, tc.name, tc.decision, true, func(t *testing.T) { p05RedirectRun(t, tc.name, tc.lang, tc.input, nil, nil, "") })
		}
	})
	add(t, "redirected-hidden-invitation", "hidden", true, func(t *testing.T) {
		p05RedirectRun(t, "hidden", "en", "synthetic-invitation\r", nil, nil, "REDIRECT-HIDDEN-READY")
	})
	add(t, "redirected-local-output", "output", true, func(t *testing.T) {
		p05RedirectRun(t, "output", "en", "", nil, nil, "REDIRECT-OUTPUT ASCII 中文 雪 Ω")
	})
	add(t, "absent-terminal-forged-pipe", "denied", false, func(t *testing.T) { p05RedirectAbsent(t) })
	t.Run("redirected-shipped-bootstrap", func(t *testing.T) {
		f := newP05Fixture(t)
		for _, shell := range p05Shells(t) {
			shell := shell
			t.Run(filepath.Base(shell), func(t *testing.T) {
				for _, tc := range p05RedirectCases()[:6] {
					tc := tc
					add(t, tc.name, tc.decision, true, func(t *testing.T) {
						args := []string{"host", "--lang", tc.lang}
						var accepted func(*p05RedirectCapture)
						var endpoint *helperclient.Endpoint
						if tc.decision == "yes" {
							args = append(f.tuiHostArgs(), "--lang", tc.lang)
							accepted = func(capture *p05RedirectCapture) {
								e := p05TerminalEndpoint(t, capture)
								endpoint = &e
								code, out, errout := f.runController(e, p05ExactCommand())
								if code != 19 || string(out) != "P05-OUT" || string(errout) != "P05-ERR" {
									t.Fatal("redirect Yes exact SSH failed")
								}
							}
						}
						p05RedirectRun(t, tc.name, tc.lang, tc.input, f.launcher("cached", f.cache, shell, args...), accepted, "")
						if endpoint != nil {
							f.p05Retired(t, *endpoint)
						}
						p05NoRuns(t, f.cache)
					})
				}
			})
		}
		f.serverProcess.join(t)
		if len(f.serverProcess.out.bytes()) != 0 || len(f.serverProcess.err.bytes()) != 0 {
			t.Fatal("redirect relay content output")
		}
		mod, exp, e := f.policy.PublicParameters()
		if e != nil {
			t.Fatal(e)
		}
		shells := []p05ShellProof{}
		for _, shell := range p05Shells(t) {
			shells = append(shells, p05ShellVersion(t, shell))
		}
		proof.Fixtures = append(proof.Fixtures, p05FixtureProof{BootstrapURL: f.bootstrapURL, Launcher: f.trustedLauncher, LauncherSHA256: p05Hash([]byte(f.trustedLauncher)), Shells: shells, SchemaVersion: 1, OS: runtime.GOOS, Arch: runtime.GOARCH, Publisher: f.policy.Publisher, Bindings: f.bindings, Cases: []string{}, Script: f.script, Manifest: f.manifest, Signature: f.signature, Template: f.template, Modulus: mod, Exponent: exp})
	})
	if !t.Failed() && os.Getenv("SYT_P05_FIXTURE_PROOF") != "" {
		proof.SourceModesSHA256 = p05RedirectSourceModes(t)
		checker := filepath.Join(os.Getenv("SYT_NATIVE_BIN_DIR"), "checktests")
		if runtime.GOOS == "windows" {
			checker += ".exe"
		}
		raw, e := os.ReadFile(checker)
		if e != nil {
			t.Fatal("bound checker absent")
		}
		proof.CheckerSHA256 = p05Hash(raw)
		raw, e = json.Marshal(proof)
		if e != nil || len(raw) > 200<<10 {
			t.Fatal("redirect proof bound")
		}
		p05Write(t, os.Getenv("SYT_P05_FIXTURE_PROOF")+".redirect", raw)
	}
}

type p05RedirectCase struct{ name, lang, input, decision string }

func p05RedirectCases() []p05RedirectCase {
	// Keys for the arrow-key selector: Enter submits the current choice
	// (initially YES); arrows, Tab and h/l toggle; typed words are ignored;
	// Esc, q, Ctrl-C and EOF refuse.
	out := []p05RedirectCase{{"en-default-Yes", "en", "\r", "yes"}, {"zh-CN-default-Yes", "zh-CN", "\r", "yes"}, {"en-No", "en", consentRight + "n\r", "no"}, {"zh-CN-No", "zh-CN", "\tno\r", "no"}, {"en-Yes", "en", consentRight + consentLeft + "\r", "yes"}, {"zh-CN-Yes", "zh-CN", "\t\t\r", "yes"}, {"EOF", "en", "\x04", "denied"}, {"cancel", "en", "\x03", "denied"}, {"escape", "en", "\x1b", "denied"}, {"input-bound", "en", "yyyyyyyyy yes q", "denied"}, {"pending-context-cancel", "en", "", "denied"}}
	if runtime.GOOS == "windows" {
		out = append(out, p05RedirectCase{"non-key-pending-context-cancel", "en", "", "denied"})
	}
	return out
}

func p05RedirectFactName(name string) string {
	for _, prefix := range []string{"/redirected-", "/absent-terminal-"} {
		if i := strings.Index(name, prefix); i >= 0 {
			return name[i+1:]
		}
	}
	return name
}
func p05RedirectAbsentCommand(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	cmd.Env = append(os.Environ(), "SYT_P05_REDIRECT_ABSENT=1", "SYT_P05_REDIRECT_BRIDGE=", "SYT_P05_REDIRECT_INNER=")
	cmd.Stdin = strings.NewReader("yes\n")
	out, errout := &p05RedirectBuffer{}, &p05RedirectBuffer{}
	cmd.Stdout = out
	cmd.Stderr = errout
	if code := p05Exit(cmd.Run()); code != 3 || string(out.bytes()) != "DENIED" || len(errout.bytes()) != 0 {
		t.Fatal("true absent terminal forged pipe exact refusal failed")
	}
}
func p05RedirectAbsentChild(t *testing.T) bool {
	if os.Getenv("SYT_P05_REDIRECT_ABSENT") != "1" {
		return false
	}
	p05RedirectDetach(t)
	original := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	for _, f := range original {
		if term.IsTerminal(int(f.Fd())) {
			t.Fatal("absent fixture standard stream is terminal")
		}
	}
	ctx := context.Background()
	grant, e := consent.Request(ctx, false, consent.PromptFor("en"))
	if e == nil || grant.Check() == nil || consent.WriteLocal(ctx, []byte("synthetic-local-secret")) == nil {
		t.Fatal("absent terminal granted authorization/output")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 64))
	if e != nil || string(raw) != "yes\n" {
		t.Fatal("forged pipe consumed")
	}
	for i, f := range original {
		if f != []*os.File{os.Stdin, os.Stdout, os.Stderr}[i] {
			t.Fatal("absent fixture replaced stream")
		}
		if _, e := f.Stat(); e != nil {
			t.Fatal("absent fixture closed stream")
		}
	}
	fmt.Print("DENIED")
	os.Exit(3)
	return true
}

type p05RedirectBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *p05RedirectBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.b.Len()+len(p) > 65536 {
		return 0, fmt.Errorf("redirected stream exceeded bound")
	}
	return b.b.Write(p)
}
func (b *p05RedirectBuffer) bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.b.Bytes()...)
}

func p05RedirectRestored(before, after *term.State, control bool) bool {
	if reflect.DeepEqual(before, after) {
		return true
	}
	if !control || before == nil || after == nil || runtime.GOOS != "darwin" {
		return false
	}
	a, b := nativeDarwinTermios(before), nativeDarwinTermios(after)
	for i := 0; i < a.NumField(); i++ {
		if a.Type().Field(i).Name == "Lflag" {
			if a.Field(i).Uint()&0x20000000 == 0 || b.Field(i).Uint() != a.Field(i).Uint()&^uint64(0x20000000) {
				return false
			}
		} else if !a.Field(i).Equal(b.Field(i)) {
			return false
		}
	}
	return true
}
func p05RedirectControl(t *testing.T, in, out *os.File, interrupts <-chan os.Signal) bool {
	t.Helper()
	before, e := term.GetState(int(in.Fd()))
	if e != nil || runtime.GOOS != "darwin" || nativeDarwinLflag(before)&0x20000000 == 0 {
		t.Fatal("independent cooked control baseline unavailable")
	}
	if _, e = io.WriteString(out, "REDIRECT-CONTROL-READY"); e != nil {
		t.Fatal("independent cooked control output failed")
	}
	select {
	case <-interrupts:
	case <-time.After(3 * time.Second):
		t.Fatal("independent cooked interrupt absent")
	}
	after, e := term.GetState(int(in.Fd()))
	if e != nil || !p05RedirectRestored(before, after, true) {
		t.Fatal("independent cooked interrupt transition differs")
	}
	p05RedirectNormalize(t, in)
	return true
}

func p05RedirectSourceModes(t *testing.T) string {
	t.Helper()
	root := p05Source(t)
	entries := []p05RedirectSourceMode{}
	e := filepath.WalkDir(root, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		relative, e := filepath.Rel(root, path)
		if e != nil {
			return e
		}
		if relative == "." {
			return nil
		}
		if d.IsDir() {
			if relative == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if relative == ".git" {
			return nil
		}
		i, e := os.Lstat(path)
		if e != nil || !i.Mode().IsRegular() || i.Size() > 16<<20 || len(entries) > 10000 {
			return fmt.Errorf("source mode bound invalid")
		}
		raw, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		entries = append(entries, p05RedirectSourceMode{filepath.ToSlash(relative), p05Hash(raw), i.Mode().Perm()&0111 != 0})
		return nil
	})
	if e != nil || len(entries) == 0 {
		t.Fatal("independent frozen source modes absent")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	if runtime.GOOS == "windows" {
		carrier := filepath.Join(filepath.Dir(root), "modes.json")
		raw := p05RedirectReadModes(t, carrier)
		portable, e := p05RedirectPortableModes(raw, entries)
		if e != nil {
			t.Fatal("portable authored source modes differ from actual frozen files")
		}
		entries = portable
	}
	raw, e := json.Marshal(entries)
	if e != nil {
		t.Fatal("source modes encoding failed")
	}
	return p05Hash(raw)
}

type p05RedirectSourceMode struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Executable bool   `json:"executable"`
}

func p05RedirectPortableModes(raw []byte, actual []p05RedirectSourceMode) ([]p05RedirectSourceMode, error) {
	bad := fmt.Errorf("portable source mode mapping invalid")
	if len(raw) > 1<<20 || checkresult.CheckJSON(raw) != nil {
		return nil, bad
	}
	var fields []map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(actual) || len(fields) == 0 {
		return nil, bad
	}
	for _, item := range fields {
		if len(item) != 3 {
			return nil, bad
		}
		for _, key := range []string{"path", "sha256", "executable"} {
			value, ok := item[key]
			if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return nil, bad
			}
		}
	}
	var portable []p05RedirectSourceMode
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&portable) != nil {
		return nil, bad
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, bad
	}
	for i, p := range portable {
		if p.Path != actual[i].Path || p.SHA256 != actual[i].SHA256 || p.Path == "" || strings.ContainsAny(p.Path, "\\:") || strings.HasPrefix(p.Path, "/") || filepath.ToSlash(filepath.Clean(p.Path)) != p.Path || p.Path == ".." || strings.HasPrefix(p.Path, "../") {
			return nil, bad
		}
		if i > 0 && portable[i-1].Path >= p.Path {
			return nil, bad
		}
	}
	return portable, nil
}

func p05RedirectPortableModeNegatives(t *testing.T) {
	t.Helper()
	actual := []p05RedirectSourceMode{{"a.go", strings.Repeat("a", 64), false}, {"b.sh", strings.Repeat("b", 64), false}}
	portable := append([]p05RedirectSourceMode(nil), actual...)
	portable[1].Executable = true
	raw, _ := json.Marshal(portable)
	decoded, e := p05RedirectPortableModes(raw, actual)
	if e != nil || !decoded[1].Executable {
		t.Fatal("valid portable mode source mapping rejected")
	}
	for _, kind := range []string{"missing", "duplicate", "path", "hash", "order", "null", "unknown", "duplicate-field", "symlink-path"} {
		changed := append([]p05RedirectSourceMode(nil), portable...)
		switch kind {
		case "missing":
			changed = changed[:1]
		case "duplicate":
			changed[1] = changed[0]
		case "path":
			changed[0].Path = "../a.go"
		case "hash":
			changed[0].SHA256 = strings.Repeat("c", 64)
		case "order":
			changed[0], changed[1] = changed[1], changed[0]
		case "symlink-path":
			changed[0].Path = "/a.go"
		}
		bad, _ := json.Marshal(changed)
		switch kind {
		case "null":
			bad = []byte(strings.Replace(string(bad), `"executable":false`, `"executable":null`, 1))
		case "unknown":
			bad = []byte(strings.Replace(string(bad), `"executable":false`, `"extra":false,"executable":false`, 1))
		case "duplicate-field":
			bad = []byte(strings.Replace(string(bad), `"executable":false`, `"executable":false,"executable":false`, 1))
		}
		if _, e := p05RedirectPortableModes(bad, actual); e == nil {
			t.Fatal("invalid portable mode mapping accepted")
		}
	}
}

var p05RedirectFailurePattern = regexp.MustCompile(`REDIRECT_FAILURE child=(input-state|output-state|warmup|decision|hidden|input-mode|output-mode|handles|stream|pipe|unavailable) before=([0-9]{1,5}) after=([0-9]{1,5})`)

func p05RedirectChildFailure(raw []byte) {
	label := "unavailable"
	for _, candidate := range []struct{ text, label string }{
		{"input state unavailable", "input-state"}, {"output state unavailable", "output-state"},
		{"owned handle warmup failed", "warmup"}, {"redirected decision/error mismatch", "decision"},
		{"hidden local invitation read failed", "hidden"}, {"input mode changed", "input-mode"},
		{"output mode changed", "output-mode"}, {"owned terminal handles leaked", "handles"},
		{"standard stream replaced", "stream"}, {"standard stream closed", "stream"},
		{"authorization consumed forged pipe", "pipe"},
	} {
		if bytes.Contains(raw, []byte(candidate.text)) {
			label = candidate.label
			break
		}
	}
	before, after := "0", "0"
	if label == "handles" {
		match := regexp.MustCompile(`owned terminal handles leaked before=([0-9]{1,5}) after=([0-9]{1,5})`).FindSubmatch(raw)
		if len(match) == 3 {
			before, after = string(match[1]), string(match[2])
		}
	}
	fmt.Printf("REDIRECT_FAILURE child=%s before=%s after=%s\r\n", label, before, after)
}
