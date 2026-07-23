// Command checktests executes and validates the authoritative phase contracts.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const contractPackage = "github.com/ZaneL1u/share-your-terminal/tests/contract"
const integrationPackage = "github.com/ZaneL1u/share-your-terminal/tests/integration"

var requiredP01 = []string{"TestP01ConfigPrecedence", "TestP01ConfigCommitBoundary", "TestP01BudgetCancellation", "TestP01ConsentRequired"}
var phases = map[string]map[string][]string{"P01": checkresult.Registry("P01"), "P02": checkresult.Registry("P02"), "P03": checkresult.Registry("P03"), "P04": checkresult.Registry("P04"), "P05": checkresult.Registry("P05"), "P06": checkresult.Registry("P06"), "P07": checkresult.Registry("P07")}

type event struct{ Action, Package, Test string }
type packageState struct {
	started, finished bool
	tests             map[string]string
}

// Result contains only stable case names and validated execution outcomes.
type Result = checkresult.Result

// validate retains the P01 test helper's contract while sharing the registry validator.
func validate(r io.Reader, required []string) error {
	_, e := validateRegistry(r, map[string][]string{contractPackage: required})
	return e
}
func validateRegistry(r io.Reader, required map[string][]string) (map[string][]string, error) {
	return checkresult.ValidateEvents(r, required)
}

func executeRegistry(ctx context.Context, command string, args []string, required map[string][]string) (map[string][]string, error) {
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stderr = os.Stderr
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	cases, checkErr := validateRegistry(pipe, required)
	_, drainErr := io.Copy(io.Discard, pipe)
	return cases, errors.Join(checkErr, drainErr, cmd.Wait())
}
func execute(ctx context.Context, command string, args []string, required []string) error {
	_, e := executeRegistry(ctx, command, args, map[string][]string{contractPackage: required})
	return e
}
func main() {
	phase := flag.String("phase", "", "required phase (P01 through P08)")
	p08Stage := flag.String("p08-stage", "", "closed P08 stage; omitted full P08 fails until all implementations exist")
	bootstrapBinary := flag.String("bootstrap-test-binary", "", "paired P05 prebuilt bootstrap test binary")
	nativeBinary := flag.String("native-test-binary", "", "paired P05 prebuilt native test binary")
	testBinary := flag.String("test-binary", "", "source-bound prebuilt integration test binary (P03/P04 native dispatcher only)")
	source := flag.String("source", ".", "current authored source for supplemental proof")
	evidence := flag.String("evidence-file", "", "absolute source-bound supplemental Windows proof")
	allowEquivalent := flag.Bool("allow-equivalent-source", false, "development proof consumption after immutable full-source equivalence")
	e2eBinary := flag.String("e2e-test-binary", "", "paired P06 prebuilt e2e test binary")
	p06Diag := flag.Bool("p06-pty-diagnostic-only", false, "one closed P06 PTY diagnostic; never phase acceptance")
	machine := flag.Bool("json", false, "emit machine-readable validated result")
	flag.Parse()
	if *phase == "P08" {
		if flag.NArg() != 0 || *testBinary != "" || *bootstrapBinary != "" || *nativeBinary != "" || *e2eBinary != "" || *evidence != "" || *allowEquivalent || *p06Diag {
			fmt.Fprintln(os.Stderr, "P08 invalid flags")
			os.Exit(2)
		}
		if err := executeP08(*p08Stage, *machine); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *p08Stage != "" {
		fmt.Fprintln(os.Stderr, "p08-stage requires P08")
		os.Exit(2)
	}
	if *phase == "P03-PS7" {
		if flag.NArg() != 0 || *testBinary != "" || *bootstrapBinary != "" || *nativeBinary != "" || *e2eBinary != "" {
			fmt.Fprintln(os.Stderr, "P03-PS7 invalid arguments")
			os.Exit(2)
		}
		consumption, err := consumePS7Evidence(*source, *evidence, *allowEquivalent, ps7ExpectedBinaries)
		if *machine {
			_ = json.NewEncoder(os.Stdout).Encode(struct {
				SchemaVersion int                        `json:"schema_version"`
				Phase         string                     `json:"phase"`
				Passed        bool                       `json:"passed"`
				Consumption   checkresult.PS7Consumption `json:"consumption"`
			}{1, *phase, err == nil, consumption})
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	required, ok := phases[*phase]
	if (*p06Diag && (*phase != "P06" || *e2eBinary == "" || *testBinary == "")) || *allowEquivalent || !ok || flag.NArg() != 0 || validateP06PrebuiltFlags(*phase, *testBinary, *e2eBinary, *bootstrapBinary, *nativeBinary) != nil {
		fmt.Fprintln(os.Stderr, "usage: checktests -phase P01|P02|P03|P04|P05|P06|P07 [-json]; native dispatcher may supply P03/P04 -test-binary PATH (execution only; dispatcher owns source attestation)")
		os.Exit(2)
	}
	packages, names := []string{}, []string{}
	for pkg, cases := range required {
		packages = append(packages, pkg)
		names = append(names, cases...)
	}
	sort.Strings(packages)
	sort.Strings(names)
	args := []string{"test", "-json", "-p=1", "-count=1", "-race", "-timeout=10m"}
	if *phase == "P04" {
		args = []string{"test", "-json", "-p=1", "-count=1", "-timeout=10m"}
	}
	args = append(args, packages...)
	args = append(args, "-run", "^("+strings.Join(names, "|")+")$")
	ctx, cancel := context.WithTimeout(context.Background(), 11*time.Minute)
	defer cancel()
	if *testBinary != "" && *phase != "P06" {
		args = []string{"tool", "test2json", "-t", "-p", integrationPackage, *testBinary, "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=^(" + strings.Join(names, "|") + ")$"}
	}
	var cases map[string][]string
	var e error
	if *phase == "P07" {
		cases, e = executeP07Registry(ctx)
	} else if *p06Diag {
		ctx = context.WithValue(ctx, p06DiagnosticObservationKey{}, true)
		args := []string{"tool", "test2json", "-t", "-p", checkresult.E2EPackage, *e2eBinary, "-test.v=test2json", "-test.count=1", "-test.timeout=2m", "-test.run=^TestP06TerminalProfiles$/C-system-OpenSSH-hostile-PTY-capture$"}
		cases, e = executeP06Registry(ctx, "go", args, map[string][]string{checkresult.E2EPackage: {"TestP06TerminalProfiles"}})
		if e == nil {
			e = errors.New("P06 PTY diagnostic completed; never phase acceptance")
		}
	} else if *phase == "P06" && *testBinary != "" {
		cases, e = executeP06Pair(ctx, *testBinary, *e2eBinary)
	} else if *bootstrapBinary != "" {
		cases, e = executeP05Pair(ctx, *bootstrapBinary, *nativeBinary)
	} else if *phase == "P05" {
		cases, e = executeP05Registry(ctx, "go", args, required, "unavailable")
	} else {
		cases, e = executeRegistry(ctx, "go", args, required)
	}
	if *machine {
		var failure *checkresult.FixtureFailure
		errors.As(e, &failure)
		_ = json.NewEncoder(os.Stdout).Encode(struct {
			Result
			FixtureFailure *checkresult.FixtureFailure `json:"fixture_failure,omitempty"`
		}{Result{SchemaVersion: 1, Phase: *phase, Passed: e == nil, Cases: cases}, failure})
	}
	if e != nil {
		if *phase == "P05" {
			failure := checkresult.P05Unavailable()
			var detail *p05ExecutionFailure
			if errors.As(e, &detail) {
				failure = detail.diagnostic
			}
			fmt.Fprintln(os.Stdout, checkresult.EncodeP05Failure(failure))
		}
		fmt.Fprintln(os.Stderr, *phase, "contract gate failed:", e)
		os.Exit(1)
	}
	if !*machine {
		fmt.Println(*phase + ": all required contracts and observed subcases executed and passed.")
	}
}

func checkPS7Evidence(root, path string) error {
	_, err := consumePS7Evidence(root, path, false, ps7ExpectedBinaries)
	return err
}

func consumePS7Evidence(root, path string, allowEquivalent bool, build func(string) ([]checkresult.PS7File, error)) (consumption checkresult.PS7Consumption, err error) {
	sourceRoot, e := filepath.Abs(root)
	if e != nil {
		return consumption, errors.New("P03-PS7 source unavailable")
	}
	previous, e := os.Getwd()
	if e != nil || os.Chdir(sourceRoot) != nil {
		return consumption, errors.New("P03-PS7 source unavailable")
	}
	defer func() { err = errors.Join(err, os.Chdir(previous)) }()
	root = sourceRoot
	if !filepath.IsAbs(path) {
		return consumption, errors.New("P03-PS7 requires absolute current evidence file")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return consumption, errors.New("P03-PS7 required Windows proof missing")
	}
	proof, e := checkresult.DecodePS7Proof(raw)
	if e != nil {
		return consumption, e
	}
	source, e := checkresult.PS7Freeze(root)
	if e != nil {
		return consumption, e
	}
	consumption, e = checkresult.ValidatePS7Consumption(root, proof, source, allowEquivalent)
	if e != nil {
		return consumption, e
	}
	binaries, e := build(root)
	if e != nil {
		return consumption, e
	}
	if e = checkresult.ComparePS7Binaries(proof.PublicBinaries, binaries); e != nil {
		return consumption, e
	}
	after, e := checkresult.PS7Freeze(root)
	if e != nil || checkresult.PS7SourceDigest(after) != checkresult.PS7SourceDigest(source) {
		return consumption, errors.New("P03-PS7 source changed during proof verification")
	}
	if _, e = checkresult.ValidatePS7Consumption(root, proof, after, allowEquivalent); e != nil {
		return consumption, e
	}
	unchanged, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(raw, unchanged) {
		return consumption, errors.New("P03-PS7 proof changed during verification")
	}
	return consumption, nil
}

// Rebuild the exact portable public Windows assets from the current authored
// source. A syntactically valid but unrelated binary digest is never accepted.
func ps7ExpectedBinaries(root string) (binaries []checkresult.PS7File, err error) {
	dir, e := os.MkdirTemp("", "syt-ps7-proof-")
	if e != nil {
		return nil, e
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	fixed := map[string]string{"GOOS": "windows", "GOARCH": "amd64", "CGO_ENABLED": "0", "GOTOOLCHAIN": toolchain.Name(), "GOFLAGS": "-mod=readonly -buildvcs=false", "GOWORK": "off", "GOENV": "off", "GOEXPERIMENT": ""}
	env := []string{}
	for _, v := range os.Environ() {
		k, _, _ := strings.Cut(v, "=")
		if _, ok := fixed[strings.ToUpper(k)]; !ok {
			env = append(env, v)
		}
	}
	for k, v := range fixed {
		env = append(env, k+"="+v)
	}
	out := []checkresult.PS7File{}
	for _, name := range []string{"syt", "syt-server"} {
		path := filepath.Join(dir, name+".exe")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-o", path, "./cmd/"+name)
		cmd.Dir = root
		cmd.Env = env
		stop, wait, startErr := controller.StartOpenSSH(cmd)
		if startErr != nil {
			cancel()
			return nil, errors.New("P03-PS7 exact public-binary build did not start")
		}
		err := errors.Join(wait(), stop())
		cancel()
		if err != nil {
			return nil, errors.New("P03-PS7 exact public-binary rebuild failed")
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return nil, e
		}
		out = append(out, checkresult.PS7File{Path: name, SHA256: checkresult.PS7Digest(b)})
	}
	return out, nil
}

// A prebuilt phase never accepts a missing half, an ambiguous integration flag,
// a relative executable or a path that aliases the other package's binary.
func validatePrebuiltFlags(phase, integration, bootstrap, native string) error {
	if integration != "" && phase != "P03" && phase != "P04" {
		return errors.New("integration binary requires P03/P04")
	}
	if bootstrap == "" && native == "" {
		return nil
	}
	if phase != "P05" || integration != "" || bootstrap == "" || native == "" || bootstrap == native {
		return errors.New("P05 requires an unambiguous binary pair")
	}
	for _, path := range []string{bootstrap, native} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return errors.New("prebuilt binary path invalid")
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("prebuilt binary unavailable")
		}
	}
	a, _ := os.Stat(bootstrap)
	b, _ := os.Stat(native)
	if os.SameFile(a, b) {
		return errors.New("prebuilt binaries alias")
	}
	return nil
}
func executeP05Pair(ctx context.Context, bootstrap, native string) (map[string][]string, error) {
	out := map[string][]string{}
	required := checkresult.Registry("P05")
	for _, spec := range []struct{ pkg, path string }{{checkresult.BootstrapPackage, bootstrap}, {checkresult.NativePackage, native}} {
		names := append([]string(nil), required[spec.pkg]...)
		sort.Strings(names)
		args := []string{"tool", "test2json", "-t", "-p", spec.pkg, spec.path, "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=^(" + strings.Join(names, "|") + ")$"}
		label := "bootstrap"
		if spec.pkg == checkresult.NativePackage {
			label = "native"
		}
		cases, err := executeP05Registry(ctx, "go", args, map[string][]string{spec.pkg: required[spec.pkg]}, label)
		if err != nil {
			return out, err
		}
		out[spec.pkg] = cases[spec.pkg]
	}
	return out, checkresult.Validate(Result{SchemaVersion: 1, Phase: "P05", Passed: true, Cases: out}, "P05")
}

// P05 alone carries a closed diagnostic from the same authoritative validator.
// The retained wrapper contains no raw output or original error text.
type p05ExecutionFailure struct{ diagnostic checkresult.P05Failure }

func (e *p05ExecutionFailure) Error() string { return "P05 execution failed" }
func p05Diagnostic(pkg, category string) checkresult.P05Failure {
	d := checkresult.P05Unavailable()
	d.Package = pkg
	d.Category = category
	return d
}
func p05ValidationFailure(pkg string, err error) checkresult.P05Failure {
	if err == nil {
		return checkresult.P05Unavailable()
	}
	d := p05Diagnostic(pkg, "event-invalid")
	text := err.Error()
	for _, action := range []struct{ suffix, category string }{{" (fail)", "test-failed"}, {" (skip)", "test-skipped"}} {
		if strings.HasPrefix(text, "unsuccessful test action: ") && strings.HasSuffix(text, action.suffix) {
			name := strings.TrimSuffix(strings.TrimPrefix(text, "unsuccessful test action: "), action.suffix)
			root, _, _ := strings.Cut(name, "/")
			for label, packageName := range map[string]string{"bootstrap": checkresult.BootstrapPackage, "native": checkresult.NativePackage} {
				if pkg != "unavailable" && pkg != label {
					continue
				}
				for _, known := range checkresult.Registry("P05")[packageName] {
					if root == known {
						d = p05Diagnostic(label, action.category)
						d.RootAvailable = true
						d.Root = root
						if checkresult.P05FailureCase(label, name) {
							d.CaseAvailable = true
							d.Case = name
						}
						return d
					}
				}
			}
			return d
		}
	}
	switch text {
	case "incomplete test JSON", "incomplete test execution", "missing required case", "incomplete case":
		d.Category = "event-incomplete"
	}
	return d
}
func executeP05Registry(ctx context.Context, command string, args []string, required map[string][]string, pkg string) (map[string][]string, error) {
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stderr = os.Stderr
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return nil, &p05ExecutionFailure{p05Diagnostic(pkg, "execution-start-failed")}
	}
	if e = cmd.Start(); e != nil {
		return nil, &p05ExecutionFailure{p05Diagnostic(pkg, "execution-start-failed")}
	}
	observer := newP05EventObserver(pipe)
	cases, checkErr := validateRegistry(observer, required)
	_, drainErr := io.Copy(io.Discard, pipe)
	waitErr := cmd.Wait()
	if checkErr == nil && drainErr == nil && waitErr == nil {
		return cases, nil
	}
	d := p05ValidationFailure(pkg, checkErr)
	observer.attach(&d)
	if ctx.Err() == context.DeadlineExceeded {
		d = p05Diagnostic(pkg, "execution-timeout")
	} else if ctx.Err() == context.Canceled {
		d = p05Diagnostic(pkg, "execution-cancelled")
	} else if checkErr == nil {
		d = p05Diagnostic(pkg, "execution-failed")
	}
	return nil, &p05ExecutionFailure{d}
}

// The observer delivers one event line per Read. The authoritative scanner
// cannot expose an unread suffix to observation attachment after its first fail.
// It retains only one parsed scalar marker, never output or original JSON.
type p05EventObserver struct {
	concurrent        *checkresult.P05Concurrent
	concurrentCase    string
	concurrentCount   int
	concurrentInvalid bool
	scanner           *bufio.Scanner
	pending           []byte
	observation       *checkresult.P05NoTTY
	caseName          string
	count             int
	invalid           bool
	lifecycle         *checkresult.P05Lifecycle
	lifecycleCase     string
	lifecycleCount    int
	lifecycleInvalid  bool
	terminal          *checkresult.P05Terminal
	terminalCase      string
	terminalCount     int
	terminalInvalid   bool
}

func newP05EventObserver(r io.Reader) *p05EventObserver {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	return &p05EventObserver{scanner: scanner}
}
func (o *p05EventObserver) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(o.pending) == 0 {
		if !o.scanner.Scan() {
			if e := o.scanner.Err(); e != nil {
				return 0, e
			}
			return 0, io.EOF
		}
		line := o.scanner.Bytes()
		var e struct{ Action, Package, Test, Output string }
		if json.Unmarshal(line, &e) == nil && strings.Contains(e.Output, "P05_NO_TTY") {
			o.count++
			v := checkresult.ParseP05NoTTYOutput(e.Package, e.Test, e.Output)
			if e.Action != "output" || v == nil || o.count != 1 {
				o.invalid = true
				o.observation = nil
			} else if !o.invalid {
				o.observation = v
				o.caseName = e.Test
			}
		}
		if strings.Contains(e.Output, "P05_LIFECYCLE") {
			o.lifecycleCount++
			v := checkresult.ParseP05LifecycleOutput(e.Package, e.Test, e.Output)
			if e.Action != "output" || v == nil || o.lifecycleCount != 1 {
				o.lifecycleInvalid = true
				o.lifecycle = nil
			} else if !o.lifecycleInvalid {
				o.lifecycle = v
				o.lifecycleCase = e.Test
			}
		}
		if strings.Contains(e.Output, "P05_TERMINAL") {
			o.terminalCount++
			v := checkresult.ParseP05TerminalOutput(e.Package, e.Test, e.Output)
			if e.Action != "output" || v == nil || o.terminalCount != 1 {
				o.terminalInvalid = true
				o.terminal = nil
			} else if !o.terminalInvalid {
				o.terminal = v
				o.terminalCase = e.Test
			}
		}
		if strings.Contains(e.Output, "P05_CONCURRENT") {
			o.concurrentCount++
			v := checkresult.ParseP05ConcurrentOutput(e.Package, e.Test, e.Output)
			if e.Action != "output" || v == nil || o.concurrentCount != 1 {
				o.concurrentInvalid = true
				o.concurrent = nil
			} else if !o.concurrentInvalid {
				o.concurrent = v
				o.concurrentCase = e.Test
			}
		}
		o.pending = append(append([]byte(nil), line...), '\n')
	}
	n := copy(p, o.pending)
	o.pending = o.pending[n:]
	return n, nil
}
func (o *p05EventObserver) attach(d *checkresult.P05Failure) {
	if !o.concurrentInvalid && o.concurrentCount == 1 && o.concurrent != nil && d.Category == "test-failed" && d.Package == "native" && d.CaseAvailable && d.Case == o.concurrentCase {
		d.Concurrent = o.concurrent
	}
	if !o.terminalInvalid && o.terminalCount == 1 && o.terminal != nil && d.Category == "test-failed" && d.Package == "native" && d.CaseAvailable && d.Case == o.terminalCase {
		d.Terminal = o.terminal
	}

	if !o.lifecycleInvalid && o.lifecycleCount == 1 && o.lifecycle != nil && d.Category == "test-failed" && d.Package == "native" && d.CaseAvailable && d.Case == o.lifecycleCase {
		d.Lifecycle = o.lifecycle
	}

	if !o.invalid && o.count == 1 && o.observation != nil && d.Category == "test-failed" && d.Package == "native" && d.CaseAvailable && d.Case == o.caseName {
		d.NoTTY = o.observation
	}
}

// P06 requires both authoritative packages; one prebuilt executable cannot stand
// in for the two package registries or masquerade as the native supplemental suite.
func validateP06PrebuiltFlags(phase, integration, e2e, bootstrap, native string) error {
	if phase != "P06" {
		if e2e != "" {
			return errors.New("e2e binary requires P06")
		}
		return validatePrebuiltFlags(phase, integration, bootstrap, native)
	}
	if bootstrap != "" || native != "" {
		return errors.New("P06 does not accept bootstrap/native pair")
	}
	if integration == "" && e2e == "" {
		return nil
	}
	if integration == "" || e2e == "" || integration == e2e {
		return errors.New("P06 requires paired integration/e2e binaries")
	}
	infos := []os.FileInfo{}
	for _, p := range []string{integration, e2e} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return errors.New("prebuilt binary path invalid")
		}
		info, e := os.Lstat(p)
		if e != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("prebuilt binary unavailable")
		}
		infos = append(infos, info)
	}
	if os.SameFile(infos[0], infos[1]) {
		return errors.New("prebuilt binaries alias")
	}
	return nil
}
func executeP06Pair(ctx context.Context, integration, e2e string) (map[string][]string, error) {
	out := map[string][]string{}
	registry := checkresult.Registry("P06")
	for _, spec := range []struct{ pkg, path string }{{checkresult.IntegrationPackage, integration}, {checkresult.E2EPackage, e2e}} {
		names := append([]string(nil), registry[spec.pkg]...)
		sort.Strings(names)
		args := []string{"tool", "test2json", "-t", "-p", spec.pkg, spec.path, "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=^(" + strings.Join(names, "|") + ")$"}
		cases, e := executeP06Registry(ctx, "go", args, map[string][]string{spec.pkg: registry[spec.pkg]})
		if e != nil {
			return out, e
		}
		out[spec.pkg] = cases[spec.pkg]
	}
	return out, checkresult.Validate(Result{SchemaVersion: 1, Phase: "P06", Passed: true, Cases: out}, "P06")
}

// p06ObservationReader binds a single closed observation to its actual Go case.
type p06DiagnosticObservationKey struct{}
type p06ObservationReader struct {
	diagnostic                       bool
	traceBytes                       int
	stack                            bool
	trace                            func(string)
	scanner                          *bufio.Scanner
	pending                          []byte
	record, caseName                 string
	invalid                          bool
	failed                           bool
	ran                              bool
	stopRan, stopFailed, stopInvalid bool
	stopRecord                       string
}

func (o *p06ObservationReader) Read(p []byte) (int, error) {
	for len(o.pending) == 0 {
		if !o.scanner.Scan() {
			return 0, io.EOF
		}
		line := append([]byte(nil), o.scanner.Bytes()...)
		var e struct{ Action, Package, Test, Output string }
		if o.diagnostic && json.Unmarshal(line, &e) == nil && e.Package == checkresult.E2EPackage && e.Action == "output" {
			o.observeTrace(e.Output)
		}
		if json.Unmarshal(line, &e) == nil && e.Package == checkresult.E2EPackage && e.Test == "TestP06TerminalProfiles/C-system-OpenSSH-hostile-PTY-capture" {
			if e.Action == "run" {
				if o.ran {
					o.invalid = true
				}
				o.ran = true
			}
			if e.Action == "output" && strings.Contains(e.Output, "P06_PTY_OBSERVATION") {
				if !o.ran || o.failed {
					o.invalid = true
				}
				value := checkresult.P06PTYObservation(e.Output)
				if value == "" || o.record != "" {
					o.invalid = true
				} else {
					o.record = value
					o.caseName = e.Test
				}
			}
			if e.Action == "fail" {
				if !o.ran || o.failed {
					o.invalid = true
				}
				o.failed = true
			}
		}

		if e.Package == checkresult.E2EPackage && e.Test == "TestP06StopUnderLoad/compiled-host-real-console-stop-with-output-backpressure" {
			switch e.Action {
			case "run":
				if o.stopRan {
					o.stopInvalid = true
				}
				o.stopRan = true
			case "output":
				if value := checkresult.P06StopFailure(e.Output); value != "" {
					if !o.stopRan || o.stopFailed || o.stopRecord != "" {
						o.stopInvalid = true
					}
					o.stopRecord = value
				}
			case "fail":
				if !o.stopRan || o.stopFailed {
					o.stopInvalid = true
				}
				o.stopFailed = true
			}
		}
		o.pending = append(line, '\n')
	}
	n := copy(p, o.pending)
	o.pending = o.pending[n:]
	return n, nil
}
func executeP06Registry(ctx context.Context, command string, args []string, required map[string][]string) (map[string][]string, error) {
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stderr = os.Stderr
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	scanner := bufio.NewScanner(pipe)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	var trace []string
	observer := &p06ObservationReader{scanner: scanner, diagnostic: true, trace: func(line string) { trace = append(trace, line) }}
	cases, checkErr := validateRegistry(observer, required)
	_, drainErr := io.Copy(io.Discard, observer)
	waitErr := cmd.Wait()
	if checkErr != nil && observer.failed && !observer.invalid && observer.record != "" {
		checkErr = fmt.Errorf("%w; P06_BOUND case=%s %s", checkErr, observer.caseName, observer.record)
	}
	if checkErr != nil && observer.stopRan && observer.stopFailed && !observer.stopInvalid && observer.stopRecord != "" {
		checkErr = fmt.Errorf("%w; P06_STOP_BOUND case=TestP06StopUnderLoad/compiled-host-real-console-stop-with-output-backpressure %s", checkErr, observer.stopRecord)
	}
	if ctx.Value(p06DiagnosticObservationKey{}) == true && checkErr == nil && !observer.invalid && observer.record != "" {
		checkErr = fmt.Errorf("P06 diagnostic C completed; P06_BOUND case=%s %s", observer.caseName, observer.record)
	}
	err := errors.Join(checkErr, drainErr, scanner.Err(), waitErr)
	if err != nil {
		for _, line := range trace {
			fmt.Fprintln(os.Stderr, "P06_TEST_TRACE "+line)
		}
	}
	return cases, err
}

// observeTrace retains bounded synthetic test-driver diagnostics in memory.
// Only a failed driver emits them, without function arguments, addresses, paths,
// session data or arbitrary program output. Successful gate JSON is unchanged.
func (o *p06ObservationReader) observeTrace(raw string) {
	line := strings.TrimSpace(raw)
	record := ""
	if strings.HasPrefix(line, "panic: test timed out after ") {
		o.stack = true
		record = "timeout"
	}
	for _, stage := range []string{"fixture-start", "fixture-ready", "ssh-start", "ssh-streams", "ssh-returned", "stop-start", "stop-returned"} {
		if strings.HasSuffix(line, "P06_C_STAGE "+stage) {
			record = "stage=" + stage
		}
	}
	if o.stack {
		if regexp.MustCompile(`^goroutine [0-9]+ \[[A-Za-z0-9 ,;:-]+\]:$`).MatchString(line) {
			record = line
		}
		if i := strings.LastIndex(line, "("); i > 0 && strings.HasSuffix(line, ")") {
			name := line[:i]
			if regexp.MustCompile(`^[A-Za-z0-9_./*()\[\]-]+$`).MatchString(name) && !strings.Contains(name, "..") {
				record = "frame=" + name
			}
		}
	}
	// A source basename and line locate a fixture assertion without preserving
	// its potentially sensitive formatted message or absolute temporary path.
	if match := regexp.MustCompile(`(?:^|[/\\])([A-Za-z0-9_]+\.go:[0-9]+)(?:[: ]|$)`).FindStringSubmatch(line); len(match) > 1 && !strings.Contains(line, "P06_C_STAGE") {
		record = "source=" + match[1]
	}
	if record != "" && len(record) <= 300 && o.traceBytes+len(record) <= 16384 {
		o.traceBytes += len(record)
		if o.trace != nil {
			o.trace(record)
		}
	}
}
