package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

// The broad P02/P03/P04 supplemental suite runs as three managed groups: every
// non-root package with its original per-package limit, then the complement of
// the integration package and its isolated large-transfer root concurrently
// from ONE compiled binary under ONE shared whole-package budget.
const (
	integrationSuiteSourceFile    = "tests/integration/nativep02/integration_suites.go"
	integrationSuiteSchema        = 1
	integrationSuiteBudget        = 600 * time.Second
	integrationSuiteStopJoin      = 5 * time.Second
	integrationSuiteIsolated      = "TestP04SFTPTransfer"
	integrationSuiteBinaryName    = "integration-suite"
	integrationSuitePattern       = "./tests/integration/..."
	integrationSuiteRelative      = "tests/integration"
	integrationSuiteDirectory     = "<frozen-source>/tests/integration"
	integrationSuiteTimeoutArg    = "-test.timeout=<shared-integration-remaining>"
	integrationSuiteEvidenceLimit = 128 << 10
	integrationSuiteNameLimit     = 256
	integrationSuiteRootLimit     = 1024
	integrationSuiteNotPassLimit  = 256
)

const (
	suiteGroupPackages   = "packages"
	suiteGroupComplement = "integration-complement"
	suiteGroupIsolated   = "integration-isolated"
)

var errIntegrationSuite = errors.New("native integration suite failed")
var suiteRootName = regexp.MustCompile(`^(Test|Fuzz|Example)[A-Za-z0-9_]*$`)
var suiteListName = regexp.MustCompile(`^(Test|Benchmark|Fuzz|Example)[A-Za-z0-9_]*$`)
var suitePackageName = regexp.MustCompile(`^[A-Za-z0-9_.~/-]+$`)

// integrationSuiteGroup is closed, bounded evidence for one actual managed
// child. Offsets are relative to the shared integration budget start.
type integrationSuiteGroup struct {
	Name               string   `json:"name"`
	Selector           string   `json:"selector,omitempty"`
	Roots              []string `json:"roots,omitempty"`
	NotPass            []string `json:"not_pass,omitempty"`
	CommandSHA256      string   `json:"command_sha256"`
	EnvironmentSHA256  string   `json:"environment_sha256"`
	DirectorySHA256    string   `json:"directory_sha256"`
	TimeoutNanoseconds int64    `json:"timeout_ns"`
	StartNanoseconds   int64    `json:"start_ns"`
	EndNanoseconds     int64    `json:"end_ns"`
	Exit               int      `json:"exit"`
	Reaped             bool     `json:"reaped"`
}

// integrationSuiteEvidence is version 1 of the closed orchestration record.
type integrationSuiteEvidence struct {
	SchemaVersion       int                     `json:"schema_version"`
	Phase               string                  `json:"phase"`
	Commit              string                  `json:"commit"`
	Dirty               bool                    `json:"dirty_source"`
	SourceSHA256        string                  `json:"source_manifest_sha256"`
	ScriptSHA256        string                  `json:"script_sha256,omitempty"`
	ProfileSHA256       string                  `json:"profile_sha256,omitempty"`
	ToolchainSHA256     string                  `json:"toolchain_sha256,omitempty"`
	OS                  string                  `json:"os"`
	Arch                string                  `json:"arch"`
	Go                  string                  `json:"go"`
	Privilege           string                  `json:"privilege,omitempty"`
	PS7SHA256           string                  `json:"ps7_sha256,omitempty"`
	PackageListSHA256   string                  `json:"package_list_sha256"`
	NestedPackages      []string                `json:"nested_packages"`
	BinarySHA256        string                  `json:"binary_sha256"`
	InventorySHA256     string                  `json:"inventory_sha256"`
	Inventory           []string                `json:"inventory"`
	BudgetNanoseconds   int64                   `json:"budget_ns"`
	DeadlineNanoseconds int64                   `json:"deadline_ns"`
	OutputBytes         int                     `json:"output_bytes"`
	Groups              []integrationSuiteGroup `json:"groups"`
}

func integrationSuiteSource(m manifest) bool {
	for _, f := range m.Files {
		if f.Path == integrationSuiteSourceFile {
			return true
		}
	}
	return false
}
func integrationSuitePhase(phase string) bool {
	return phase == "P02" || phase == "P03" || phase == "P04"
}

// integrationSuitePackageArgs is the original broad argv with the integration
// tree pattern replaced by the Go-listed nested packages; the root integration
// package runs from its own compiled binary instead.
func integrationSuitePackageArgs(base []string, nested []string) []string {
	out := []string{}
	for _, arg := range base {
		if arg == integrationSuitePattern {
			out = append(out, nested...)
			continue
		}
		out = append(out, arg)
	}
	return out
}

func suiteTest2JSONArgs(pkg, binary, timeout, selector string) []string {
	return []string{"tool", "test2json", "-t", "-p", pkg, binary, "-test.v=test2json", "-test.count=1", "-test.paniconexit0", timeout, "-test.run=" + selector}
}

// integrationSuiteCommands are the actual OS commands recorded in order.
func integrationSuiteCommands(phase string, e *integrationSuiteEvidence) ([]commandRecord, error) {
	if e == nil || len(e.Groups) != 3 {
		return nil, errEvidence
	}
	binary := "<private-binaries>/" + integrationSuiteBinaryName + ".test"
	return []commandRecord{
		{[]string{"go", "list", integrationSuitePattern}, "<frozen-source>", true},
		{append([]string{"go"}, integrationSuitePackageArgs(nativeTestArgsPhase(phase), e.NestedPackages)...), "<frozen-source>", true},
		{[]string{"go", "test", "-c", "-race", "-o", binary, "./" + integrationSuiteRelative}, "<frozen-source>", true},
		{[]string{binary, "-test.list=.*"}, integrationSuiteDirectory, true},
		{append([]string{"go"}, suiteTest2JSONArgs(checkresult.IntegrationPackage, binary, integrationSuiteTimeoutArg, e.Groups[1].Selector)...), integrationSuiteDirectory, true},
		{append([]string{"go"}, suiteTest2JSONArgs(checkresult.IntegrationPackage, binary, integrationSuiteTimeoutArg, e.Groups[2].Selector)...), integrationSuiteDirectory, true},
	}, nil
}

// suiteSelector matches exactly the named roots and nothing else.
func suiteSelector(roots []string) string {
	quoted := make([]string, len(roots))
	for i, root := range roots {
		quoted[i] = regexp.QuoteMeta(root)
	}
	return "^(" + strings.Join(quoted, "|") + ")$"
}

// suiteChildEnvironment binds PWD to the actual child working directory and,
// only when a validated PS7 is declared, prepends its directory to PATH inside
// this child environment. The parent's and host's PATH never change.
func suiteChildEnvironment(env []string, dir, ps7 string) []string {
	out := []string{}
	path, pathKey := "", "PATH"
	for _, entry := range env {
		key, value, _ := strings.Cut(entry, "=")
		if strings.EqualFold(key, "PWD") {
			continue
		}
		if ps7 != "" && strings.EqualFold(key, "PATH") {
			path, pathKey = value, key
			continue
		}
		out = append(out, entry)
	}
	if ps7 != "" {
		bound := filepath.Dir(ps7)
		if path != "" {
			bound += string(os.PathListSeparator) + path
		}
		out = append(out, pathKey+"="+bound)
	}
	return append(out, "PWD="+dir)
}

const suitePS7ExecutableKey = "SYT_SUPPLEMENTAL_PS7_EXECUTABLE"
const suitePS7SHA256Key = "SYT_SUPPLEMENTAL_PS7_SHA256"

// suitePS7Environment scopes the validated binding to this dispatcher process;
// environment() never forwards SYT_ variables to children.
func suitePS7Environment(path, hash string) (func(), error) {
	keys := []string{suitePS7ExecutableKey, suitePS7SHA256Key}
	values := []string{path, hash}
	old := make([]string, 2)
	present := make([]bool, 2)
	for i, key := range keys {
		old[i], present[i] = os.LookupEnv(key)
	}
	restore := func() {
		for i, key := range keys {
			if present[i] {
				os.Setenv(key, old[i])
			} else {
				os.Unsetenv(key)
			}
		}
	}
	for i, key := range keys {
		if os.Setenv(key, values[i]) != nil {
			restore()
			return nil, errEvidence
		}
	}
	return restore, nil
}

// boundSuitePS7 reuses the profile-validated PS7 binding passed by remote.ps1.
// It is present only when the dispatcher was explicitly given the pinned PS7
// for this phase, and the executable digest is re-verified at bind time.
func boundSuitePS7() (string, string, error) {
	path, hash := os.Getenv(suitePS7ExecutableKey), os.Getenv(suitePS7SHA256Key)
	if path == "" && hash == "" {
		return "", "", nil
	}
	if runtime.GOOS != "windows" || !windowsExecutable(path) || !strings.HasSuffix(strings.ToLower(path), `\pwsh.exe`) || !hashValue(hash) {
		return "", "", errEvidence
	}
	if e := verifySuitePS7(path, hash); e != nil {
		return "", "", e
	}
	return path, hash, nil
}
func verifySuitePS7(path, hash string) error {
	if path == "" {
		return nil
	}
	b, e := readP05BoundedFile(path, 512<<20)
	if e != nil || digest(b) != hash || !noReparse(path) {
		return errEvidence
	}
	return nil
}

// suiteOutput is one aggregate bound shared by every supplemental child.
type suiteOutput struct {
	mu       sync.Mutex
	used     int
	limit    int
	overflow bool
	cancel   context.CancelFunc
}
type suiteStream struct {
	shared *suiteOutput
	b      bytes.Buffer
}

func (s *suiteStream) Write(p []byte) (int, error) {
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	if s.shared.overflow || len(p) > s.shared.limit-s.shared.used {
		s.shared.overflow = true
		s.shared.cancel()
		return 0, errors.New("supplemental output bound exceeded")
	}
	s.shared.used += len(p)
	return s.b.Write(p)
}
func (s *suiteStream) bytes() []byte {
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	return append([]byte(nil), s.b.Bytes()...)
}

type suiteStarter func(*exec.Cmd) (func() error, func() error, error)

// suiteChild is one actual managed process. Start, wait and stop failures are
// retained separately; Reaped is set only after wait and stop both returned.
type suiteChild struct {
	name, dir         string
	argv, env         []string
	stdout, stderr    *suiteStream
	exit              int
	startErr, waitErr error
	stopErr           error
	started, ended    time.Duration
	reaped, rejected  bool
}

func runSuiteChild(ctx context.Context, start time.Time, starter suiteStarter, c *suiteChild) {
	c.exit = -1
	cmd := exec.CommandContext(ctx, c.argv[0], c.argv[1:]...)
	cmd.Dir = c.dir
	cmd.Env = c.env
	cmd.Stdout = c.stdout
	cmd.Stderr = c.stderr
	c.started = time.Since(start)
	stop, wait, e := starter(cmd)
	if e != nil {
		c.startErr = e
		c.ended = time.Since(start)
		c.reaped = true
		return
	}
	c.waitErr = wait()
	c.stopErr = stop()
	c.ended = time.Since(start)
	if cmd.ProcessState != nil {
		c.exit = cmd.ProcessState.ExitCode()
	}
	c.reaped = true
}

func (c *suiteChild) failed() bool {
	return c.startErr != nil || c.waitErr != nil || c.stopErr != nil || c.exit != 0 || !c.reaped || c.rejected
}

// suitePlan is the closed input of one orchestration. Production fills it from
// the frozen source; regressions use a real generated module and real Go.
type suitePlan struct {
	Root, Bin, Phase string
	Package          string
	Relative         string
	Pattern          string
	BaseArgs         []string
	Env              []string
	PS7, PS7SHA256   string
	ListPattern      string
	Isolated         string
	Required         map[string]bool
	Budget           time.Duration
	OutputLimit      int
	Starter          suiteStarter
}

type suiteRun struct {
	evidence integrationSuiteEvidence
	children []*suiteChild
	raw      map[string][]byte
}

func productionSuitePlan(root, bin, phase string, env []string) (suitePlan, error) {
	ps7, hash, e := boundSuitePS7()
	if e != nil {
		return suitePlan{}, e
	}
	required := map[string]bool{}
	for _, name := range checkresult.Registry(phase)[checkresult.IntegrationPackage] {
		required[name] = true
	}
	return suitePlan{Root: root, Bin: bin, Phase: phase, Package: checkresult.IntegrationPackage, Relative: integrationSuiteRelative, Pattern: integrationSuitePattern, BaseArgs: nativeTestArgsPhase(phase), Env: env, PS7: ps7, PS7SHA256: hash, ListPattern: ".*", Isolated: integrationSuiteIsolated, Required: required, Budget: integrationSuiteBudget, OutputLimit: outputLimit, Starter: controller.StartOpenSSH}, nil
}

// runIntegrationSuite executes every group and returns joined evidence. All
// children, groups/Jobs and pipes are joined before it returns on every path.
func runIntegrationSuite(ctx context.Context, p suitePlan) (*suiteRun, error) {
	if p.Budget <= 0 || p.OutputLimit <= 0 || p.Starter == nil || p.Isolated == "" || !suiteRootName.MatchString(p.Isolated) {
		return nil, errEvidence
	}
	suiteCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	output := &suiteOutput{limit: p.OutputLimit, cancel: cancel}
	run := &suiteRun{raw: map[string][]byte{}}
	run.evidence = integrationSuiteEvidence{SchemaVersion: integrationSuiteSchema, Phase: p.Phase, OS: runtime.GOOS, Arch: runtime.GOARCH, PS7SHA256: p.PS7SHA256, BudgetNanoseconds: p.Budget.Nanoseconds()}
	packageDir := filepath.Join(p.Root, filepath.FromSlash(p.Relative))
	rootEnv := suiteChildEnvironment(p.Env, p.Root, p.PS7)
	packageEnv := suiteChildEnvironment(p.Env, packageDir, p.PS7)
	sequential := func(name, dir string, env []string, argv ...string) (*suiteChild, error) {
		c := &suiteChild{name: name, dir: dir, argv: argv, env: env, stdout: &suiteStream{shared: output}, stderr: &suiteStream{shared: output}}
		runSuiteChild(suiteCtx, time.Now(), p.Starter, c)
		run.children = append(run.children, c)
		if c.failed() || output.overflow {
			return c, errIntegrationSuite
		}
		return c, nil
	}
	finish := func(err error) (*suiteRun, error) {
		output.mu.Lock()
		run.evidence.OutputBytes = output.used
		overflow := output.overflow
		output.mu.Unlock()
		if overflow {
			err = errors.Join(err, errors.New("supplemental output bound exceeded"))
		}
		if e := verifySuitePS7(p.PS7, p.PS7SHA256); e != nil {
			err = errors.Join(err, e)
		}
		return run, err
	}
	// 1. Go's own package inventory of the integration tree; no directory scan.
	list, e := sequential("package-list", p.Root, rootEnv, "go", "list", p.Pattern)
	if e != nil {
		return finish(e)
	}
	raw := list.stdout.bytes()
	nested, e := suiteNestedPackages(raw, p.Package)
	if e != nil || len(list.stderr.bytes()) != 0 {
		return finish(errors.Join(e, errEvidence))
	}
	run.evidence.PackageListSHA256 = digest(raw)
	run.evidence.NestedPackages = nested
	// 2. All other original packages keep their original per-package limits.
	packageArgs := integrationSuitePackageArgs(p.BaseArgs, nested)
	packages, e := sequential(suiteGroupPackages, p.Root, rootEnv, append([]string{"go"}, packageArgs...)...)
	run.raw[suiteGroupPackages] = append(packages.stdout.bytes(), packages.stderr.bytes()...)
	group := integrationSuiteGroup{Name: suiteGroupPackages, CommandSHA256: commandDigest(p.Root, "go", packageArgs), EnvironmentSHA256: digest([]byte(strings.Join(rootEnv, "\x00"))), DirectorySHA256: digest([]byte(p.Root)), TimeoutNanoseconds: (10 * time.Minute).Nanoseconds(), Exit: packages.exit, Reaped: packages.reaped}
	run.evidence.Groups = append(run.evidence.Groups, group)
	if e != nil {
		return finish(e)
	}
	// 3. One compiled race binary of the integration package, as go test builds it.
	binary := nativeBinaryPath(p.Bin, integrationSuiteBinaryName)
	if _, e = sequential("compile", p.Root, rootEnv, "go", "test", "-c", "-race", "-o", binary, "./"+p.Relative); e != nil {
		return finish(e)
	}
	before, e := os.ReadFile(binary)
	if e != nil {
		return finish(errEvidence)
	}
	run.evidence.BinarySHA256 = digest(before)
	// 4. Pre-inventory from the same actual binary.
	listed, e := sequential("inventory", packageDir, packageEnv, binary, "-test.list="+p.ListPattern)
	if e != nil {
		return finish(e)
	}
	inventoryRaw := listed.stdout.bytes()
	inventory, e := suiteInventory(inventoryRaw, p.Isolated, p.Required)
	if e != nil || len(listed.stderr.bytes()) != 0 {
		return finish(errors.Join(e, errEvidence))
	}
	run.evidence.InventorySHA256 = digest(inventoryRaw)
	run.evidence.Inventory = inventory
	complement := []string{}
	for _, name := range inventory {
		if name != p.Isolated {
			complement = append(complement, name)
		}
	}
	if len(complement) == 0 {
		return finish(errors.New("zero-match integration complement"))
	}
	sets := []struct {
		name  string
		roots []string
	}{{suiteGroupComplement, complement}, {suiteGroupIsolated, []string{p.Isolated}}}
	// 5. ONE shared start and deadline for every integration group, bounded by
	// the remaining parent deadline. Nothing resets or extends it per group.
	start := time.Now()
	deadline := start.Add(p.Budget)
	if parent, ok := ctx.Deadline(); ok && parent.Before(deadline) {
		deadline = parent
	}
	run.evidence.DeadlineNanoseconds = deadline.Sub(start).Nanoseconds()
	groupCtx, cancelGroups := context.WithDeadline(suiteCtx, deadline.Add(integrationSuiteStopJoin))
	defer cancelGroups()
	children := []*suiteChild{}
	exhausted := false
	var wg sync.WaitGroup
	for _, set := range sets {
		// The launch offset is fixed together with the child's remaining time,
		// so offset+timeout equals the one shared deadline exactly.
		launched := time.Now()
		remaining := deadline.Sub(launched)
		if remaining <= 0 {
			exhausted = true
			cancelGroups()
			break
		}
		timeout := "-test.timeout=" + remaining.String()
		selector := suiteSelector(set.roots)
		args := suiteTest2JSONArgs(p.Package, binary, timeout, selector)
		c := &suiteChild{name: set.name, dir: packageDir, env: packageEnv, argv: append([]string{"go"}, args...), stdout: &suiteStream{shared: output}, stderr: &suiteStream{shared: output}}
		children = append(children, c)
		run.evidence.Groups = append(run.evidence.Groups, integrationSuiteGroup{Name: set.name, Selector: selector, CommandSHA256: commandDigest(packageDir, "go", args), EnvironmentSHA256: digest([]byte(strings.Join(packageEnv, "\x00"))), DirectorySHA256: digest([]byte(packageDir)), TimeoutNanoseconds: remaining.Nanoseconds(), StartNanoseconds: launched.Sub(start).Nanoseconds()})
		wg.Add(1)
		go func() {
			defer wg.Done()
			runSuiteChild(groupCtx, start, p.Starter, c)
		}()
	}
	wg.Wait()
	run.children = append(run.children, children...)
	var failures error
	if exhausted {
		failures = errors.New("shared integration deadline exhausted")
	}
	union := map[string]int{}
	for i, c := range children {
		g := &run.evidence.Groups[i+1]
		g.EndNanoseconds, g.Exit, g.Reaped = c.ended.Nanoseconds(), c.exit, c.reaped
		events := c.stdout.bytes()
		run.raw[c.name] = events
		if c.failed() || len(c.stderr.bytes()) != 0 {
			c.rejected = true
			failures = errors.Join(failures, fmt.Errorf("%s group failed", c.name))
		}
		passed, notPass, e := validateSuiteEvents(events, p.Package, sets[i].roots, p.Required)
		if e != nil {
			c.rejected = true
			failures = errors.Join(failures, fmt.Errorf("%s events rejected: %w", c.name, e))
			continue
		}
		g.Roots = append([]string(nil), sets[i].roots...)
		sort.Strings(g.Roots)
		g.NotPass = notPass
		for _, name := range passed {
			top, _, _ := strings.Cut(name, "/")
			if name == top {
				union[top]++
			}
		}
		for _, name := range notPass {
			if !strings.Contains(name, "/") {
				union[name]++
			}
		}
	}
	after, e := os.ReadFile(binary)
	if e != nil || digest(after) != run.evidence.BinarySHA256 {
		failures = errors.Join(failures, errEvidence)
	}
	if failures == nil && len(children) == len(sets) {
		for _, name := range inventory {
			if union[name] != 1 {
				failures = errors.Join(failures, errors.New("integration union not closed"))
			}
		}
		if len(union) != len(inventory) {
			failures = errors.Join(failures, errors.New("integration union not closed"))
		}
	}
	return finish(failures)
}

// suiteNestedPackages accepts only Go's listed integration package tree.
func suiteNestedPackages(raw []byte, root string) ([]string, error) {
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	seenRoot := false
	nested := []string{}
	seen := map[string]bool{}
	for _, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if line == "" || len(line) > integrationSuiteNameLimit || !suitePackageName.MatchString(line) || seen[line] {
			return nil, errEvidence
		}
		seen[line] = true
		switch {
		case line == root:
			seenRoot = true
		case strings.HasPrefix(line, root+"/"):
			nested = append(nested, line)
		default:
			return nil, errEvidence
		}
	}
	if !seenRoot || len(nested) > integrationSuiteRootLimit {
		return nil, errEvidence
	}
	sort.Strings(nested)
	return nested, nil
}

// suiteInventory parses -test.list output. Benchmarks are listed but never run
// by go test without -bench, so they are excluded exactly as before.
func suiteInventory(raw []byte, isolated string, required map[string]bool) ([]string, error) {
	if len(raw) == 0 || !bytes.HasSuffix(raw, []byte("\n")) {
		return nil, errEvidence
	}
	seen := map[string]bool{}
	out := []string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if len(line) > integrationSuiteNameLimit || !suiteListName.MatchString(line) || seen[line] {
			return nil, errEvidence
		}
		seen[line] = true
		if strings.HasPrefix(line, "Benchmark") {
			continue
		}
		out = append(out, line)
	}
	if len(out) == 0 || len(out) > integrationSuiteRootLimit || !seen[isolated] {
		return nil, errEvidence
	}
	for name := range required {
		if !seen[name] {
			return nil, errEvidence
		}
	}
	sort.Strings(out)
	return out, nil
}

type suiteEvent struct {
	Time    string  `json:"Time"`
	Action  string  `json:"Action"`
	Package string  `json:"Package"`
	Test    string  `json:"Test"`
	Output  string  `json:"Output"`
	Elapsed float64 `json:"Elapsed"`
}

// validateSuiteEvents accepts only actual test2json events of one package for
// exactly the selected roots. Every selected root must run; required roots and
// their children must pass; other skips are NOTPASS, never success.
func validateSuiteEvents(raw []byte, pkg string, roots []string, required map[string]bool) (passed, notPass []string, err error) {
	if len(roots) == 0 {
		return nil, nil, errors.New("zero-match selector")
	}
	selected := map[string]bool{}
	for _, root := range roots {
		if selected[root] {
			return nil, nil, errors.New("duplicate selected root")
		}
		selected[root] = true
	}
	s := bufio.NewScanner(bytes.NewReader(raw))
	s.Buffer(make([]byte, 4096), outputLimit)
	started, finished := false, false
	tests := map[string]string{}
	for s.Scan() {
		line := s.Bytes()
		var e suiteEvent
		d := json.NewDecoder(bytes.NewReader(line))
		d.DisallowUnknownFields()
		if checkresult.CheckJSON(line) != nil || d.Decode(&e) != nil {
			return nil, nil, errors.New("malformed test JSON")
		}
		if e.Package != pkg {
			return nil, nil, errors.New("unexpected test package")
		}
		if finished {
			return nil, nil, errors.New("events after package completion")
		}
		if e.Test == "" {
			switch e.Action {
			case "start":
				if started {
					return nil, nil, errors.New("duplicate package start")
				}
				started = true
			case "output":
				if !started {
					return nil, nil, errors.New("output before package start")
				}
			case "pass":
				if !started {
					return nil, nil, errors.New("package pass without start")
				}
				finished = true
			default:
				return nil, nil, fmt.Errorf("unsuccessful package action: %s", e.Action)
			}
			continue
		}
		if !started {
			return nil, nil, errors.New("test before package start")
		}
		top, _, _ := strings.Cut(e.Test, "/")
		if !selected[top] {
			return nil, nil, errors.New("unexpected test case")
		}
		if strings.Contains(e.Test, "/") && tests[top] != "run" {
			return nil, nil, errors.New("subcase outside running parent")
		}
		for ancestor := e.Test; strings.Contains(ancestor, "/"); {
			ancestor = ancestor[:strings.LastIndex(ancestor, "/")]
			if state, seen := tests[ancestor]; seen && state != "run" {
				return nil, nil, errors.New("subcase outside running parent")
			}
		}
		switch e.Action {
		case "run":
			if tests[e.Test] != "" {
				return nil, nil, errors.New("duplicate test run")
			}
			if len(tests) >= 16*integrationSuiteRootLimit {
				return nil, nil, errors.New("test event bound exceeded")
			}
			tests[e.Test] = "run"
		case "pass", "skip":
			if tests[e.Test] != "run" {
				return nil, nil, errors.New("test completion without run")
			}
			for name, state := range tests {
				if strings.HasPrefix(name, e.Test+"/") && state == "run" {
					return nil, nil, errors.New("parent completed with running subcase")
				}
			}
			if e.Action == "skip" && required[top] {
				return nil, nil, fmt.Errorf("required case skipped: %s", e.Test)
			}
			tests[e.Test] = e.Action
		case "output", "pause", "cont":
			if tests[e.Test] != "run" {
				return nil, nil, errors.New("event outside running test")
			}
		default:
			return nil, nil, fmt.Errorf("unsuccessful test action: %s (%s)", e.Test, e.Action)
		}
	}
	if s.Err() != nil {
		return nil, nil, errors.New("incomplete test JSON")
	}
	if !finished {
		return nil, nil, errors.New("incomplete test execution")
	}
	for _, root := range roots {
		if state := tests[root]; state != "pass" && state != "skip" {
			return nil, nil, errors.New("selected root did not complete")
		}
	}
	for name, state := range tests {
		switch state {
		case "pass":
			passed = append(passed, name)
		case "skip":
			notPass = append(notPass, name)
		default:
			return nil, nil, errors.New("incomplete case")
		}
	}
	if len(notPass) > integrationSuiteNotPassLimit {
		return nil, nil, errors.New("not-pass bound exceeded")
	}
	sort.Strings(passed)
	sort.Strings(notPass)
	// Registered P07 roots additionally require their mandatory children.
	registered := []string{}
	for _, root := range checkresult.P07Registry()[checkresult.IntegrationPackage] {
		if selected[root] && pkg == checkresult.IntegrationPackage {
			registered = append(registered, root)
		}
	}
	if e := checkresult.ValidateP07Subcases(map[string][]string{pkg: passed}, map[string][]string{pkg: registered}); e != nil {
		return nil, nil, e
	}
	return passed, notPass, nil
}

// suitePlainOutput reconstructs only test output text for the existing closed
// failure summarizer; it never becomes evidence.
func suitePlainOutput(raw []byte) []byte {
	var out bytes.Buffer
	s := bufio.NewScanner(bytes.NewReader(raw))
	s.Buffer(make([]byte, 4096), outputLimit)
	for s.Scan() {
		var e suiteEvent
		if json.Unmarshal(s.Bytes(), &e) != nil || e.Action != "output" {
			continue
		}
		if out.Len()+len(e.Output) > outputLimit {
			break
		}
		out.WriteString(e.Output)
	}
	return out.Bytes()
}

// runNativeIntegrationSuite executes the orchestration for the frozen source
// and records only actually executed commands and closed evidence.
func runNativeIntegrationSuite(ctx context.Context, root, bin, phase string, env []string, r *nativeResult) error {
	plan, e := productionSuitePlan(root, bin, phase, env)
	if e != nil {
		r.Limits = append(r.Limits, "declared PS7 binding invalid")
		return e
	}
	run, e := runIntegrationSuite(ctx, plan)
	if run == nil {
		return errEvidence
	}
	ev := run.evidence
	ev.Commit, ev.Dirty, ev.SourceSHA256 = r.Commit, r.Dirty, r.SourceSHA256
	ev.ScriptSHA256, ev.ProfileSHA256, ev.ToolchainSHA256 = r.ScriptSHA256, r.ProfileSHA256, r.ToolchainSHA256
	ev.Go, ev.Privilege = r.Go, r.Privilege
	if len(ev.Groups) > 0 {
		r.EnvironmentSHA256 = ev.Groups[0].EnvironmentSHA256
	}
	executed := []commandRecord{}
	if len(ev.Groups) == 3 {
		records, _ := integrationSuiteCommands(phase, &ev)
		executed = records
	} else {
		// Record only commands that actually started, never the unexecuted rest.
		for i, c := range run.children {
			argv := append([]string(nil), c.argv...)
			if i >= 2 {
				argv = []string{"<integration-suite-step>", c.name}
			}
			executed = append(executed, commandRecord{argv, "<frozen-source>", false})
		}
	}
	for i, c := range run.children {
		if i < len(executed) {
			executed[i].Passed = !c.failed()
		}
	}
	if e == nil {
		r.IntegrationSuite = &ev
	}
	r.Commands = append(r.Commands, executed...)
	if phase == "P03" || phase == "P04" {
		for i, c := range run.children {
			if i < len(executed) {
				r.CommandSHA256 = append(r.CommandSHA256, commandDigest(c.dir, c.argv[0], c.argv[1:]))
			}
		}
	}
	if e != nil {
		for _, name := range []string{suiteGroupPackages, suiteGroupComplement, suiteGroupIsolated} {
			if raw, ok := run.raw[name]; ok {
				if name != suiteGroupPackages {
					raw = suitePlainOutput(raw)
				}
				r.Limits = append(r.Limits, name+": "+safeFailure(raw))
			}
		}
		r.Limits = append(r.Limits, safeCommandFailure(e))
		return errors.New("native behavior suite failed")
	}
	return nil
}

// validateIntegrationSuite is shared by every P02/P03/P04 consumer, the matrix
// and the Windows profile binding. Its commands start at offset.
func validateIntegrationSuite(r nativeResult, m manifest, offset int) error {
	e := r.IntegrationSuite
	phase := manifestPhase(m)
	if e == nil || !integrationSuitePhase(phase) || !integrationSuiteSource(m) {
		return errEvidence
	}
	raw, err := json.Marshal(e)
	if err != nil || len(raw) > integrationSuiteEvidenceLimit {
		return errEvidence
	}
	if e.SchemaVersion != integrationSuiteSchema || e.Phase != phase || e.Commit != m.Commit || e.Dirty != m.Dirty || e.SourceSHA256 != digest(manifestBytes(m)) || e.SourceSHA256 != r.SourceSHA256 {
		return errEvidence
	}
	if e.ScriptSHA256 != r.ScriptSHA256 || e.ProfileSHA256 != r.ProfileSHA256 || e.ToolchainSHA256 != r.ToolchainSHA256 || e.OS != r.OS || e.Arch != r.Arch || e.Go != r.Go || e.Privilege != r.Privilege {
		return errEvidence
	}
	if e.PS7SHA256 != "" && (e.OS != "windows" || !hashValue(e.PS7SHA256)) {
		return errEvidence
	}
	for _, value := range []string{e.PackageListSHA256, e.BinarySHA256, e.InventorySHA256} {
		if !hashValue(value) {
			return errEvidence
		}
	}
	if e.BudgetNanoseconds != integrationSuiteBudget.Nanoseconds() || e.DeadlineNanoseconds <= 0 || e.DeadlineNanoseconds > e.BudgetNanoseconds || e.OutputBytes < 0 || e.OutputBytes > outputLimit {
		return errEvidence
	}
	previous := ""
	for _, name := range e.NestedPackages {
		if name <= previous || !strings.HasPrefix(name, checkresult.IntegrationPackage+"/") || len(name) > integrationSuiteNameLimit || !suitePackageName.MatchString(name) {
			return errEvidence
		}
		previous = name
	}
	previous = ""
	inventory := map[string]bool{}
	for _, name := range e.Inventory {
		if name <= previous || !suiteRootName.MatchString(name) || len(name) > integrationSuiteNameLimit {
			return errEvidence
		}
		inventory[name] = true
		previous = name
	}
	if len(e.Inventory) == 0 || len(e.Inventory) > integrationSuiteRootLimit || !inventory[integrationSuiteIsolated] {
		return errEvidence
	}
	for _, name := range checkresult.Registry(phase)[checkresult.IntegrationPackage] {
		if !inventory[name] {
			return errEvidence
		}
	}
	if len(e.Groups) != 3 || e.Groups[0].Name != suiteGroupPackages || e.Groups[1].Name != suiteGroupComplement || e.Groups[2].Name != suiteGroupIsolated {
		return errEvidence
	}
	union := map[string]int{}
	for i, g := range e.Groups {
		if !hashValue(g.CommandSHA256) || !hashValue(g.EnvironmentSHA256) || !hashValue(g.DirectorySHA256) || g.Exit != 0 || !g.Reaped || g.TimeoutNanoseconds <= 0 {
			return errEvidence
		}
		if i == 0 {
			if g.Selector != "" || len(g.Roots) != 0 || len(g.NotPass) != 0 || g.TimeoutNanoseconds != (10*time.Minute).Nanoseconds() || g.StartNanoseconds != 0 || g.EndNanoseconds != 0 {
				return errEvidence
			}
			continue
		}
		// The shared deadline is computed once: start+timeout never exceeds it.
		if g.TimeoutNanoseconds > e.DeadlineNanoseconds || g.StartNanoseconds < 0 || g.StartNanoseconds+g.TimeoutNanoseconds > e.DeadlineNanoseconds || g.EndNanoseconds < g.StartNanoseconds || g.EndNanoseconds > e.DeadlineNanoseconds+integrationSuiteStopJoin.Nanoseconds() {
			return errEvidence
		}
		if len(g.Roots) == 0 || g.Selector != suiteSelector(g.Roots) || len(g.NotPass) > integrationSuiteNotPassLimit {
			return errEvidence
		}
		previous = ""
		for _, root := range g.Roots {
			if root <= previous || !inventory[root] {
				return errEvidence
			}
			union[root]++
			previous = root
		}
		previous = ""
		for _, name := range g.NotPass {
			top, _, _ := strings.Cut(name, "/")
			if name <= previous || len(name) > 4*integrationSuiteNameLimit {
				return errEvidence
			}
			found := false
			for _, root := range g.Roots {
				if root == top {
					found = true
				}
			}
			for _, required := range checkresult.Registry(phase)[checkresult.IntegrationPackage] {
				if required == top {
					return errEvidence
				}
			}
			if !found {
				return errEvidence
			}
			previous = name
		}
	}
	if len(e.Groups[2].Roots) != 1 || e.Groups[2].Roots[0] != integrationSuiteIsolated || len(union) != len(inventory) {
		return errEvidence
	}
	for name := range inventory {
		if union[name] != 1 {
			return errEvidence
		}
	}
	expected, err := integrationSuiteCommands(phase, e)
	if err != nil || len(r.Commands) < offset+len(expected) {
		return errEvidence
	}
	for i, want := range expected {
		got := r.Commands[offset+i]
		if !got.Passed || got.CWD != want.CWD || !equalArgv(got.Argv, want.Argv) {
			return errEvidence
		}
	}
	if r.EnvironmentSHA256 != e.Groups[0].EnvironmentSHA256 {
		return errEvidence
	}
	return nil
}

// supplementalCommandCount is the number of recorded supplemental commands.
func supplementalCommandCount(m manifest) int {
	if integrationSuitePhase(manifestPhase(m)) && integrationSuiteSource(m) {
		return 6
	}
	return 1
}
