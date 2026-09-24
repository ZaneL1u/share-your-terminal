package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

const suiteFixtureModule = "example.test/suite"
const suiteFixturePackage = suiteFixtureModule + "/tests/integration"

// suiteFixtureFiles is a real Go module compiled and executed by real go,
// test2json and child processes; no Go event or process result is fabricated.
var suiteFixtureFiles = map[string]string{
	"go.mod": "module " + suiteFixtureModule + "\n\ngo 1.26\n",
	"tests/integration/suite_test.go": `package integration

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func mode() string { return os.Getenv("SUITE_FIXTURE_MODE") }

func TestAlpha(t *testing.T) {
	if mode() == "fail-complement" {
		t.Fatal("synthetic complement failure")
	}
	t.Run("child", func(t *testing.T) {})
}

func TestRequired(t *testing.T) {
	if mode() == "required-skip" {
		t.Skip("synthetic required skip")
	}
}

func TestEnvironment(t *testing.T) {
	wd, e := os.Getwd()
	if e != nil || os.Getenv("PWD") != wd {
		t.Fatal("PWD is not the actual child working directory")
	}
	if dir := os.Getenv("SUITE_FIXTURE_PS7_DIR"); dir != "" && !strings.HasPrefix(os.Getenv("PATH"), dir+string(os.PathListSeparator)) {
		t.Fatal("declared PS7 directory is not first on the child PATH")
	}
}

func TestSkippable(t *testing.T) { t.Skip("synthetic OS-inapplicable case") }

func TestFlood(t *testing.T) {
	if mode() == "flood" {
		for i := 0; i < 8192; i++ {
			fmt.Println(strings.Repeat("x", 128))
		}
	}
}

// A test printing a JSON event line cannot forge a test2json event.
func TestFake(t *testing.T) {
	fmt.Println("{\"Action\":\"pass\",\"Package\":\"` + suiteFixturePackage + `\",\"Test\":\"TestGhost\"}")
}

func FuzzSeed(f *testing.F) {
	f.Add(7)
	f.Fuzz(func(t *testing.T, v int) {})
}

func Example_output() {
	fmt.Println("example")
	// Output: example
}

func BenchmarkIgnored(b *testing.B) {}

func TestIsolated(t *testing.T) {
	if mode() == "block" {
		// Blocks until the shared deadline; -test.timeout keeps a timer alive.
		select {}
	}
	t.Run("large", func(t *testing.T) {})
}
`,
	"tests/integration/nested/nested_test.go": "package nested\n\nimport \"testing\"\n\nfunc TestNested(t *testing.T) {}\n",
}

func suiteFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range suiteFixtureFiles {
		path := filepath.Join(root, filepath.FromSlash(name))
		if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(path, []byte(content), 0600); e != nil {
			t.Fatal(e)
		}
	}
	return root
}

func suiteFixturePlan(t *testing.T, root, mode string, budget time.Duration, extra ...string) suitePlan {
	t.Helper()
	return suiteFixturePlanIn(t, t.TempDir(), root, mode, budget, extra...)
}

func suiteFixturePlanIn(t *testing.T, bin, root, mode string, budget time.Duration, extra ...string) suitePlan {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	env, e := raceEnvironment(ctx, root, bin)
	if e != nil {
		t.Fatal("race environment", e)
	}
	env = append(append(env, "SUITE_FIXTURE_MODE="+mode, "PWD="+root), extra...)
	return suitePlan{Root: root, Bin: bin, Phase: "P02", Package: suiteFixturePackage, Relative: "tests/integration", Pattern: integrationSuitePattern, BaseArgs: []string{"test", "-p=1", "-count=1", "-timeout=10m", integrationSuitePattern}, Env: env, ListPattern: ".*", Isolated: "TestIsolated", Required: map[string]bool{"TestRequired": true}, Budget: budget, OutputLimit: outputLimit, Starter: controller.StartOpenSSH}
}

func suiteParent(t *testing.T) context.Context {
	t.Helper()
	deadline, ok := t.Deadline()
	if !ok {
		t.Fatal("integration budget regression requires a parent deadline")
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	t.Cleanup(cancel)
	return ctx
}

func assertSuiteReaped(t *testing.T, run *suiteRun) {
	t.Helper()
	if run == nil || len(run.children) == 0 {
		t.Fatal("no managed child evidence")
	}
	for _, c := range run.children {
		if !c.reaped || c.stopErr != nil {
			t.Fatalf("child %s was not joined and cleaned", c.name)
		}
	}
}

func suiteLines(raw []byte) []string {
	return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
}

// TestNativeIntegrationBudget exercises the actual orchestration with real Go
// builds, a real compiled test binary, test2json and owned child processes.
func TestNativeIntegrationBudget(t *testing.T) {
	root := suiteFixture(t)
	completeBin := t.TempDir()
	var complete *suiteRun
	t.Run("complete-disjoint-inventory", func(t *testing.T) {
		ps7Dir := t.TempDir()
		ps7 := filepath.Join(ps7Dir, "pwsh.exe")
		if e := os.WriteFile(ps7, []byte("synthetic declared executable"), 0600); e != nil {
			t.Fatal(e)
		}
		p := suiteFixturePlanIn(t, completeBin, root, "pass", 5*time.Minute, "SUITE_FIXTURE_PS7_DIR="+ps7Dir)
		p.PS7, p.PS7SHA256 = ps7, digest([]byte("synthetic declared executable"))
		original := append([]string(nil), p.Env...)
		run, e := runIntegrationSuite(suiteParent(t), p)
		if e != nil {
			t.Fatal("complete suite failed", e)
		}
		assertSuiteReaped(t, run)
		complete = run
		ev := run.evidence
		wantInventory := []string{"Example_output", "FuzzSeed", "TestAlpha", "TestEnvironment", "TestFake", "TestFlood", "TestIsolated", "TestRequired", "TestSkippable"}
		if strings.Join(ev.Inventory, ",") != strings.Join(wantInventory, ",") || len(ev.Groups) != 3 {
			t.Fatalf("inventory %v", ev.Inventory)
		}
		if strings.Join(ev.NestedPackages, ",") != suiteFixturePackage+"/nested" || !bytes.Contains(run.raw[suiteGroupPackages], []byte(suiteFixturePackage+"/nested")) {
			t.Fatal("nested package did not actually run in the packages group")
		}
		complement, isolated := ev.Groups[1], ev.Groups[2]
		if strings.Join(isolated.Roots, ",") != "TestIsolated" || isolated.Selector != "^(TestIsolated)$" || len(complement.Roots) != len(wantInventory)-1 {
			t.Fatal("group selectors are not the closed disjoint union")
		}
		for _, root := range complement.Roots {
			if root == "TestIsolated" {
				t.Fatal("isolated root duplicated in complement")
			}
		}
		if strings.Join(complement.NotPass, ",") != "TestSkippable" || bytes.Contains(run.raw[suiteGroupComplement], []byte(`"Test":"TestGhost"`)) {
			t.Fatal("OS-inapplicable skip must be NOTPASS and printed JSON must not become an event")
		}
		packageDir := filepath.Join(root, "tests", "integration")
		wantEnv := suiteChildEnvironment(original, packageDir, ps7)
		if complement.EnvironmentSHA256 != digest([]byte(strings.Join(wantEnv, "\x00"))) || complement.DirectorySHA256 != digest([]byte(packageDir)) || ev.Groups[0].DirectorySHA256 != digest([]byte(root)) {
			t.Fatal("final child environment/CWD digest not bound")
		}
		if strings.Join(p.Env, "\x00") != strings.Join(original, "\x00") {
			t.Fatal("caller environment mutated")
		}
		binary, e := os.ReadFile(nativeBinaryPath(p.Bin, integrationSuiteBinaryName))
		if e != nil || digest(binary) != ev.BinarySHA256 || !hashValue(ev.InventorySHA256) || ev.OutputBytes <= 0 || ev.OutputBytes > outputLimit {
			t.Fatal("same binary/inventory/output evidence")
		}
		for _, g := range ev.Groups[1:] {
			if g.StartNanoseconds+g.TimeoutNanoseconds > ev.DeadlineNanoseconds || g.Exit != 0 || !g.Reaped {
				t.Fatal("integration group exceeded the shared deadline")
			}
		}
	})
	t.Run("common-deadline", func(t *testing.T) {
		const budget = 8 * time.Second
		p := suiteFixturePlan(t, root, "block", budget)
		called := time.Now()
		run, e := runIntegrationSuite(suiteParent(t), p)
		elapsed := time.Since(called)
		if e == nil || run == nil || len(run.evidence.Groups) != 3 {
			t.Fatal("blocked isolated root must fail at the shared deadline")
		}
		assertSuiteReaped(t, run)
		ev := run.evidence
		complement, isolated := ev.Groups[1], ev.Groups[2]
		if ev.DeadlineNanoseconds != budget.Nanoseconds() || isolated.Exit == 0 || complement.Exit != 0 {
			t.Fatalf("deadline routing: deadline=%d complement=%d isolated=%d", ev.DeadlineNanoseconds, complement.Exit, isolated.Exit)
		}
		// One deadline: no group gets its own fresh window after it starts.
		for _, g := range ev.Groups[1:] {
			if g.StartNanoseconds+g.TimeoutNanoseconds > ev.DeadlineNanoseconds {
				t.Fatal("per-group budget reset")
			}
		}
		if isolated.EndNanoseconds > ev.DeadlineNanoseconds+integrationSuiteStopJoin.Nanoseconds() || isolated.EndNanoseconds < complement.EndNanoseconds {
			t.Fatal("blocked group was not bounded by the common deadline")
		}
		// The remaining parent deadline bounds the shared deadline as well. The
		// parent window is derived from this host's measured pre-group work
		// (package list, packages group, race compile, inventory), which also
		// runs under the parent deadline, so all three groups are reachable on
		// slow native hosts. The plan's budget stays strictly larger than the
		// parent window, so only the parent can bound the shared deadline.
		preGroups := elapsed - time.Duration(isolated.EndNanoseconds)
		if preGroups <= 0 {
			t.Fatalf("pre-group work not measurable: elapsed=%s isolated-end=%d", elapsed, isolated.EndNanoseconds)
		}
		parentWindow := 2*preGroups + budget/2
		boundedBudget := parentWindow + budget
		parent, cancel := context.WithTimeout(suiteParent(t), parentWindow)
		defer cancel()
		run, e = runIntegrationSuite(parent, suiteFixturePlan(t, root, "block", boundedBudget))
		if e == nil || run == nil || len(run.evidence.Groups) != 3 || run.evidence.DeadlineNanoseconds >= parentWindow.Nanoseconds() {
			t.Fatalf("remaining parent deadline did not bound the shared budget (pre-group %s, parent window %s)", preGroups, parentWindow)
		}
		assertSuiteReaped(t, run)
	})
	t.Run("exact-status-routing", func(t *testing.T) {
		run, e := runIntegrationSuite(suiteParent(t), suiteFixturePlan(t, root, "fail-complement", 5*time.Minute))
		if e == nil || !strings.Contains(e.Error(), suiteGroupComplement) || strings.Contains(e.Error(), suiteGroupIsolated) {
			t.Fatalf("failure not routed to its exact group: %v", e)
		}
		assertSuiteReaped(t, run)
		if run.evidence.Groups[1].Exit != 1 || run.evidence.Groups[2].Exit != 0 {
			t.Fatal("exact child statuses not retained")
		}
		run, e = runIntegrationSuite(suiteParent(t), suiteFixturePlan(t, root, "required-skip", 5*time.Minute))
		if e == nil || !strings.Contains(e.Error(), "required case skipped") {
			t.Fatalf("required skip accepted: %v", e)
		}
		assertSuiteReaped(t, run)
	})
	t.Run("mismatch-skip-zero-match-fake-events", func(t *testing.T) {
		if complete == nil {
			t.Fatal("complete run unavailable")
		}
		events := complete.raw[suiteGroupComplement]
		roots := complete.evidence.Groups[1].Roots
		required := map[string]bool{"TestRequired": true}
		if _, notPass, e := validateSuiteEvents(events, suiteFixturePackage, roots, required); e != nil || strings.Join(notPass, ",") != "TestSkippable" {
			t.Fatal("actual events rejected", e)
		}
		lines := suiteLines(events)
		without := func(test string) []byte {
			out := []string{}
			for _, line := range lines {
				if !strings.Contains(line, `"Test":"`+test+`"`) && !strings.Contains(line, `"Test":"`+test+`/`) {
					out = append(out, line)
				}
			}
			return []byte(strings.Join(out, "\n") + "\n")
		}
		duplicated := []string{}
		for _, line := range lines {
			duplicated = append(duplicated, line)
			if strings.Contains(line, `"Action":"run"`) && strings.Contains(line, `"Test":"TestAlpha"`) {
				duplicated = append(duplicated, line)
			}
		}
		otherRoots := []string{}
		for _, root := range roots {
			if root != "TestAlpha" {
				otherRoots = append(otherRoots, root)
			}
		}
		forged := append(append([]byte(nil), events[:bytes.LastIndex(events[:len(events)-1], []byte("\n"))+1]...), []byte(`{"Action":"pass","Package":"`+suiteFixturePackage+`","Test":"TestGhost"}`+"\n")...)
		cases := map[string]struct {
			raw      []byte
			pkg      string
			roots    []string
			required map[string]bool
		}{
			"missing-root":    {without("TestAlpha"), suiteFixturePackage, roots, required},
			"duplicate-run":   {[]byte(strings.Join(duplicated, "\n") + "\n"), suiteFixturePackage, roots, required},
			"cross-root":      {events, suiteFixturePackage, otherRoots, required},
			"zero-match":      {events, suiteFixturePackage, nil, required},
			"wrong-package":   {events, "example.test/other", roots, required},
			"truncated":       {events[:bytes.LastIndex(events[:len(events)-1], []byte("\n"))+1], suiteFixturePackage, roots, required},
			"required-skip":   {events, suiteFixturePackage, roots, map[string]bool{"TestSkippable": true}},
			"unknown-action":  {bytes.Replace(events, []byte(`"Action":"pass","Package":"`+suiteFixturePackage+`","Test":"TestAlpha"`), []byte(`"Action":"bench","Package":"`+suiteFixturePackage+`","Test":"TestAlpha"`), 1), suiteFixturePackage, roots, required},
			"unknown-field":   {bytes.Replace(events, []byte(`"Action":"start"`), []byte(`"Action":"start","Extra":1`), 1), suiteFixturePackage, roots, required},
			"forged-event":    {forged, suiteFixturePackage, roots, required},
			"malformed-event": {append(append([]byte(nil), events...), []byte("PASS\n")...), suiteFixturePackage, roots, required},
			"p07-root-only":   {bytes.ReplaceAll(bytes.ReplaceAll(events, []byte(suiteFixturePackage), []byte(checkresult.IntegrationPackage)), []byte(`"Test":"TestAlpha`), []byte(`"Test":"TestP07ShutdownObservation`)), checkresult.IntegrationPackage, append(append([]string(nil), otherRoots...), "TestP07ShutdownObservation"), required},
		}
		for name, c := range cases {
			if _, _, e := validateSuiteEvents(c.raw, c.pkg, c.roots, c.required); e == nil {
				t.Fatalf("%s accepted", name)
			}
		}
		// An actual zero-match execution of the same binary is rejected too.
		p := suiteFixturePlan(t, root, "pass", time.Minute)
		packageDir := filepath.Join(root, "tests", "integration")
		binary := complete.children[3].argv[0]
		output := &suiteOutput{limit: outputLimit, cancel: func() {}}
		child := &suiteChild{name: "zero-match", dir: packageDir, env: suiteChildEnvironment(p.Env, packageDir, ""), argv: append([]string{"go"}, suiteTest2JSONArgs(suiteFixturePackage, binary, "-test.timeout=1m", "^(TestAbsent)$")...), stdout: &suiteStream{shared: output}, stderr: &suiteStream{shared: output}}
		runSuiteChild(suiteParent(t), time.Now(), controller.StartOpenSSH, child)
		if child.failed() {
			t.Fatal("zero-match child did not run and join")
		}
		if _, _, e := validateSuiteEvents(child.stdout.bytes(), suiteFixturePackage, []string{"TestAbsent"}, required); e == nil {
			t.Fatal("actual zero-match execution accepted")
		}
	})
	t.Run("shared-output-cap", func(t *testing.T) {
		p := suiteFixturePlan(t, root, "flood", 5*time.Minute)
		p.OutputLimit = 256 << 10
		run, e := runIntegrationSuite(suiteParent(t), p)
		if e == nil || !strings.Contains(e.Error(), "output bound") || run.evidence.OutputBytes > p.OutputLimit {
			t.Fatalf("aggregate output bound not enforced: %v", e)
		}
		assertSuiteReaped(t, run)
	})
	t.Run("start-cancel-wait-reaping", func(t *testing.T) {
		missing := suiteFixturePlan(t, root, "pass", time.Minute)
		missing.Root = filepath.Join(t.TempDir(), "absent")
		run, e := runIntegrationSuite(suiteParent(t), missing)
		if e == nil || run == nil || len(run.children) != 1 || run.children[0].startErr == nil || !run.children[0].reaped {
			t.Fatal("start failure was not reported exactly")
		}
		ctx, cancel := context.WithCancel(suiteParent(t))
		defer cancel()
		p := suiteFixturePlan(t, root, "block", 5*time.Minute)
		// Controlled synchronization: cancel right after the real isolated
		// group has been started by the real owned starter.
		p.Starter = func(cmd *exec.Cmd) (func() error, func() error, error) {
			stop, wait, e := controller.StartOpenSSH(cmd)
			if e == nil && strings.Contains(strings.Join(cmd.Args, " "), "-test.run=^(TestIsolated)$") {
				cancel()
			}
			return stop, wait, e
		}
		started := time.Now()
		run, e = runIntegrationSuite(ctx, p)
		if e == nil || run == nil || len(run.evidence.Groups) != 3 || time.Since(started) > time.Minute {
			t.Fatal("cancellation was not reported or not bounded")
		}
		assertSuiteReaped(t, run)
		for _, c := range run.children[4:] {
			if c.exit == 0 && c.name == suiteGroupIsolated {
				t.Fatal("cancelled blocked group reported success")
			}
		}
	})
	t.Run("final-env-cwd-immutable-handoff", func(t *testing.T) {
		base := []string{"Path=C:\\base", "PWD=/elsewhere", "pwd=/other", "KEEP=1"}
		before := append([]string(nil), base...)
		got := suiteChildEnvironment(base, "/actual", filepath.Join("C:\\tools", "pwsh.exe"))
		joined := strings.Join(got, "\x00")
		if strings.Join(base, "\x00") != strings.Join(before, "\x00") || strings.Count(strings.ToUpper(joined), "PWD=") != 1 || !strings.Contains(joined, "PWD=/actual") || !strings.Contains(joined, "KEEP=1") || !strings.Contains(joined, "Path="+filepath.Dir(filepath.Join("C:\\tools", "pwsh.exe"))+string(os.PathListSeparator)+"C:\\base") {
			t.Fatalf("final child environment %q", got)
		}
		if strings.Contains(strings.Join(suiteChildEnvironment(base, "/actual", ""), "\x00"), "tools") {
			t.Fatal("PATH bound without a declared PS7")
		}
		if complete == nil {
			t.Fatal("complete run unavailable")
		}
		// The compiled binary is immutable across the whole concurrent run.
		after, e := os.ReadFile(complete.children[3].argv[0])
		if e != nil || digest(after) != complete.evidence.BinarySHA256 {
			t.Fatal("compiled binary changed after the suite")
		}
	})
	t.Run("fail-closed-phase-mode-shape", func(t *testing.T) { suiteConsumerShapes(t) })
}

// suiteConsumerEvidence builds closed evidence for consumer-shape validation.
func suiteConsumerEvidence(phase string, r nativeResult, m manifest) integrationSuiteEvidence {
	h := strings.Repeat("e", 64)
	inventory := append([]string{integrationSuiteIsolated, "TestZZOther"}, checkresult.Registry(phase)[checkresult.IntegrationPackage]...)
	seen := map[string]bool{}
	unique := []string{}
	for _, name := range inventory {
		if !seen[name] {
			seen[name] = true
			unique = append(unique, name)
		}
	}
	sort.Strings(unique)
	complement := []string{}
	for _, name := range unique {
		if name != integrationSuiteIsolated {
			complement = append(complement, name)
		}
	}
	budget := integrationSuiteBudget.Nanoseconds()
	return integrationSuiteEvidence{SchemaVersion: 1, Phase: phase, Commit: m.Commit, Dirty: m.Dirty, SourceSHA256: r.SourceSHA256, ScriptSHA256: r.ScriptSHA256, ProfileSHA256: r.ProfileSHA256, ToolchainSHA256: r.ToolchainSHA256, OS: r.OS, Arch: r.Arch, Go: r.Go, Privilege: r.Privilege, PackageListSHA256: h, NestedPackages: []string{checkresult.IntegrationPackage + "/nativep02", checkresult.IntegrationPackage + "/p08security"}, BinarySHA256: h, InventorySHA256: h, Inventory: unique, BudgetNanoseconds: budget, DeadlineNanoseconds: budget, OutputBytes: 4096, Groups: []integrationSuiteGroup{
		{Name: suiteGroupPackages, CommandSHA256: h, EnvironmentSHA256: h, DirectorySHA256: h, TimeoutNanoseconds: (10 * time.Minute).Nanoseconds(), Reaped: true},
		{Name: suiteGroupComplement, Selector: suiteSelector(complement), Roots: complement, NotPass: []string{"TestZZOther"}, CommandSHA256: h, EnvironmentSHA256: h, DirectorySHA256: h, TimeoutNanoseconds: budget - 1, StartNanoseconds: 1, EndNanoseconds: budget / 2, Reaped: true},
		{Name: suiteGroupIsolated, Selector: suiteSelector([]string{integrationSuiteIsolated}), Roots: []string{integrationSuiteIsolated}, CommandSHA256: h, EnvironmentSHA256: h, DirectorySHA256: h, TimeoutNanoseconds: budget - 2, StartNanoseconds: 2, EndNanoseconds: budget - 3, Reaped: true},
	}}
}

// suiteShaped converts a legacy fixture into the new source and shape.
func suiteShaped(m manifest, r nativeResult, phase string, hashes bool) (manifest, nativeResult) {
	m.Files = append(append([]sourceFile(nil), m.Files...), sourceFile{integrationSuiteSourceFile, strings.Repeat("a", 64)})
	r.SourceSHA256 = digest(manifestBytes(m))
	if r.SourceBeforeSHA256 != "" {
		r.SourceBeforeSHA256, r.SourceAfterSHA256 = r.SourceSHA256, r.SourceSHA256
	}
	ev := suiteConsumerEvidence(phase, r, m)
	records, _ := integrationSuiteCommands(phase, &ev)
	r.Commands = append(append([]commandRecord(nil), r.Commands[:len(r.Commands)-1]...), records...)
	if hashes {
		for range records[1:] {
			r.CommandSHA256 = append(r.CommandSHA256, strings.Repeat("d", 64))
		}
	}
	r.EnvironmentSHA256 = ev.Groups[0].EnvironmentSHA256
	r.IntegrationSuite = &ev
	if phase == "P04" {
		r.ReportSHA256 = nativeReportChecksum(r)
	}
	return m, r
}

func suiteP02Fixture() (manifest, nativeResult) {
	m := manifest{SchemaVersion: 1, Commit: strings.Repeat("a", 40), Dirty: true, Files: []sourceFile{{"go.mod", strings.Repeat("b", 64)}}}
	cases := checkresult.Registry("P02")
	for _, names := range cases {
		sort.Strings(names)
	}
	r := nativeResult{SchemaVersion: 1, Host: "local", OS: "windows", Arch: "amd64", OSVersion: "synthetic", Go: "go version go1.26.10 windows/amd64", PowerShell: "5.1", OpenSSH: "OpenSSH_for_Windows_synthetic", Commit: m.Commit, Dirty: m.Dirty, SourceSHA256: digest(manifestBytes(m)), Passed: true, Gate: gateResult{SchemaVersion: 1, Phase: "P02", Passed: true, Cases: cases}}
	r.Commands = append(r.Commands, commandRecord{[]string{"go", "mod", "verify"}, "<frozen-source>", true})
	for _, name := range []string{"syt", "syt-server", "checktests"} {
		pkg := "./cmd/" + name
		if name == "checktests" {
			pkg = "./tools/checktests"
		}
		r.Artifacts = append(r.Artifacts, artifact{name, strings.Repeat("c", 64)})
		r.Commands = append(r.Commands, commandRecord{[]string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "<private-binaries>/" + name, pkg}, "<frozen-source>", true})
	}
	r.Commands = append(r.Commands, commandRecord{[]string{"<private-binaries>/checktests", "-phase", "P02", "-json"}, "<frozen-source>", true}, commandRecord{append([]string{"go"}, nativeTestArgs()...), "<frozen-source>", true})
	return suiteShaped(m, r, "P02", false)
}

func suiteConsumerShapes(t *testing.T) {
	type fixture struct {
		m manifest
		r nativeResult
	}
	fixtures := map[string]fixture{}
	m, r := suiteP02Fixture()
	fixtures["P02"] = fixture{m, r}
	m, r = p03EvidenceFixture()
	m, r = suiteShaped(m, r, "P03", true)
	fixtures["P03"] = fixture{m, r}
	m, r = p04EvidenceFixture("darwin", "arm64")
	m, r = suiteShaped(m, r, "P04", true)
	fixtures["P04"] = fixture{m, r}
	for phase, f := range fixtures {
		good, _ := json.Marshal(f.r)
		if _, e := decodeResultForPlatform(good, f.m, true, f.r.OS, f.r.Arch); e != nil {
			t.Fatalf("%s orchestration shape rejected: %v", phase, e)
		}
		reportChange := func(v *nativeResult) {
			if phase == "P04" {
				v.ReportSHA256 = nativeReportChecksum(*v)
			}
		}
		mutations := map[string]func(*nativeResult){
			"old-single-command-shape": func(v *nativeResult) { v.IntegrationSuite = nil },
			"wrong-phase":              func(v *nativeResult) { v.IntegrationSuite.Phase = "P05" },
			"wrong-schema":             func(v *nativeResult) { v.IntegrationSuite.SchemaVersion = 2 },
			"wrong-commit":             func(v *nativeResult) { v.IntegrationSuite.Commit = strings.Repeat("f", 40) },
			"wrong-source":             func(v *nativeResult) { v.IntegrationSuite.SourceSHA256 = strings.Repeat("f", 64) },
			"wrong-os":                 func(v *nativeResult) { v.IntegrationSuite.OS = "plan9" },
			"wrong-privilege":          func(v *nativeResult) { v.IntegrationSuite.Privilege = "other" },
			"missing-group":            func(v *nativeResult) { v.IntegrationSuite.Groups = v.IntegrationSuite.Groups[:2] },
			"duplicate-root": func(v *nativeResult) {
				v.IntegrationSuite.Groups[1].Roots = append(v.IntegrationSuite.Groups[1].Roots, integrationSuiteIsolated)
			},
			"missing-root": func(v *nativeResult) { v.IntegrationSuite.Groups[1].Roots = v.IntegrationSuite.Groups[1].Roots[1:] },
			"unknown-root": func(v *nativeResult) { v.IntegrationSuite.Groups[1].Roots[0] = "TestUnknown" },
			"required-not-pass": func(v *nativeResult) {
				v.IntegrationSuite.Groups[1].NotPass = []string{checkresult.Registry(phase)[checkresult.IntegrationPackage][0]}
			},
			"selector-mismatch": func(v *nativeResult) { v.IntegrationSuite.Groups[2].Selector = "^(.*)$" },
			"per-group-reset": func(v *nativeResult) {
				v.IntegrationSuite.Groups[2].StartNanoseconds = integrationSuiteBudget.Nanoseconds() / 2
			},
			"budget-changed":       func(v *nativeResult) { v.IntegrationSuite.BudgetNanoseconds *= 2 },
			"deadline-over-budget": func(v *nativeResult) { v.IntegrationSuite.DeadlineNanoseconds += 1 },
			"output-over-cap":      func(v *nativeResult) { v.IntegrationSuite.OutputBytes = outputLimit + 1 },
			"unreaped":             func(v *nativeResult) { v.IntegrationSuite.Groups[2].Reaped = false },
			"nonzero-exit":         func(v *nativeResult) { v.IntegrationSuite.Groups[0].Exit = 1 },
			"command-mismatch":     func(v *nativeResult) { v.Commands[len(v.Commands)-1].Argv = append([]string(nil), nativeTestArgs()...) },
			"failed-command":       func(v *nativeResult) { v.Commands[len(v.Commands)-2].Passed = false },
			"environment-unbound":  func(v *nativeResult) { v.EnvironmentSHA256 = strings.Repeat("9", 64) },
			"oversized": func(v *nativeResult) {
				names := []string{}
				for i := 0; i < 700; i++ {
					names = append(names, checkresult.IntegrationPackage+"/"+strings.Repeat("p", 180)+string(rune('a'+i/26%26))+string(rune('a'+i%26))+strings.Repeat("q", i/676))
				}
				sort.Strings(names)
				v.IntegrationSuite.NestedPackages = names
			},
			"ps7-wrong-os": func(v *nativeResult) {
				v.IntegrationSuite.PS7SHA256 = strings.Repeat("7", 64)
				v.IntegrationSuite.OS = "darwin"
			},
			"unsorted-nested": func(v *nativeResult) { n := v.IntegrationSuite.NestedPackages; n[0], n[1] = n[1], n[0] },
		}
		for name, mutate := range mutations {
			var v nativeResult
			json.Unmarshal(good, &v)
			mutate(&v)
			reportChange(&v)
			raw, _ := json.Marshal(v)
			if _, e := decodeResultForPlatform(raw, f.m, true, f.r.OS, f.r.Arch); e == nil {
				t.Fatalf("%s %s accepted", phase, name)
			}
		}
		// New-shape evidence for a source without the orchestration is refused.
		legacy := f.m
		legacy.Files = legacy.Files[:len(legacy.Files)-1]
		if _, e := decodeResultForPlatform(good, legacy, true, f.r.OS, f.r.Arch); e == nil {
			t.Fatalf("%s orchestration evidence accepted for a legacy source", phase)
		}
	}
	// P05/P06 keep their original boundaries: orchestration evidence is foreign.
	m, r = p03EvidenceFixture()
	m.Phase = "P05"
	r.IntegrationSuite = &integrationSuiteEvidence{SchemaVersion: 1}
	raw, _ := json.Marshal(r)
	if _, e := decodeResult(raw, m, false); e == nil {
		t.Fatal("P05 accepted orchestration evidence")
	}
	// Windows binding: the record must carry exactly the profile-declared PS7.
	f := fixtures["P03"]
	p := syntheticProfile("windows-vm")
	p.PS7Executable, p.PS7SHA256 = `C:\Validation\ps7\pwsh.exe`, strings.Repeat("7", 64)
	bound := f.r
	bound.Host, bound.Profile, bound.ProfileSHA256 = p.Host, p.Host, profileDigest(p)
	bound.ToolchainSHA256, bound.EffectivePrivilege, bound.Elevated = strings.Repeat("c", 64), "elevated", true
	for _, value := range []string{p.PS7SHA256, "", strings.Repeat("8", 64)} {
		ev := *f.r.IntegrationSuite
		ev.PS7SHA256 = value
		bound.IntegrationSuite = &ev
		if (validateProfileResult(bound, p) == nil) != (value == p.PS7SHA256) {
			t.Fatal("Windows PS7 binding not exact", value)
		}
	}
	argv := strings.Join(remoteDispatcherArgvPS7("P03", "windows-vm", true, true), " ")
	if !strings.Contains(argv, "-supplemental-ps7-executable <pinned-ps7-executable> -supplemental-ps7-sha256 <pinned-ps7-sha256>") || strings.Contains(argv, "-p05-ps7") {
		t.Fatal("P03 dispatcher argv lacks the supplemental PS7 binding")
	}
	for _, o := range []options{
		{phase: "P03", host: "local", manifest: "m", nativeProfile: "windows-vm", profileSHA256: strings.Repeat("a", 64), expectedPrivilege: "elevated", toolchainSHA256: strings.Repeat("b", 64), remoteScriptSHA256: strings.Repeat("c", 64), suitePS7Executable: `C:\Validation\ps7\pwsh.exe`, suitePS7SHA256: strings.Repeat("d", 64)},
	} {
		if validateOptionsBinding(o) != nil {
			t.Fatal("declared supplemental PS7 binding refused")
		}
		for name, mutate := range map[string]func(*options){"phase": func(v *options) { v.phase = "P05" }, "no-profile": func(v *options) {
			v.nativeProfile = ""
			v.profileSHA256 = ""
			v.expectedPrivilege = ""
			v.toolchainSHA256 = ""
			v.remoteScriptSHA256 = ""
		}, "hash": func(v *options) { v.suitePS7SHA256 = "x" }, "path": func(v *options) { v.suitePS7Executable = `C:\Validation\ps7\powershell.exe` }, "mixed": func(v *options) {
			v.ps7Executable = `C:\Validation\ps7\pwsh.exe`
			v.ps7SHA256 = strings.Repeat("d", 64)
		}} {
			v := o
			mutate(&v)
			if validateOptionsBinding(v) == nil {
				t.Fatal("unsafe supplemental PS7 binding accepted", name)
			}
		}
	}
}
