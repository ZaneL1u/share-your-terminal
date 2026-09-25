package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func p03EvidenceFixture() (manifest, nativeResult) {
	m := manifest{Phase: "P03", SchemaVersion: 1, Commit: strings.Repeat("a", 40), Dirty: true, Files: []sourceFile{{"go.mod", strings.Repeat("b", 64)}, {"tests/integration/nativep02/remote.ps1", strings.Repeat("c", 64)}}}
	cases := checkresult.Registry("P03")
	for _, names := range cases {
		sort.Strings(names)
	}
	r := nativeResult{SchemaVersion: 1, Host: "local", OS: "windows", Arch: "amd64", OSVersion: "synthetic", Go: "go version go1.26.10 windows/amd64", PowerShell: "5.1", OpenSSH: "OpenSSH_for_Windows_synthetic", Privilege: "TokenElevation=true;TokenElevationType=1;effective_admin=true;ordinary_user_unverified", Commit: m.Commit, Dirty: m.Dirty, SourceSHA256: digest(manifestBytes(m)), Passed: true, Gate: gateResult{SchemaVersion: 1, Phase: "P03", Passed: true, Cases: cases}, DispatcherSHA256: strings.Repeat("c", 64), EnvironmentSHA256: strings.Repeat("c", 64), InvocationSHA256: strings.Repeat("c", 64), WorkingDirectorySHA256: strings.Repeat("c", 64)}
	p02 := gateResult{SchemaVersion: 1, Phase: "P02", Passed: true, Cases: checkresult.Registry("P02")}
	for _, names := range p02.Cases {
		sort.Strings(names)
	}
	r.P02Gate = &p02
	r.SourceBeforeSHA256 = r.SourceSHA256
	r.SourceAfterSHA256 = r.SourceSHA256
	r.Commands = append(r.Commands, commandRecord{[]string{"go", "mod", "verify"}, "<frozen-source>", true})
	for _, name := range []string{"syt", "syt-server", "checktests"} {
		pkg := "./cmd/" + name
		if name == "checktests" {
			pkg = "./tools/checktests"
		}
		r.Artifacts = append(r.Artifacts, artifact{name, strings.Repeat("c", 64)})
		r.Commands = append(r.Commands, commandRecord{[]string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "<private-binaries>/" + name, pkg}, "<frozen-source>", true})
	}
	for _, name := range []string{"integration", "native"} {
		r.TestBinaries = append(r.TestBinaries, artifact{name + ".test", strings.Repeat("c", 64)})
		r.Commands = append(r.Commands, commandRecord{[]string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/" + name + ".test", "./tests/" + name}, "<frozen-source>", true})
	}
	r.Commands = append(r.Commands, commandRecord{[]string{"<private-binaries>/checktests", "-phase", "P03", "-test-binary", "<private-binaries>/integration.test", "-json"}, "<frozen-source>", true}, commandRecord{[]string{"go", "tool", "test2json", "-t", "-p", "github.com/ZaneL1u/share-your-terminal/tests/native", "<private-binaries>/native.test", "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=" + nativeRootPattern(nativeRequiredPhase("P03"))}, "<frozen-source>", true}, commandRecord{[]string{"<private-binaries>/checktests", "-phase", "P02", "-json"}, "<frozen-source>", true}, commandRecord{append([]string{"go"}, nativeTestArgsPhase("P03")...), "<frozen-source>", true})
	r.NativeCases = append([]string(nil), nativeRequired()["github.com/ZaneL1u/share-your-terminal/tests/native"]...)
	sort.Strings(r.NativeCases)
	for range 10 {
		r.CommandSHA256 = append(r.CommandSHA256, strings.Repeat("d", 64))
	}
	return m, r
}
func TestP03ReturnedEvidenceStrict(t *testing.T) {
	m, r := p03EvidenceFixture()
	good, _ := json.Marshal(r)
	if _, e := decodeResult(good, m, true); e != nil {
		t.Fatal(e)
	}
	changes := map[string]func(*nativeResult){"wrong-patch": func(r *nativeResult) { r.Go = "go version go1.26.6 windows/amd64" }, "decorated-version": func(r *nativeResult) { r.Go = "prefix " + r.Go }, "duplicate-version": func(r *nativeResult) { r.Go += "\n" + r.Go }, "missing-p02": func(r *nativeResult) { r.P02Gate = nil }, "stale-p02-registry": func(r *nativeResult) { r.P02Gate.Cases = map[string][]string{} }, "wrong-p02-phase": func(r *nativeResult) { r.P02Gate.Phase = "P03" }, "failed-p02": func(r *nativeResult) { r.P02Gate.Passed = false }, "wrong-p02-command": func(r *nativeResult) { r.Commands[8].Argv = []string{"echo", "pass"} }, "missing-before": func(r *nativeResult) { r.SourceBeforeSHA256 = "" }, "missing-after": func(r *nativeResult) { r.SourceAfterSHA256 = "" }, "missing-test-binary": func(r *nativeResult) { r.TestBinaries = nil }, "duplicate-artifact": func(r *nativeResult) { r.Artifacts[1] = r.Artifacts[0] }, "missing-native-root": func(r *nativeResult) { r.NativeCases = r.NativeCases[1:] }, "unexpected-native-case": func(r *nativeResult) { r.NativeCases = append(r.NativeCases, "TestUnexpected") }, "missing-canonical-root": func(r *nativeResult) { r.Gate.Cases = map[string][]string{} }, "wrong-phase": func(r *nativeResult) { r.Gate.Phase = "P02" }, "wrong-commit": func(r *nativeResult) { r.Commit = strings.Repeat("e", 40) }, "wrong-dirty": func(r *nativeResult) { r.Dirty = false }, "wrong-source": func(r *nativeResult) { r.SourceSHA256 = strings.Repeat("e", 64) }, "missing-argv": func(r *nativeResult) { r.CommandSHA256 = nil }, "missing-invocation": func(r *nativeResult) { r.InvocationSHA256 = "" }, "missing-cwd": func(r *nativeResult) { r.WorkingDirectorySHA256 = "" }, "missing-env": func(r *nativeResult) { r.EnvironmentSHA256 = "" }, "missing-dispatcher": func(r *nativeResult) { r.DispatcherSHA256 = "" }, "wrong-go-os": func(r *nativeResult) { r.Go = "go version go1.26.10 linux/arm64" }, "wrong-arch": func(r *nativeResult) { r.Arch = "arm64" }, "failed-command": func(r *nativeResult) { r.Commands[7].Passed = false }, "nonhex-artifact": func(r *nativeResult) { r.TestBinaries[0].SHA256 = strings.Repeat("z", 64) }}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			var changed nativeResult
			json.Unmarshal(good, &changed)
			change(&changed)
			raw, _ := json.Marshal(changed)
			if _, e := decodeResult(raw, m, true); e == nil {
				t.Fatal("invalid source-bound P03 result accepted")
			}
		})
	}
	for _, raw := range [][]byte{good[:len(good)-1], append(good, '{'), append(append([]byte(nil), good[:len(good)-1]...), []byte(`,"unknown":true}`)...)} {
		if _, e := decodeResult(raw, m, true); e == nil {
			t.Fatal("partial/unknown evidence accepted")
		}
	}
}
func TestP03MatrixSourceIdentity(t *testing.T) {
	m, r := p03EvidenceFixture()
	dir := t.TempDir()
	file := filepath.Join(dir, "report.json")
	raw, _ := json.Marshal(r)
	os.WriteFile(file, raw, 0600)
	if _, e := readNative(file, m, "windows", "amd64"); e != nil {
		t.Fatal(e)
	}
	changed := m
	changed.Commit = strings.Repeat("f", 40)
	if _, e := readNative(file, changed, "windows", "amd64"); e == nil {
		t.Fatal("matrix accepted stale commit")
	}
	changed = m
	changed.Dirty = false
	if _, e := readNative(file, changed, "windows", "amd64"); e == nil {
		t.Fatal("matrix accepted stale dirty metadata")
	}
	changed = m
	changed.Files = []sourceFile{{"go.mod", strings.Repeat("e", 64)}}
	if _, e := readNative(file, changed, "windows", "amd64"); e == nil {
		t.Fatal("matrix accepted stale source")
	}
	if _, e := readNative(file, m, "linux", "arm64"); e == nil {
		t.Fatal("matrix accepted wrong native OS")
	}
}
func TestPhaseSpecificExclusion(t *testing.T) {
	for _, path := range []string{"docs/testing/p03-execution.md", "docs/testing/p03-native-macos.json", "docs/testing/p03-native-windows.json", "docs/testing/p03-native-linux.json"} {
		if !excludedPhase(path, "P03") || excludedPhase(path, "P02") {
			t.Fatal("phase exclusion changed", path)
		}
	}
	for _, path := range []string{"docs/testing/p03-lifecycle-repair.md", "docs/testing/other.json", "tests/integration/controller_test.go", "docs/testing/p02-identity-relay.md"} {
		if excludedPhase(path, "P03") {
			t.Fatal("authored/historical source excluded", path)
		}
	}
}

func TestP03CoordinatedSupplementalOrdering(t *testing.T) {
	m, r := p03EvidenceFixture()
	r.Host = "windows-legacy"
	r.Profile = "windows-legacy"
	r.ProfileSHA256 = strings.Repeat("c", 64)
	r.ScriptSHA256 = strings.Repeat("c", 64)
	r.Commands = append(r.Commands,
		commandRecord{remoteDispatcherArgv("P03", r.Host), "<protected-run-directory>", true},
		coordinatedHelperRecords()[0],
		coordinatedHelperRecords()[1])
	for _, name := range []string{"nativep02.exe", "remote.ps1", "same-session-macos-controller"} {
		r.Artifacts = append(r.Artifacts, artifact{name, strings.Repeat("c", 64)})
	}
	r.SameSessionControllers = []string{"macos", "windows-legacy", "one target"}
	path := filepath.Join(t.TempDir(), "windows.json")
	write := func(r nativeResult) {
		t.Helper()
		raw, e := json.Marshal(r)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(r)
	if _, e := readNative(path, m, "windows", "amd64"); e != nil {
		t.Fatal("updated supplemental command offset rejected coordinated Windows proof", e)
	}
	// It must be command 8 before extended suite 9 and coordination 10..12.
	r.Commands[8], r.Commands[9] = r.Commands[9], r.Commands[8]
	write(r)
	if _, e := readNative(path, m, "windows", "amd64"); e == nil {
		t.Fatal("misordered Windows supplemental command accepted")
	}
}

func TestP05PhaseSelectorClosure(t *testing.T) {
	if manifestPhase(manifest{Phase: "P05"}) != "P05" || excludedPhase("docs/testing/p05-bootstrap.md", "P05") {
		t.Fatal("P05 source selector")
	}
	builds := nativeTestBuilds("P05")
	if len(builds) != 2 || builds[0].name != "bootstrap" || builds[1].name != "native" || !builds[0].race || !builds[1].race {
		t.Fatal("P05 paired build closure")
	}
	if nativeRootPattern(checkresult.Registry("P05")) != "^(TestP05BootstrapTrust|TestP05CacheLease|TestP05Consent|TestP05NativeOneLine|TestP05TestPublisherGuard)$" {
		t.Fatal("P05 required root registry")
	}
}

func TestVerificationWaveBinding(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git fixture: %v", err)
		}
		return strings.TrimSpace(string(raw))
	}
	git("init", "-q")
	git("-c", "user.name=synthetic", "-c", "user.email=synthetic@example.invalid", "commit", "--allow-empty", "-qm", "fixture")
	revision := git("rev-parse", "HEAD")
	wave := "verify-" + strings.Repeat("a", 32)
	directory := filepath.Join(root, ".git", "spec-autonomous", "runs", "run-"+strings.Repeat("b", 32), wave)
	if os.MkdirAll(filepath.Dir(directory), 0700) != nil || controller.PrivateDirectory(directory) != nil {
		t.Fatal("wave fixture")
	}
	good := verificationWave{1, "worker", revision, root, directory}
	write := func(metadata verificationWave) {
		raw, _ := json.Marshal(metadata)
		if os.WriteFile(filepath.Join(directory, "wave.json"), raw, 0600) != nil {
			t.Fatal("metadata fixture")
		}
	}
	set := func() {
		for key, value := range map[string]string{"SA_VERIFY_OUTPUT_DIR": directory, "SA_VERIFY_WAVE_ID": wave, "SA_VERIFY_STAGE": "worker", "SA_VERIFY_REVISION": revision, "SA_VERIFY_CHECKOUT": root} {
			t.Setenv(key, value)
		}
		write(good)
	}
	o := options{phase: "P06", host: "local", source: root, verifyWave: true}
	set()
	resolved, err := resolveVerifyWave(context.Background(), o)
	if err != nil || resolved.output != filepath.Join(directory, "macos.json") {
		t.Fatal("valid engine wave refused")
	}
	before, _ := os.ReadFile(filepath.Join(directory, "wave.json"))
	t.Run("engine-checkout-dot", func(t *testing.T) {
		set()
		dotted := root + string(filepath.Separator) + "."
		t.Setenv("SA_VERIFY_CHECKOUT", dotted)
		metadata := good
		metadata.Checkout = dotted
		write(metadata)
		if _, err := resolveVerifyWave(context.Background(), o); err != nil {
			t.Fatal("actual engine checkout spelling refused")
		}
	})
	for _, stage := range []string{"worker", "combined", "phase", "post-hook", "milestone"} {
		t.Run("stage-"+stage, func(t *testing.T) {
			set()
			t.Setenv("SA_VERIFY_STAGE", stage)
			metadata := good
			metadata.Stage = stage
			write(metadata)
			if _, err := resolveVerifyWave(context.Background(), o); err != nil {
				t.Fatal("engine stage rejected")
			}
		})
	}
	for _, key := range []string{"SA_VERIFY_OUTPUT_DIR", "SA_VERIFY_WAVE_ID", "SA_VERIFY_STAGE", "SA_VERIFY_REVISION", "SA_VERIFY_CHECKOUT"} {
		t.Run("missing-"+key, func(t *testing.T) {
			set()
			t.Setenv(key, "")
			if _, err := resolveVerifyWave(context.Background(), o); err == nil {
				t.Fatal("missing variable accepted")
			}
		})
	}
	for _, key := range []string{"SA_VERIFY_OUTPUT_DIR", "SA_VERIFY_WAVE_ID", "SA_VERIFY_STAGE", "SA_VERIFY_REVISION", "SA_VERIFY_CHECKOUT"} {
		t.Run("wrong-"+key, func(t *testing.T) {
			set()
			t.Setenv(key, "wrong")
			if _, err := resolveVerifyWave(context.Background(), o); err == nil {
				t.Fatal("mismatch accepted")
			}
		})
	}
	for _, field := range []string{"schema", "stage", "revision", "checkout", "directory"} {
		t.Run("manifest-"+field, func(t *testing.T) {
			set()
			metadata := good
			switch field {
			case "schema":
				metadata.SchemaVersion = 2
			case "stage":
				metadata.Stage = "combined"
			case "revision":
				metadata.Revision = strings.Repeat("0", 40)
			case "checkout":
				metadata.Checkout = filepath.Dir(root)
			case "directory":
				metadata.OutputDirectory = filepath.Dir(directory)
			}
			write(metadata)
			if _, err := resolveVerifyWave(context.Background(), o); err == nil {
				t.Fatal("manifest mismatch accepted")
			}
		})
	}
	t.Run("oversized-metadata", func(t *testing.T) {
		set()
		path := filepath.Join(directory, "wave.json")
		if os.WriteFile(path, bytes.Repeat([]byte(" "), 16385), 0600) != nil {
			t.Fatal("fixture")
		}
		if _, err := resolveVerifyWave(context.Background(), o); err == nil {
			t.Fatal("oversize metadata accepted")
		}
	})
	t.Run("nonregular-metadata", func(t *testing.T) {
		set()
		path := filepath.Join(directory, "wave.json")
		if os.Remove(path) != nil || os.Mkdir(path, 0700) != nil {
			t.Fatal("fixture")
		}
		if _, err := resolveVerifyWave(context.Background(), o); err == nil {
			t.Fatal("directory metadata accepted")
		}
		if os.Remove(path) != nil {
			t.Fatal("fixture cleanup")
		}
	})
	t.Run("explicit-selector", func(t *testing.T) {
		set()
		bad := o
		bad.output = filepath.Join(directory, "else.json")
		if _, err := resolveVerifyWave(context.Background(), bad); err == nil {
			t.Fatal("contradictory selector accepted")
		}
	})
	t.Run("arbitrary-run", func(t *testing.T) {
		set()
		other := filepath.Join(root, ".git", "spec-autonomous", "runs", "arbitrary", wave)
		if os.MkdirAll(other, 0700) != nil {
			t.Fatal("fixture")
		}
		metadata := good
		metadata.OutputDirectory = other
		raw, _ := json.Marshal(metadata)
		os.WriteFile(filepath.Join(other, "wave.json"), raw, 0600)
		t.Setenv("SA_VERIFY_OUTPUT_DIR", other)
		if _, err := resolveVerifyWave(context.Background(), o); err == nil {
			t.Fatal("non-engine run accepted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		set()
		link := filepath.Join(root, "alias")
		if err := os.Symlink(directory, link); err != nil {
			t.Fatal("required symlink fixture", err)
		}
		t.Setenv("SA_VERIFY_OUTPUT_DIR", link)
		if _, err := resolveVerifyWave(context.Background(), o); err == nil {
			t.Fatal("symlink accepted")
		}
	})
	t.Run("matrix-isolation", func(t *testing.T) {
		set()
		matrix := o
		matrix.host = "matrix"
		matrix.windowsHost = "windows-vm"
		r, err := resolveVerifyWave(context.Background(), matrix)
		if err != nil || r.output != filepath.Join(directory, "matrix.json") || r.linuxOutput != filepath.Join(directory, "linux.json") || r.macosReport != filepath.Join(directory, "macos.json") || r.windowsReport != filepath.Join(directory, "windows.json") {
			t.Fatal("matrix wave mapping")
		}
		if ignoredOutput(context.Background(), root, filepath.Join(filepath.Dir(directory), "other", "macos.json")) {
			t.Fatal("other wave authorized")
		}
	})
	t.Run("duplicate-family", func(t *testing.T) {
		set()
		path := filepath.Join(directory, "macos.json.failed-step.json")
		if os.WriteFile(path, []byte("synthetic"), 0600) != nil {
			t.Fatal("fixture")
		}
		if _, err := resolveVerifyWave(context.Background(), o); err == nil {
			t.Fatal("failed invocation overwritten")
		}
		os.Remove(path)
	})
	set()
	after, _ := os.ReadFile(filepath.Join(directory, "wave.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("engine metadata modified")
	}
}
