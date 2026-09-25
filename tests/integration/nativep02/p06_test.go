package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/tui"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func p06ConsumerFixture(t *testing.T) (nativeResult, manifest) {
	t.Helper()
	r, m := p05ConsumerFixture(t)
	m.Phase = "P06"
	p := r.P05Fixture
	r.P06Fixture = &p06FixtureProof{SchemaVersion: 1, OS: r.OS, Arch: r.Arch, AutomatedTerminal: "POSIX-PTY", OpenSSHVersion: r.OpenSSH, AutomatedSettings: "TERM=xterm;120x24;owned-console;redirected-stdio;default-No;explicit-y;dark-TUI", DesktopStatus: "UNVERIFIED", DesktopProduct: "unknown", DesktopVersion: "unknown", ClipboardSettings: "unknown", TitleSettings: "unknown", IntegrationSettings: "unknown", Publisher: p.Publisher, BootstrapURL: p.BootstrapURL, Launcher: p.Launcher, LauncherSHA256: p.LauncherSHA256, Script: p.Script, Manifest: p.Manifest, Signature: p.Signature, Modulus: p.Modulus, Exponent: p.Exponent, Bindings: p.Bindings, Shells: p.Shells, Cases: []string{"redirected-bootstrap-Chinese-consent-to-TUI", "B-exact-raw-SSH", "C-standard-SSH-native-PTY-fixture", "F10-stop-restoration-owned-cleanup"}, Stop: &p06StopProof{1, 100000, 100 << 20, 64 << 20, 16 << 20, 1 << 20, 3, 5, true, true, true, true}}
	r.P05Fixture = nil
	r.Commands = p06ExpectedCommands()
	r.CommandSHA256 = nil
	for range r.Commands {
		r.CommandSHA256 = append(r.CommandSHA256, strings.Repeat("c", 64))
	}
	r.TestBinaries = []artifact{{"integration.test", strings.Repeat("c", 64)}, {"e2e.test", strings.Repeat("c", 64)}, {"native.test", strings.Repeat("c", 64)}}
	registry := checkresult.Registry("P06")
	for _, names := range registry {
		sort.Strings(names)
	}
	r.Gate = gateResult{SchemaVersion: 1, Phase: "P06", Passed: true, Cases: registry}
	r.NativeCases = append([]string(nil), nativeRequiredPhase("P06")[checkresult.NativePackage]...)
	sort.Strings(r.NativeCases)
	r.SourceSHA256 = digest(manifestBytes(m))
	r.SourceBeforeSHA256 = r.SourceSHA256
	r.SourceAfterSHA256 = r.SourceSHA256
	r.ReportSHA256 = nativeReportChecksum(r)
	if validateP06NativeResult(r, m) != nil {
		t.Fatal("positive P06 bound fixture rejected")
	}
	return r, m
}
func TestP06ProofRejectsForgedIncompleteOrStaleEvidence(t *testing.T) {
	r, m := p06ConsumerFixture(t)
	original, _ := json.Marshal(r)
	for name, mutate := range map[string]func(*nativeResult){
		"missing-stop":                  func(r *nativeResult) { r.P06Fixture.Stop = nil },
		"false-admission":               func(r *nativeResult) { r.P06Fixture.Stop.NewChannelRefused = false },
		"sentinel-present":              func(r *nativeResult) { r.P06Fixture.Stop.SentinelAbsent = false },
		"slow-admission":                func(r *nativeResult) { r.P06Fixture.Stop.AdmissionMilliseconds = 1001 },
		"slow-cleanup":                  func(r *nativeResult) { r.P06Fixture.Stop.StopMilliseconds = 5001 },
		"no-rss":                        func(r *nativeResult) { r.P06Fixture.Stop.ResidentBytes = 0 },
		"heap-as-rss-budget":            func(r *nativeResult) { r.P06Fixture.Stop.ResidentBytes = 257 << 20 },
		"too-few-events":                func(r *nativeResult) { r.P06Fixture.Stop.Events = 99999 },
		"not-100MiB":                    func(r *nativeResult) { r.P06Fixture.Stop.OutputBytes = 99 << 20 },
		"store-just-over-runtime-limit": func(r *nativeResult) { r.P06Fixture.Stop.StoreBytes = uint64(activity.MaxBytes) + 1 },
		"view-just-over-runtime-limit":  func(r *nativeResult) { r.P06Fixture.Stop.ViewBytes = uint64(tui.MaxViewBytes) + 1 },
		"unbounded-view":                func(r *nativeResult) { r.P06Fixture.Stop.ViewBytes = 3 << 20 },
		"forged-terminal":               func(r *nativeResult) { r.P06Fixture.DesktopStatus = "VERIFIED" },
		"wrong-ssh":                     func(r *nativeResult) { r.P06Fixture.OpenSSHVersion = "forged" },
		"wrong-settings":                func(r *nativeResult) { r.P06Fixture.AutomatedSettings = "default" },
		"wrong-binary":                  func(r *nativeResult) { r.P06Fixture.Bindings[0].SHA256 = strings.Repeat("d", 64) },
		"stale-source":                  func(r *nativeResult) { r.SourceAfterSHA256 = strings.Repeat("d", 64) },
		"bad-command":                   func(r *nativeResult) { r.Commands[0].Argv = []string{"echo", "pass"} },
		"wrong-package":                 func(r *nativeResult) { r.Gate.Cases = map[string][]string{"wrong": r.NativeCases} },
		"missing-root":                  func(r *nativeResult) { r.NativeCases = r.NativeCases[1:] },
		"duplicate-root":                func(r *nativeResult) { r.NativeCases = append(r.NativeCases, r.NativeCases[0]) },
		"failed-envelope":               func(r *nativeResult) { r.Passed = false },
	} {
		t.Run(name, func(t *testing.T) {
			var candidate nativeResult
			if json.Unmarshal(original, &candidate) != nil {
				t.Fatal("clone")
			}
			mutate(&candidate)
			candidate.ReportSHA256 = nativeReportChecksum(candidate)
			if validateP06NativeResult(candidate, m) == nil {
				t.Fatal("forged evidence admitted")
			}
		})
	}
	if decodeResult := func() error { _, e := decodeResultForPlatform(original, m, true, "darwin", "arm64"); return e }(); decodeResult != nil {
		t.Fatal(decodeResult)
	}
}
func TestP06ClosedBoundedProofReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proof")
	for _, raw := range []string{`{"schema_version":1,"schema_version":1}`, `{"unknown":true}`, `{} {}`, strings.Repeat("x", 201<<10)} {
		if os.WriteFile(path, []byte(raw), 0600) != nil {
			t.Fatal("fixture")
		}
		if _, e := readP06Fixture(path); e == nil {
			t.Fatal("invalid proof decoded")
		}
	}
}

func TestP06StopRequiredFieldsAndImmutableEvidence(t *testing.T) {
	r, m := p06ConsumerFixture(t)
	raw, _ := json.Marshal(r)
	var envelope map[string]json.RawMessage
	json.Unmarshal(raw, &envelope)
	var fixture map[string]json.RawMessage
	json.Unmarshal(envelope["p06_fixture"], &fixture)
	var fields map[string]json.RawMessage
	json.Unmarshal(fixture["stop"], &fields)
	for name, value := range fields {
		for _, null := range []bool{false, true} {
			if null {
				fields[name] = json.RawMessage("null")
			} else {
				delete(fields, name)
			}
			fixture["stop"], _ = json.Marshal(fields)
			envelope["p06_fixture"], _ = json.Marshal(fixture)
			candidate, _ := json.Marshal(envelope)
			if _, e := decodeResultForPlatform(candidate, m, true, r.OS, r.Arch); e == nil {
				t.Fatal("missing/null embedded stop field admitted", name, null)
			}
			fields[name] = value
		}
	}
	fields["unknown"] = json.RawMessage("true")
	fixture["stop"], _ = json.Marshal(fields)
	envelope["p06_fixture"], _ = json.Marshal(fixture)
	candidate, _ := json.Marshal(envelope)
	if _, e := decodeResultForPlatform(candidate, m, true, r.OS, r.Arch); e == nil {
		t.Fatal("unknown embedded stop field admitted")
	}
	path := filepath.Join(t.TempDir(), "immutable")
	if preserveP06Evidence(path, []byte("first")) != nil || preserveP06Evidence(path, []byte("second")) == nil {
		t.Fatal("immutable evidence overwritten")
	}
	content, _ := os.ReadFile(path)
	if string(content) != "first" {
		t.Fatal("prior evidence changed")
	}
	link := filepath.Join(filepath.Dir(path), "link")
	if os.Symlink(path, link) == nil && preserveP06Evidence(link, []byte("third")) == nil {
		t.Fatal("evidence symlink overwritten")
	}
}

func TestP06RemotePortableModesActuallyStaged(t *testing.T) {
	root := t.TempDir()
	raw := []byte("synthetic owned source")
	if os.WriteFile(filepath.Join(root, "source.go"), raw, 0644) != nil {
		t.Fatal("source fixture")
	}
	for _, phase := range []string{"P05", "P06", "P02", "unknown"} {
		local := t.TempDir()
		m := manifest{Phase: phase, SchemaVersion: 1, Commit: strings.Repeat("a", 40), Dirty: true, Files: []sourceFile{{"source.go", digest(raw)}}}
		e := stageNativeModes(root, local, m)
		path := filepath.Join(local, "modes.json")
		if phase == "unknown" {
			if e == nil {
				t.Fatal("unknown phase staged side effects")
			}
			if _, e = os.Stat(path); !os.IsNotExist(e) {
				t.Fatal("unknown phase side effect")
			}
			continue
		}
		if e != nil {
			t.Fatal("portable modes staging failed", phase, e)
		}
		if phase == "P02" {
			if _, e = os.Stat(path); !os.IsNotExist(e) {
				t.Fatal("P02 scope changed")
			}
			continue
		}
		modes, e := readP05Modes(path, m)
		if e != nil || len(modes) != 1 || modes[0].Path != "source.go" || modes[0].SHA256 != digest(raw) || modes[0].Executable {
			t.Fatal("P05/P06 transfer modes absent or incorrectly bound", phase, e)
		}
	}
}

func TestP06RemoteModesBindOriginalSource(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "source.go")
	raw := []byte("synthetic mode binding")
	if os.WriteFile(path, raw, 0644) != nil {
		t.Fatal("source fixture")
	}
	for _, phase := range []string{"P05", "P06"} {
		m := manifest{Phase: phase, SchemaVersion: 1, Commit: strings.Repeat("a", 40), Files: []sourceFile{{"source.go", digest(raw)}}}
		expected, e := p05SourceModes(root, m)
		if e != nil || verifyReturnedNativeModes(root, m, expected) != nil {
			t.Fatal("positive original mode binding", phase)
		}
		wrong := append([]p05SourceMode(nil), expected...)
		wrong[0].Executable = !wrong[0].Executable
		if verifyReturnedNativeModes(root, m, wrong) == nil {
			t.Fatal("remote self-consistent wrong modes admitted", phase)
		}
		if runtime.GOOS == "windows" {
			// Windows regular-file attributes have no POSIX executable bit.
			// Both returned-mode mismatch checks above still run; the portable
			// original-source claim is distinct from native NTFS permissions.
			t.Log("Windows portable returned-mode mismatch refused; physical POSIX chmod mutation applies to Unix")
			continue
		}
		if os.Chmod(path, 0755) != nil {
			t.Fatal("mode fixture mutation")
		}
		if verifyReturnedNativeModes(root, m, expected) == nil {
			t.Fatal("local source mode mutation admitted", phase)
		}
		if os.Chmod(path, 0644) != nil {
			t.Fatal("mode restore")
		}
	}
}

func TestP06StagedLinuxModePreflight(t *testing.T) {
	root := t.TempDir()
	raw := []byte("synthetic Linux mode preflight")
	if os.WriteFile(filepath.Join(root, "source.go"), raw, 0644) != nil {
		t.Fatal("fixture")
	}
	for _, phase := range []string{"P06", "P03", "P04", "unknown"} {
		runtimeDir := t.TempDir()
		m := manifest{Phase: phase, SchemaVersion: 1, Commit: strings.Repeat("a", 40), Files: []sourceFile{{"source.go", digest(raw)}}}
		e := stageLinuxModes(root, runtimeDir, m)
		path := filepath.Join(runtimeDir, "linux.json.modes.json")
		if phase == "unknown" {
			if e == nil {
				t.Fatal("unknown Linux mode phase admitted")
			}
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		if phase != "P06" {
			if _, e = os.Stat(path); !os.IsNotExist(e) {
				t.Fatal("P03/P04 mode scope changed")
			}
			continue
		}
		modes, e := readP05Modes(path, m)
		if e != nil || verifyP05Modes(root, modes, m) != nil {
			t.Fatal("P06 staged manifest mode contract missing", e)
		}
	}
}

func TestP06ClosedValidationReasons(t *testing.T) {
	for _, reason := range []evidenceReason{"p06-top-envelope", "p06-checksum", "p06-gate", "p06-cardinality", "p06-source-epoch", "p06-privilege", "p06-fixture", "p06-modes", "p06-native-cases", "p06-script", "p06-artifacts", "p06-test-binaries", "p06-hashes", "p06-commands", "p06-stop"} {
		e := rejectEvidence(reason)
		if !errors.Is(e, errEvidence) || rejectedEvidenceReason(e) != reason {
			t.Fatal("binding")
		}
	}
	e := rejectEvidence("synthetic-secret")
	if !errors.Is(e, errEvidence) || rejectedEvidenceReason(e) != reasonUnknown || strings.Contains(e.Error(), "synthetic-secret") {
		t.Fatal("unknown reason")
	}
	r, m := p06ConsumerFixture(t)
	r.P06Fixture.Stop.SentinelAbsent = false
	r.ReportSHA256 = nativeReportChecksum(r)
	if e := validateP06NativeResult(r, m); !errors.Is(e, errEvidence) || rejectedEvidenceReason(e) != "p06-stop" {
		t.Fatal("original predicate changed", e)
	}
}

func TestP06RejectedFailureSidecars(t *testing.T) {
	r, _ := p06ConsumerFixture(t)
	r.P06Fixture = nil
	if validateProfileResult(r, hostProfile{PS7Executable: `C:\synthetic\pwsh.exe`, PS7SHA256: strings.Repeat("a", 64)}) == nil {
		t.Fatal("missing P06 fixture accepted after diagnostics")
	}
	root := t.TempDir()
	reportPath := filepath.Join(root, "rejected-report.json")
	stderrPath := filepath.Join(root, "rejected-stderr.txt")
	original := []byte(`{"passed":false,"p06_fixture":null}`)
	raw := bytes.Repeat([]byte("synthetic assertion\n"), p06FailureOutputLimit)
	if e := writeRejectedP06Sidecars(reportPath, stderrPath, original, raw); e != nil {
		t.Fatal(e)
	}
	got, e := os.ReadFile(reportPath)
	if e != nil || !bytes.Equal(got, original) {
		t.Fatal("failed report changed")
	}
	diag, e := os.ReadFile(stderrPath)
	if e != nil || len(diag) > p06FailureOutputLimit+64 || !bytes.HasPrefix(diag, []byte("P06_SYNTHETIC_COMMAND_OUTPUT_TRUNCATED=true\n")) || !bytes.Equal(diag[len("P06_SYNTHETIC_COMMAND_OUTPUT_TRUNCATED=true\n"):], raw[len(raw)-p06FailureOutputLimit:]) {
		t.Fatal("unbounded or altered diagnostic")
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{reportPath, stderrPath} {
			i, e := os.Stat(p)
			if e != nil || i.Mode().Perm() != 0600 {
				t.Fatal("failure sidecar permissions")
			}
		}
	}
	if writeRejectedP06Sidecars(reportPath, stderrPath, []byte("replacement"), nil) == nil {
		t.Fatal("immutable failure overwritten")
	}
	got, _ = os.ReadFile(reportPath)
	if !bytes.Equal(got, original) {
		t.Fatal("original failure lost")
	}
	if preserveRejectedP06Run(t.Context(), root, filepath.Join(root, "outside.json"), "syt-p02-"+strings.Repeat("a", 24), original, raw) == nil {
		t.Fatal("non-evidence output accepted")
	}
	if preserveRejectedP06Run(t.Context(), root, reportPath, "../escape", original, raw) == nil {
		t.Fatal("unsafe run path accepted")
	}
	if writeRejectedP06Sidecars(filepath.Join(root, "oversized.json"), filepath.Join(root, "oversized.txt"), make([]byte, outputLimit+1), nil) == nil {
		t.Fatal("oversized report accepted")
	}
	small := boundedP06CommandOutput([]byte("synthetic assertion"))
	if !bytes.Equal(small, []byte("P06_SYNTHETIC_COMMAND_OUTPUT_TRUNCATED=false\nsynthetic assertion")) {
		t.Fatal("short assertion changed")
	}
}
