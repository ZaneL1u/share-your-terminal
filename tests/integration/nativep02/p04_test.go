package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

func p04EvidenceFixture(osName, arch string) (manifest, nativeResult) {
	m, r := p03EvidenceFixture()
	m.Phase = "P04"
	r.P02Gate = nil
	m.Files = append(m.Files, sourceFile{"tests/integration/nativep02/remote.ps1", strings.Repeat("c", 64)})
	r.OS = osName
	r.Arch = arch
	r.Go = "go version go1.26.10 " + osName + "/" + arch
	r.SourceSHA256 = digest(manifestBytes(m))
	r.SourceBeforeSHA256 = r.SourceSHA256
	r.SourceAfterSHA256 = r.SourceSHA256
	r.ScriptSHA256 = strings.Repeat("c", 64)
	r.Commands = p04ExpectedCommands(osName)
	r.CommandSHA256 = nil
	for range r.Commands {
		r.CommandSHA256 = append(r.CommandSHA256, strings.Repeat("d", 64))
	}
	r.TestBinaries = nil
	for _, spec := range nativeTestBuilds("P04") {
		r.TestBinaries = append(r.TestBinaries, artifact{spec.name + ".test", strings.Repeat("c", 64)})
	}
	r.Gate = gateResult{SchemaVersion: 1, Phase: "P04", Passed: true, Cases: checkresult.Registry("P04")}
	for _, names := range r.Gate.Cases {
		sort.Strings(names)
	}
	r.NativeCases = append([]string(nil), nativeRequiredPhase("P04")["github.com/ZaneL1u/share-your-terminal/tests/native"]...)
	sort.Strings(r.NativeCases)
	r.RaceCases = append([]string(nil), p04RaceRequired()[checkresult.IntegrationPackage]...)
	sort.Strings(r.RaceCases)
	r.NativeHelperCases = append([]string(nil), nativeHelperRequired(osName)["github.com/ZaneL1u/share-your-terminal/tests/integration/nativep02"]...)
	sort.Strings(r.NativeHelperCases)
	if osName == "windows" {
		r.Elevated = true
	} else {
		r.Privilege = "effective_uid=501;effective_gid=20"
		r.Elevated = false
		r.PowerShell = "not-applicable"
	}
	r.SourceArchiveSHA256 = strings.Repeat("f", 64)
	r.ReportSHA256 = nativeReportChecksum(r)
	return m, r
}
func TestP04ReturnedEvidenceStrict(t *testing.T) {
	for _, platform := range [][2]string{{"darwin", "arm64"}, {"windows", "amd64"}, {"linux", "arm64"}} {
		t.Run(platform[0], func(t *testing.T) {
			m, r := p04EvidenceFixture(platform[0], platform[1])
			good, _ := json.Marshal(r)
			if _, e := decodeResultForPlatform(good, m, true, r.OS, r.Arch); e != nil {
				t.Fatal("valid P04 evidence", e)
			}
			changes := map[string]func(*nativeResult){"before": func(r *nativeResult) { r.SourceBeforeSHA256 = "" }, "after": func(r *nativeResult) { r.SourceAfterSHA256 = "" }, "native-root": func(r *nativeResult) { r.NativeCases = r.NativeCases[1:] }, "helper-root": func(r *nativeResult) { r.NativeHelperCases = nil }, "race-root": func(r *nativeResult) { r.RaceCases = r.RaceCases[1:] }, "native-duplicate": func(r *nativeResult) { r.NativeCases = append(r.NativeCases, r.NativeCases[0]) }, "canonical": func(r *nativeResult) { r.Gate.Cases = nil }, "phase": func(r *nativeResult) { r.Gate.Phase = "P03" }, "commit": func(r *nativeResult) { r.Commit = strings.Repeat("e", 40) }, "dirty": func(r *nativeResult) { r.Dirty = !r.Dirty }, "source": func(r *nativeResult) { r.SourceSHA256 = strings.Repeat("e", 64) }, "script": func(r *nativeResult) { r.ScriptSHA256 = strings.Repeat("e", 64) }, "test-binary": func(r *nativeResult) { r.TestBinaries = r.TestBinaries[:3] }, "artifact": func(r *nativeResult) { r.Artifacts[1] = r.Artifacts[0] }, "argv": func(r *nativeResult) { r.Commands[10].Argv[len(r.Commands[10].Argv)-1] = "-test.run=^ZeroMatch$" }, "failure": func(r *nativeResult) { r.Commands[11].Passed = false }, "cwd": func(r *nativeResult) { r.Commands[11].CWD = "<frozen-source>" }, "OS": func(r *nativeResult) { r.OS = "other" }, "arch": func(r *nativeResult) { r.Arch = "other" }, "Go": func(r *nativeResult) { r.Go = "go version go1.26.5 " + r.OS + "/" + r.Arch }, "privilege": func(r *nativeResult) { r.Privilege = "token-unavailable" }, "dispatcher": func(r *nativeResult) { r.DispatcherSHA256 = "" }, "environment": func(r *nativeResult) { r.EnvironmentSHA256 = "" }, "nonhex": func(r *nativeResult) { r.TestBinaries[0].SHA256 = strings.Repeat("z", 64) }}
			for name, change := range changes {
				t.Run(name, func(t *testing.T) {
					var altered nativeResult
					json.Unmarshal(good, &altered)
					change(&altered)
					raw, _ := json.Marshal(altered)
					if _, e := decodeResultForPlatform(raw, m, true, platform[0], platform[1]); e == nil {
						t.Fatal("invalid P04 evidence accepted")
					}
				})
			}
		})
	}
}
func TestP04FullSourceFreeze(t *testing.T) {
	for _, path := range []string{"docs/testing/p03-execution.md", "docs/testing/p03-native-macos.json", "docs/testing/p04-transfer-activity.md", "docs/usage/files.md", "docs/testing/p02-identity-relay.md"} {
		if excludedPhase(path, "P04") {
			t.Fatal("authored/historical source excluded")
		}
	}
	m, r := p04EvidenceFixture("windows", "amd64")
	path := filepath.Join(t.TempDir(), "report.json")
	raw, _ := json.Marshal(r)
	os.WriteFile(path, raw, 0600)
	if _, e := decodeResultForPlatform(raw, m, true, "windows", "amd64"); e != nil {
		t.Fatal(e)
	}
	changed := m
	changed.Files = append([]sourceFile(nil), m.Files...)
	changed.Files[0].SHA256 = strings.Repeat("f", 64)
	if _, e := readNative(path, changed, "windows", "amd64"); e == nil {
		t.Fatal("altered source accepted")
	}
	if _, e := readNative(path, m, "darwin", "arm64"); e == nil {
		t.Fatal("wrong native platform accepted")
	}
}

func TestP04CoordinatedWindowsEvidenceStrict(t *testing.T) {
	m, r := p04EvidenceFixture("windows", "amd64")
	source := t.TempDir()
	for j := range m.Files {
		data := []byte("synthetic source " + m.Files[j].Path)
		path := filepath.Join(source, filepath.FromSlash(m.Files[j].Path))
		if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
		m.Files[j].SHA256 = digest(data)
		if m.Files[j].Path == "tests/integration/nativep02/remote.ps1" {
			r.ScriptSHA256 = digest(data)
		}
	}
	r.SourceSHA256 = digest(manifestBytes(m))
	r.SourceBeforeSHA256, r.SourceAfterSHA256 = r.SourceSHA256, r.SourceSHA256
	r.Host = "windows-legacy"
	r.Profile = "windows-legacy"
	r.ProfileSHA256 = strings.Repeat("c", 64)
	r.Commands = append(r.Commands,
		commandRecord{remoteDispatcherArgv("P04", r.Host), "<protected-run-directory>", true},
		coordinatedHelperRecords()[0],
		coordinatedHelperRecords()[1])
	r.Artifacts = append(r.Artifacts, artifact{"same-session-macos-controller", strings.Repeat("c", 64)}, artifact{"nativep02.exe", r.DispatcherSHA256}, artifact{"remote.ps1", r.ScriptSHA256})
	r.SameSessionControllers = []string{"synthetic macOS proof", "synthetic Windows proof", "synthetic one live target proof"}
	report := filepath.Join(t.TempDir(), "report.json")
	archive := sourceArchivePath(report, m)
	if e := sourceZip(source, archive, m); e != nil {
		t.Fatal(e)
	}
	bytes, e := os.ReadFile(archive)
	if e != nil {
		t.Fatal(e)
	}
	r.SourceArchiveSHA256 = digest(bytes)
	r.ReportSHA256 = nativeReportChecksum(r)
	good, _ := json.Marshal(r)
	if e := os.WriteFile(report, good, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := readNative(report, m, "windows", "amd64"); e != nil {
		t.Fatal("valid coordinated Windows evidence", e)
	}
	_, mac := p04EvidenceFixture("darwin", "arm64")
	if e := validateP04ControllerBinding(mac, r); e != nil {
		t.Fatal("matching public macOS controller", e)
	}
	for i := 13; i < 16; i++ {
		for name, change := range map[string]func(*nativeResult){
			"failed": func(v *nativeResult) { v.Commands[i].Passed = false },
			"argv":   func(v *nativeResult) { v.Commands[i].Argv[0] = "fabricated" },
			"cwd":    func(v *nativeResult) { v.Commands[i].CWD = "fabricated" },
		} {
			t.Run(fmt.Sprintf("tail-%d-%s", i, name), func(t *testing.T) {
				var v nativeResult
				json.Unmarshal(good, &v)
				change(&v)
				v.ReportSHA256 = nativeReportChecksum(v)
				raw, _ := json.Marshal(v)
				if os.WriteFile(report, raw, 0600) != nil {
					t.Fatal("fixture write")
				}
				if _, e := readNative(report, m, "windows", "amd64"); e == nil {
					t.Fatal("altered coordinated command accepted with recomputed checksum")
				}
			})
		}
	}
	for name, change := range map[string]func(*nativeResult){
		"duplicate-extra":    func(v *nativeResult) { v.Artifacts[4] = v.Artifacts[3] },
		"unknown-extra":      func(v *nativeResult) { v.Artifacts[3].Name = "fabricated" },
		"missing-extra":      func(v *nativeResult) { v.Artifacts = v.Artifacts[:5] },
		"nonhex-extra":       func(v *nativeResult) { v.Artifacts[3].SHA256 = strings.Repeat("z", 64) },
		"dispatcher-binding": func(v *nativeResult) { v.Artifacts[4].SHA256 = strings.Repeat("e", 64) },
		"script-binding":     func(v *nativeResult) { v.Artifacts[5].SHA256 = strings.Repeat("e", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			var v nativeResult
			json.Unmarshal(good, &v)
			change(&v)
			v.ReportSHA256 = nativeReportChecksum(v)
			raw, _ := json.Marshal(v)
			if os.WriteFile(report, raw, 0600) != nil {
				t.Fatal("fixture write")
			}
			if _, e := readNative(report, m, "windows", "amd64"); e == nil {
				t.Fatal("altered coordinated artifact accepted with recomputed checksum")
			}
		})
	}
	r.Artifacts[3].SHA256 = strings.Repeat("e", 64)
	r.ReportSHA256 = nativeReportChecksum(r)
	if validateP04ControllerBinding(mac, r) == nil {
		t.Fatal("different source-bound macOS public CLI accepted")
	}
}

func compiledPublicDiagnosticFixture() []string {
	encode := func(v checkresult.CompiledObservation) string {
		raw, _ := json.Marshal(v)
		return "P04_COMPILED " + checkresult.CompiledObservationPrefix + string(raw) + "\n"
	}
	initial := checkresult.CompiledObservation{Version: 1, Role: 1}
	active := initial
	active.Phase = 1
	active.Target.Current = session.TargetTransportDiagnostics{Generation: 1, Available: true, Active: true}
	retired := initial
	retired.Phase = 2
	retired.Target.Current.Generation = 1
	retired.Target.Last = session.TargetTransportDiagnostics{Generation: 1, Available: true, Transport: protocol.LocalDiagnostics{Closed: true, FirstOrigin: protocol.OriginReader, SelectedCause: protocol.CauseTransport}}
	return []string{encode(initial), encode(active), encode(retired)}
}
func TestP04CompiledObservationEventsStrict(t *testing.T) {
	const selected = "TestP04DownloadConfinement/compiled-public-0-unicode-space-1GiB"
	const root = "TestP04DownloadConfinement"
	encodeEvents := func(records []string, split bool) []byte {
		var out strings.Builder
		event := func(action, test, output string) {
			raw, _ := json.Marshal(map[string]string{"Action": action, "Package": checkresult.IntegrationPackage, "Test": test, "Output": output})
			out.Write(raw)
			out.WriteByte('\n')
		}
		event("start", "", "")
		event("run", root, "")
		event("run", selected, "")
		for _, record := range records {
			record = "fixture_test.go:12: " + record
			if split {
				for len(record) > 900 {
					event("output", selected, record[:900])
					record = record[900:]
				}
			}
			event("output", selected, record)
		}
		event("pass", selected, "")
		event("pass", root, "")
		event("pass", "", "")
		return []byte(out.String())
	}
	good := compiledPublicDiagnosticFixture()
	for _, split := range []bool{false, true} {
		r, e := downloadDiagnosticEvents(encodeEvents(good, split), "./tests/integration", selected)
		if e != nil || !r.Executed || !r.Passed {
			t.Fatal("complete compiled observations", e)
		}
	}
	badSets := map[string][]string{}
	badSets["missing"] = good[:2]
	badSets["duplicate"] = append(append([]string{}, good...), good[2])
	badSets["order"] = []string{good[1], good[0], good[2]}
	for name, replacement := range map[string]string{"unknown": strings.Replace(good[1], `"Version":1`, `"Version":1,"Secret":"synthetic-secret"`, 1), "missing-field": strings.Replace(good[1], `"Version":1,`, "", 1), "duplicate-field": strings.Replace(good[1], `"Version":1`, `"Version":1,"Version":1`, 1), "stale-format": strings.Replace(good[1], `"Version":1`, `"Version":0`, 1), "wrong-phase": strings.Replace(good[1], `"Phase":1`, `"Phase":2`, 1), "controller-child": strings.Replace(good[1], `"Role":1`, `"Role":2`, 1), "oversize": strings.TrimSuffix(good[1], "\n") + strings.Repeat(" ", 8192) + "\n", "partial-line": strings.TrimSuffix(good[1], "\n")} {
		copySet := append([]string{}, good...)
		copySet[1] = replacement
		badSets[name] = copySet
	}
	for name, bad := range badSets {
		t.Run(name, func(t *testing.T) {
			if _, e := downloadDiagnosticEvents(encodeEvents(bad, true), "./tests/integration", selected); e == nil {
				t.Fatal("invalid set accepted")
			}
		})
	}
	if _, e := downloadDiagnosticEvents(encodeEvents(good, true), "./tests/integration", "TestP04DownloadConfinement/other-case"); e == nil {
		t.Fatal("wrong selected case accepted")
	}
}

func TestExtendedTestFailureClosedDiagnostics(t *testing.T) {
	pkg := checkresult.IntegrationPackage
	input := "panic: test timed out after 10m0s\nrunning tests:\n\tTestP04DownloadConfinement (10m0s)\n\tTestSyntheticSecret (10m0s)\n\ngoroutine 42 [secret-stack]:\n/private/secret/path\nFAIL\t" + pkg + "\t600.1s\nFAIL\tsecret-package\t1s\n"
	want := "native Go test diagnostic: category=test-timeout; packages=" + pkg + "; running=TestP04DownloadConfinement"
	if got := safeFailure([]byte(input)); got != want {
		t.Fatalf("closed timeout observation = %q", got)
	}
	for _, tc := range []struct{ raw, want string }{
		{"panic: synthetic-secret /private/path\n", "native Go test diagnostic: category=test-panic"},
		{"WARNING: DATA RACE\n/private/secret\n", "native Go test diagnostic: category=race-observed"},
		{"FAIL\t" + pkg + "\t1s\nsecret", "native Go test diagnostic: category=package-failure; packages=" + pkg},
		{"prefix panic: test timed out after 10m0s\nrunning tests:\n\tTestP04DownloadConfinement (10m0s)\n", ""},
		{"panic: test timed out after 10m0s\nrunning tests:\n\tTestP04DownloadConfinement/secret (10m0s)\nFAIL\t" + pkg + "/secret\t1s\n", "native Go test diagnostic: category=test-timeout"},
		{strings.Repeat("x", outputLimit) + input, ""},
	} {
		if got := safeExtendedTestFailure([]byte(tc.raw)); got != tc.want {
			t.Fatalf("closed observation mismatch: %q", got)
		}
	}
	if got := safeExtendedTestFailure([]byte(strings.Repeat(input, 40))); len(got) > 2048 || strings.Count(got, pkg) != 1 || strings.Count(got, "TestP04DownloadConfinement") != 1 {
		t.Fatal("diagnostic did not stay bounded and unique")
	}
}

func TestP04NativeTypedFailureRetention(t *testing.T) {
	const pkg = "github.com/ZaneL1u/share-your-terminal/tests/native"
	const test = "TestP04NativeActivityClosure/actual-pty-resize-cancel-store-join"
	const marker = "P04_ACTIVITY stage=runner-create state=enter observed_available=false observed=false"
	// Both consumers receive the same fixed synthetic test2json input. The text
	// collector cannot see escaped framing; the typed error came from the sole
	// validator, with no second decoder or guessed assertion/cause.
	raw := []byte(`{"Action":"start","Package":"` + pkg + `"}` + "\n" + `{"Action":"run","Package":"` + pkg + `","Test":"TestP04NativeActivityClosure"}` + "\n" + `{"Action":"run","Package":"` + pkg + `","Test":"` + test + `"}` + "\n" + `{"Action":"output","Package":"` + pkg + `","Test":"` + test + `","Output":"    activity_test.go:204: ` + marker + `\n"}` + "\n" + `{"Action":"output","Package":"` + pkg + `","Test":"` + test + `","Output":"arbitrary assertion synthetic-secret\n"}` + "\n" + `{"Action":"fail","Package":"` + pkg + `","Test":"` + test + `"}` + "\n")
	old := safeFailure(raw)
	if strings.Contains(old, test) || strings.Contains(old, marker) {
		t.Fatal("fixture no longer demonstrates old retention gap")
	}
	cases, checkErr := checkresult.ValidateEvents(strings.NewReader(string(raw)), map[string][]string{pkg: {"TestP04NativeActivityClosure"}})
	if checkErr == nil || cases != nil {
		t.Fatal("failed events passed")
	}
	r := nativeResult{}
	recordNativeEventFailure(&r, checkErr)
	if len(r.Limits) != 1 || !strings.Contains(r.Limits[0], "identity_available=true package="+pkg+" case="+test) || !strings.Contains(r.Limits[0], marker) || strings.Contains(r.Limits[0], "synthetic-secret") || r.Passed || len(r.NativeCases) != 0 {
		t.Fatal("typed failed evidence lost or failure became success")
	}
	before := len(r.Limits)
	recordNativeEventFailure(&r, nil)
	recordNativeEventFailure(&r, fmt.Errorf("arbitrary assertion synthetic-secret"))
	if len(r.Limits) != before {
		t.Fatal("untyped error fabricated metadata")
	}
}

func TestP04ActivityTypedFailureActualPrefix(t *testing.T) {
	const pkg = "github.com/ZaneL1u/share-your-terminal/tests/native"
	const root = "TestP04NativeActivityClosure"
	const selected = root + "/actual-pty-resize-cancel-store-join"
	records := []string{
		"P04_ACTIVITY stage=runner-create state=enter observed_available=false observed=false",
		"P04_ACTIVITY stage=runner-create state=reached observed_available=true observed=true",
		"P04_ACTIVITY stage=start state=enter observed_available=false observed=false",
		"P04_ACTIVITY stage=start state=failed observed_available=true observed=false",
	}
	makeInput := func(outputs []string) string {
		var b strings.Builder
		emit := func(action, test, output string) {
			raw, _ := json.Marshal(map[string]string{"Action": action, "Package": pkg, "Test": test, "Output": output})
			b.Write(raw)
			b.WriteByte('\n')
		}
		emit("start", "", "")
		emit("run", root, "")
		emit("run", selected, "")
		for _, record := range outputs {
			emit("output", selected, "    activity_test.go:90: "+record+"\n")
		}
		emit("output", selected, "arbitrary failure synthetic-secret\n")
		emit("fail", selected, "")
		return b.String()
	}
	for _, tc := range []struct {
		name    string
		records []string
		want    int
	}{
		{"actual-branch", records, 4}, {"external-after-enter", records[:3], 3}, {"unavailable-absent", nil, 0},
		{"duplicate", append(append([]string{}, records...), records[0]), 0},
		{"secret", []string{records[0] + " secret=synthetic-secret"}, 0},
		{"reordered", []string{records[2], records[0]}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := makeInput(tc.records)
			if strings.Contains(safeFailure([]byte(input)), "P04_ACTIVITY") {
				t.Fatal("old text path unexpectedly parsed framed marker")
			}
			cases, checkErr := checkresult.ValidateEvents(strings.NewReader(input), map[string][]string{pkg: {root}})
			if cases != nil || checkErr == nil {
				t.Fatal("failed event passed")
			}
			r := nativeResult{}
			recordNativeEventFailure(&r, checkErr)
			if r.Passed || len(r.NativeCases) != 0 || len(r.Limits) != 1 || strings.Contains(r.Limits[0], "synthetic-secret") || strings.Count(r.Limits[0], "P04_ACTIVITY") != tc.want {
				t.Fatal("same typed consumer lost bounds or fabricated success")
			}
		})
	}
}

func TestP04PublicPTYFixtureFailureExistingConsumer(t *testing.T) {
	const root = "TestP04ActivityE2E"
	const selected = root + "/real-pty-resize-cancel-closure"
	stages := []string{"open", "pty", "input", "start", "send", "ready", "resize", "close-wait", "store-terminal", "stream-meaning"}
	var complete []string
	for _, stage := range stages {
		complete = append(complete, "P04_PUBLIC_PTY source=public-pty stage="+stage+" state=enter observed_available=false observed=false reason=none", "P04_PUBLIC_PTY source=public-pty stage="+stage+" state=reached observed_available=true observed=true reason=none")
	}
	makeInput := func(records []string) string {
		var b strings.Builder
		emit := func(action, test, output string) {
			v, _ := json.Marshal(map[string]string{"Action": action, "Package": checkresult.IntegrationPackage, "Test": test, "Output": output})
			b.Write(v)
			b.WriteByte('\n')
		}
		emit("start", "", "")
		emit("run", root, "")
		emit("run", selected, "")
		for _, record := range records {
			emit("output", selected, "    activity_e2e_test.go:150: "+record+"\n")
		}
		emit("output", selected, "arbitrary failure synthetic-secret\n")
		emit("fail", selected, "")
		return b.String()
	}
	failed := append([]string{}, complete[:12]...)
	failed[11] = strings.Replace(strings.Replace(strings.Replace(failed[11], "state=reached", "state=failed", 1), "observed=true", "observed=false", 1), "reason=none", "reason=ready-budget", 1)
	var actualReasons []struct {
		name    string
		records []string
		want    int
	}
	for _, branch := range []struct {
		index  int
		reason string
	}{{5, "ready-exit"}, {5, "ready-budget"}, {8, "terminal-meaning"}, {8, "terminal-budget"}, {9, "stream-association"}, {9, "stream-absent"}} {
		records := append([]string{}, complete[:2*branch.index+2]...)
		last := len(records) - 1
		records[last] = strings.Replace(strings.Replace(strings.Replace(records[last], "state=reached", "state=failed", 1), "observed=true", "observed=false", 1), "reason=none", "reason="+branch.reason, 1)
		actualReasons = append(actualReasons, struct {
			name    string
			records []string
			want    int
		}{branch.reason, records, len(records)})
	}
	for _, tc := range append([]struct {
		name    string
		records []string
		want    int
	}{
		{"actual-ready-failure", failed, 12},
		{"external-after-enter", complete[:11], 11},
		{"maximum-prefix", complete, 20},
		{"missing-observation", nil, 0},
		{"duplicate", append(append([]string{}, complete...), complete[0]), 0},
		{"order", []string{complete[2], complete[0]}, 0},
		{"secret", []string{complete[0] + " secret=synthetic-secret"}, 0},
	}, actualReasons...) {
		t.Run(tc.name, func(t *testing.T) {
			input := makeInput(tc.records)
			cases, err := checkresult.ValidateEvents(strings.NewReader(input), map[string][]string{checkresult.IntegrationPackage: {root}})
			if err == nil || cases != nil {
				t.Fatal("failed events passed")
			}
			// Reproduce the existing checktests envelope and errors.As emission.
			// No second Go-event parser or new native success path is involved.
			var failure *checkresult.FixtureFailure
			errors.As(err, &failure)
			machine, e := json.Marshal(struct {
				SchemaVersion int                         `json:"schema_version"`
				Phase         string                      `json:"phase"`
				Passed        bool                        `json:"passed"`
				Cases         map[string][]string         `json:"cases"`
				Failure       *checkresult.FixtureFailure `json:"fixture_failure,omitempty"`
			}{1, "P04", err == nil, cases, failure})
			if e != nil {
				t.Fatal(e)
			}
			if strings.Contains(string(machine), "synthetic-secret") || strings.Contains(string(machine), `"passed":true`) {
				t.Fatal("machine privacy/failure semantics")
			}
			if (failure != nil) != (tc.want > 0) {
				t.Fatal("invalid metadata in envelope")
			}
			r := nativeResult{}
			r.Limits = append(r.Limits, safeFailure(append(append(machine, '\n'), []byte("P04 contract gate failed: "+err.Error()+"\n")...)))
			if r.Passed || len(r.NativeCases) != 0 || len(r.Limits) != 1 || strings.Contains(r.Limits[0], "synthetic-secret") || strings.Count(r.Limits[0], "P04_PUBLIC_PTY") != tc.want {
				t.Fatal("existing safeFailure lost bounds or fabricated success")
			}
			if tc.want > 0 && (!strings.Contains(r.Limits[0], "failed case: "+selected) || !strings.Contains(r.Limits[0], tc.records[len(tc.records)-1])) {
				t.Fatal("actual failed-case identity lost")
			}
			// Unbound test2json, another failed case, and wrong bound package
			// cannot be promoted into retained public-PTY observations.
			for _, raw := range []string{input, strings.Replace(err.Error(), "case="+selected, "case="+root+"/other", -1), strings.Replace(err.Error(), "package="+checkresult.IntegrationPackage, "package=foreign", -1)} {
				if strings.Contains(safeFailure([]byte(raw)), "P04_PUBLIC_PTY") {
					t.Fatal("unbound records salvaged")
				}
			}
		})
	}
}

func TestExtendedMixedFailureRetainsActualFailedIdentity(t *testing.T) {
	const pkg = "github.com/ZaneL1u/share-your-terminal/tests/integration"
	const failed = "TestP02OpenSSHBoundary"
	const running = "TestP04DownloadConfinement"
	for _, tc := range []struct{ framing, category string }{
		{"panic: test timed out after 10m0s\nrunning tests:\n\t" + running + " (10m0s)\n", "test-timeout"},
		{"panic: synthetic-secret\n", "test-panic"},
		{"WARNING: DATA RACE\n", "race-observed"},
	} {
		raw := []byte("--- FAIL: " + failed + " (0.1s)\n P02_OPENSSH stage=capture-read\n" + tc.framing + "FAIL\t" + pkg + "\t600.1s\n/private/secret-stack\n")
		got := safeFailure(raw)
		for _, want := range []string{"category=" + tc.category, "packages=" + pkg, "failed case: " + failed, "P02_OPENSSH stage=capture-read"} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q", want)
			}
		}
		if strings.Contains(got, "failed case: "+running) || strings.Contains(got, "synthetic-secret") || strings.Contains(got, "secret-stack") {
			t.Fatal("running test or free text promoted")
		}
		if tc.category == "test-timeout" && !strings.Contains(got, "running="+running) {
			t.Fatal("running observation lost")
		}
	}
}

// The trace helper historically emits one fixed no-duration failure frame.
// Compatibility must not accept missing duration for other tests or free text.
func TestTraceBoundaryLegacyFailureFrameCompatibility(t *testing.T) {
	const name = "TestNativeOwnedTraceReadBoundaries"
	const records = "P04_TRACE stage=addRule status=failed class=runtime code=-2146233087\nP04_TRACE stage=restoreACL status=failed class=access code=-2147024891\n"
	for _, footer := range []string{"", "FAIL\tgithub.com/ZaneL1u/share-your-terminal/tests/integration/nativep02\t0.123s\n"} {
		got := safeFailure([]byte("--- FAIL: " + name + "\n" + records + footer))
		for _, want := range []string{"failed case: " + name, "stage=addRule", "stage=restoreACL"} {
			if !strings.Contains(got, want) {
				t.Errorf("legacy trace observation missing %q", want)
			}
		}
	}
	for _, frame := range []string{
		"--- FAIL: TestP02OpenSSHBoundary", "--- FAIL: " + name + "/synthetic-secret",
		"--- FAIL: " + name + " synthetic-secret", "prefix --- FAIL: " + name,
	} {
		got := safeFailure([]byte(frame + "\n" + records))
		if strings.Contains(got, "failed case:") || strings.Contains(got, "P04_TRACE") || strings.Contains(got, "synthetic-secret") {
			t.Fatal("malformed legacy frame retained")
		}
	}
}
