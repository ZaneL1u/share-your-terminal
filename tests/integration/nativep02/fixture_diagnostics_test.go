package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

func fixtureJSON(selected, terminal, marker string) []byte {
	root, _, _ := strings.Cut(selected, "/")
	var raw []byte
	for _, e := range []struct{ Action, Package, Test, Output string }{{"start", checkresult.IntegrationPackage, "", ""}, {"run", checkresult.IntegrationPackage, root, ""}, {"run", checkresult.IntegrationPackage, selected, ""}, {"output", checkresult.IntegrationPackage, selected, marker + "\n"}, {terminal, checkresult.IntegrationPackage, selected, ""}, {terminal, checkresult.IntegrationPackage, root, ""}, {terminal, checkresult.IntegrationPackage, "", ""}} {
		b, _ := json.Marshal(e)
		raw = append(raw, b...)
		raw = append(raw, '\n')
	}
	return raw
}
func TestFixtureNativeEventsExact(t *testing.T) {
	selected := fixtureDiagnosticCases[0]
	marker := "P02_FIXTURE source=managed-wrapper stage=authenticate result_available=true code=1 class=unobserved elapsed_ms=5000 authenticated=0 started_available=false started=false bytes_available=false bytes=0 has_exit=true"
	for _, terminal := range []string{"pass", "fail"} {
		raw := fixtureJSON(selected, terminal, marker)
		r, e := fixtureEvents(raw, selected)
		if e != nil || !r.Executed || r.Passed != (terminal == "pass") || r.Marker != marker {
			t.Fatal("real exact terminal observation lost")
		}
	}
	for _, raw := range [][]byte{nil, fixtureJSON(selected, "skip", marker), fixtureJSON(selected, "pass", marker+" secret=synthetic-secret"), fixtureJSON(selected, "pass", strings.Replace(marker, "managed-wrapper", "synthetic-secret", 1)), fixtureJSON("TestP02OpenSSHBoundary/unknown", "pass", marker), fixtureJSON(selected, "pass", "")} {
		if _, e := fixtureEvents(raw, selected); e == nil {
			t.Fatal("zero/skip/unknown/secret evidence accepted")
		}
	}
	raw := fixtureJSON(selected, "pass", marker)
	if _, e := fixtureEvents(raw[:len(raw)-20], selected); e == nil {
		t.Fatal("incomplete events accepted")
	}
	if _, e := fixtureEvents(append(raw, raw...), selected); e == nil {
		t.Fatal("duplicate evidence accepted")
	}
}
func TestFixtureDiagnosticsRejectedAsFullAcceptance(t *testing.T) {
	for _, selector := range []string{"target-stop-pty", "connection-drop-pty"} {
		selected := "TestP03ProcessCleanup/" + strings.TrimSuffix(selector, "-pty") + "/pty"
		m, r := selectedCaseEvidenceFixture(selector, selected, "single "+strings.TrimSuffix(selector, "-pty")+"/pty diagnostic only")
		for _, passed := range []bool{false, true} {
			r.Passed = passed
			r.FixtureResults[0].Passed = passed
			r.FixtureResults[0].ChildCode = map[bool]int{false: 1, true: 0}[passed]
			r.Commands[1].Passed = passed
			r.ReportSHA256 = nativeReportChecksum(r)
			raw, _ := json.Marshal(r)
			if _, e := decodeResult(raw, m, true); e == nil {
				t.Fatal("selected diagnostic accepted as full native")
			}
			path := filepath.Join(t.TempDir(), "report.json")
			if os.WriteFile(path, raw, 0600) != nil {
				t.Fatal("fixture write")
			}
			if _, e := readNative(path, m, "windows", "amd64"); e == nil {
				t.Fatal("selected diagnostic accepted by matrix")
			}
		}
	}
	m, r := p03EvidenceFixture()
	r.Scope = fixtureDiagnosticScope
	raw, _ := json.Marshal(r)
	if _, e := decodeResult(raw, m, true); e == nil {
		t.Fatal("diagnostics accepted as full native")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("fixture write")
	}
	if _, e := readNative(path, m, "windows", "amd64"); e == nil {
		t.Fatal("diagnostic accepted by matrix consumer")
	}
	r.Scope = ""
	r.FixtureResults = []fixtureResult{{Case: fixtureDiagnosticCases[0], Executed: true}}
	raw, _ = json.Marshal(r)
	if _, e := decodeResult(raw, m, true); e == nil {
		t.Fatal("diagnostic records mixed into full acceptance")
	}
	if validateFixtureDiagnosticResult(r, m) == nil {
		t.Fatal("missing source/command/binary/case evidence accepted")
	}
}

func TestFixtureDiagnosticsPS7RejectedBeforeSourceOrDispatch(t *testing.T) {
	for _, selector := range []string{"target-stop-pty", "connection-drop-pty"} {
		dir := t.TempDir()
		if e := run(context.Background(), options{phase: "P03-PS7", host: "windows-vm", fixtureDiagnosticSelector: selector, source: filepath.Join(dir, "absent"), output: filepath.Join(dir, "unexpected.json")}); !errors.Is(e, errEvidence) {
			t.Fatal("selected diagnostic reached PS7 dispatch")
		}
		entries, e := os.ReadDir(dir)
		if e != nil || len(entries) != 0 {
			t.Fatal("selected rejection executed staging")
		}
	}
	dir := t.TempDir()
	output := filepath.Join(dir, "unexpected.json")
	cwd, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	// Deliberately invalid source: the argument guard must win before cwd/source
	// binding, tool inspection, source staging or PS7 alternative dispatch.
	e = run(context.Background(), options{phase: "P03-PS7", host: "windows-vm", fixtureDiagnosticsOnly: true, source: filepath.Join(dir, "absent"), output: output})
	if !errors.Is(e, errEvidence) {
		t.Fatal("invalid mode reached alternative path")
	}
	after, e := os.Getwd()
	if e != nil || after != cwd {
		t.Fatal("argument rejection changed cwd")
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 0 {
		t.Fatal("argument rejection executed output/staging")
	}
}
func TestDownloadDiagnosticEventsClosed(t *testing.T) {
	// A synthetic non-public case keeps the closed event grammar covered now
	// that the retired controller/native download cases are gone.
	c := struct{ pkg, selected string }{"./tests/integration", "TestP04SyntheticDownloadDiagnostic/closed"}
	marker := "P04_DOWNLOAD stage=root-open code_source=ntstatus code_available=true code=3221225506 result_available=true bytes=0 completed=false cleanup_refused=false created=false before_publish=false second_stat=false child_available=false child_code=-1 public_failed=false"
	makeRaw := func(terminal, record string) []byte {
		return fixtureJSON(c.selected, terminal, record)
	}
	for _, terminal := range []string{"pass", "fail"} {
		r, e := downloadDiagnosticEvents(makeRaw(terminal, marker), c.pkg, c.selected)
		if e != nil || !r.Executed || r.Passed != (terminal == "pass") || r.Marker != marker {
			t.Fatal("actual diagnostic discarded")
		}
	}
	raw := makeRaw("pass", marker)
	for _, bad := range [][]byte{nil, makeRaw("skip", marker), makeRaw("pass", marker+" secret=synthetic-secret"), makeRaw("pass", ""), raw[:len(raw)-20], append(raw, raw...)} {
		if _, e := downloadDiagnosticEvents(bad, c.pkg, c.selected); e == nil {
			t.Fatal("zero/skip/partial/duplicate/secret accepted")
		}
	}
}

func TestRejectedDownloadEnvelopeDoesNotPersistSecrets(t *testing.T) {
	m, r := p03EvidenceFixture()
	m.Phase = "P04"
	marker := "P04_DOWNLOAD stage=root-open code_source=ntstatus code_available=true code=3221225506 result_available=true bytes=0 completed=false cleanup_refused=false created=false before_publish=false second_stat=false child_available=false child_code=-1 public_failed=false"
	r.FixtureResults = []fixtureResult{{Case: downloadDiagnosticCases[0].selected, Marker: marker + " secret=synthetic-secret", ChildCode: 1, ChildResultAvailable: true}, {Case: "synthetic-secret", Marker: marker}}
	r.Limits = []string{"synthetic-secret"}
	raw, _ := json.Marshal(r)
	output := filepath.Join(t.TempDir(), "diagnostic.json")
	if diagnosticRejectedEnvelope(output, m, raw, "envelope") == nil {
		t.Fatal("bad envelope accepted")
	}
	safe, e := os.ReadFile(output + ".rejected-envelope.json")
	if e != nil || bytes.Contains(safe, []byte("synthetic-secret")) {
		t.Fatal("bad envelope persisted secret")
	}
	if _, e := decodeResult(safe, m, true); e == nil {
		t.Fatal("rejected observations became acceptance")
	}
}

func downloadEvidenceFixture() (manifest, nativeResult) {
	m, r := p03EvidenceFixture()
	m.Phase = "P04"
	r.SourceSHA256 = digest(manifestBytes(m))
	r.SourceBeforeSHA256 = r.SourceSHA256
	r.SourceAfterSHA256 = r.SourceSHA256
	r.Gate = gateResult{}
	r.P02Gate = nil
	r.NativeCases = nil
	r.Scope = downloadDiagnosticScope
	r.Commands = nil
	r.CommandSHA256 = nil
	r.TestBinaries = nil
	r.Artifacts = nil
	r.SourceArchiveSHA256 = strings.Repeat("e", 64)
	r.ScriptSHA256 = manifestScriptDigest(m)
	for _, b := range downloadDiagnosticBuilds {
		r.Commands = append(r.Commands, commandRecord{[]string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/" + b.name + ".test", b.pkg}, "<frozen-source>", true})
		r.TestBinaries = append(r.TestBinaries, artifact{b.name + ".test", strings.Repeat("e", 64)})
	}
	for _, name := range []string{"syt", "syt-server"} {
		r.Commands = append(r.Commands, commandRecord{[]string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "<private-binaries>/" + name, "./cmd/" + name}, "<frozen-source>", true})
		r.Artifacts = append(r.Artifacts, artifact{name, strings.Repeat("e", 64)})
	}
	marker := "P04_DOWNLOAD stage=complete code_source=unknown code_available=false code=0 result_available=true bytes=110000 completed=true cleanup_refused=false created=true before_publish=true second_stat=true child_available=false child_code=-1 public_failed=false"
	for _, c := range downloadDiagnosticCases {
		r.Commands = append(r.Commands, commandRecord{append([]string{"go"}, downloadCommand("<private-binaries>/"+c.binary+".test", c.pkg, c.selected)...), "<frozen-source>/" + c.cwd, true})
		caseMarker := marker
		if c.selected == "TestP04DownloadConfinement/compiled-public-0-unicode-space-1GiB" {
			caseMarker = strings.Join(checkresult.DownloadDiagnostics(strings.Join(compiledPublicDiagnosticFixture(), "")), "\n")
		}
		r.FixtureResults = append(r.FixtureResults, fixtureResult{Case: c.selected, Executed: true, Passed: true, ChildResultAvailable: true, ChildCode: 0, Marker: caseMarker})
	}
	for range r.Commands {
		r.CommandSHA256 = append(r.CommandSHA256, strings.Repeat("e", 64))
	}
	r.ReportSHA256 = nativeReportChecksum(r)
	return m, r
}
func TestDownloadDiagnosticPublicAssetsAndCaseBinding(t *testing.T) {
	m, r := downloadEvidenceFixture()
	if validateDownloadDiagnostics(r, m) != nil {
		t.Fatal("complete diagnostic fixture invalid")
	}
	good, _ := json.Marshal(r)
	for _, change := range []func(*nativeResult){func(r *nativeResult) { r.Artifacts = nil }, func(r *nativeResult) { r.Artifacts[1] = r.Artifacts[0] }, func(r *nativeResult) { r.Commands[3].Argv = []string{"echo", "pass"} }, func(r *nativeResult) { r.FixtureResults[0].Executed = false }, func(r *nativeResult) { r.FixtureResults = append(r.FixtureResults, r.FixtureResults[0]) }, func(r *nativeResult) {
		r.TestBinaries = append(r.TestBinaries, artifact{"controller.test", strings.Repeat("e", 64)})
	}, func(r *nativeResult) { r.FixtureResults[0].Marker += " secret=synthetic-secret" }, func(r *nativeResult) { r.SourceAfterSHA256 = "" }} {
		var bad nativeResult
		json.Unmarshal(good, &bad)
		change(&bad)
		bad.ReportSHA256 = nativeReportChecksum(bad)
		if validateDownloadDiagnostics(bad, m) == nil {
			t.Fatal("missing public/zero/duplicate/secret/source accepted")
		}
	}
	if _, e := decodeResult(good, m, true); e == nil {
		t.Fatal("diagnostic accepted as canonical native")
	}
	path := filepath.Join(t.TempDir(), "report.json")
	os.WriteFile(path, good, 0600)
	if _, e := readNative(path, m, "windows", "amd64"); e == nil {
		t.Fatal("diagnostic accepted as matrix native")
	}
	unknown := append(append([]byte(nil), good[:len(good)-1]...), []byte(`,"synthetic_secret":"synthetic-secret"}`)...)
	if _, e := decodeResult(unknown, m, false); e == nil {
		t.Fatal("unknown envelope fields accepted")
	}
}

func TestDiagnosticPreservationPhaseAndOwnership(t *testing.T) {
	for _, phase := range []string{"P03", "P04"} {
		var m manifest
		var r nativeResult
		if phase == "P04" {
			m, r = downloadEvidenceFixture()
		} else {
			m, r = p03EvidenceFixture()
			r.Scope = fixtureDiagnosticScope
			r.FixtureResults = []fixtureResult{{Case: fixtureDiagnosticCases[0], Marker: "P02_FIXTURE source=managed-wrapper stage=complete result_available=true code=130 class=unobserved elapsed_ms=10 authenticated=1 started_available=false started=false bytes_available=false bytes=0 has_exit=true"}, {Case: fixtureDiagnosticCases[1], Marker: "P03_FIXTURE source=activity-events stage=complete result_available=true code=0 class=unobserved elapsed_ms=10 authenticated=1 started_available=true started=true bytes_available=true bytes=2097152 has_exit=true"}}
		}
		before, _ := json.Marshal(r)
		output := filepath.Join(t.TempDir(), "observations.json")
		if preserveUnacceptedDiagnostic(output, m, r) != nil {
			t.Fatal("closed preservation failed")
		}
		after, _ := json.Marshal(r)
		if !bytes.Equal(before, after) {
			t.Fatal("preservation mutated caller")
		}
		data, e := os.ReadFile(output + ".unaccepted-envelope.json")
		if e != nil {
			t.Fatal("preserved copy unavailable")
		}
		var copy nativeResult
		if json.Unmarshal(data, &copy) != nil || copy.Passed || len(copy.FixtureResults) != len(r.FixtureResults) {
			t.Fatal("unaccepted copy invalid")
		}
		for i, f := range copy.FixtureResults {
			if f.Marker != r.FixtureResults[i].Marker {
				t.Fatal("phase-specific markers erased")
			}
		}
		if diagnosticRejectedEnvelope(output, m, before, "envelope") == nil {
			t.Fatal("rejected envelope accepted")
		}
		data, e = os.ReadFile(output + ".rejected-envelope.json")
		// The public P04 marker spans lines and carries JSON records, so look
		// for its JSON string encoding.
		encoded, _ := json.Marshal(r.FixtureResults[0].Marker)
		if e != nil || !bytes.Contains(data, encoded[1:len(encoded)-1]) {
			t.Fatal("phase-specific rejected observation unavailable")
		}
		r.FixtureResults[0].Marker += " synthetic_secret=synthetic-secret"
		raw, _ := json.Marshal(r)
		if preserveUnacceptedDiagnostic(output, m, r) != nil {
			t.Fatal("malformed observation preservation")
		}
		data, _ = os.ReadFile(output + ".unaccepted-envelope.json")
		if bytes.Contains(data, []byte("synthetic-secret")) {
			t.Fatal("secret observation persisted")
		}
		if validateFixtureDiagnosticResult(r, m) == nil {
			t.Fatal("unknown observation accepted")
		}
		if diagnosticRejectedEnvelope(output, m, raw, "envelope") == nil {
			t.Fatal("malformed observations accepted")
		}
	}
	m, r := p03EvidenceFixture()
	m.Phase = "P99"
	output := filepath.Join(t.TempDir(), "invalid.json")
	raw, _ := json.Marshal(r)
	if preserveUnacceptedDiagnostic(output, m, r) == nil || diagnosticRejectedEnvelope(output, m, raw, "envelope") == nil || validateFixtureDiagnosticResult(r, m) == nil {
		t.Fatal("invalid diagnostic phase accepted")
	}
	if files, _ := os.ReadDir(filepath.Dir(output)); len(files) != 0 {
		t.Fatal("invalid phase created evidence")
	}
}

const targetStopMarker = "P03_FIXTURE source=activity-events stage=stop-join result_available=false code=-1 class=none elapsed_ms=5000 authenticated=0 started_available=true started=true bytes_available=true bytes=2097152 has_exit=false"
const targetStopBody = "P03_STOP stage=stop-join observed_available=true observed=false timers_available=false timers=0 elapsed_ms=5000"
const targetStopTeardown = "P03_TEARDOWN stage=complete service_result_available=true service_ok=true http_joined=true cleanup_failed_available=false cleanup_failed=false"

func targetStopEvidenceFixture() (manifest, nativeResult) {
	m, r := p03EvidenceFixture()
	r.Scope = targetStopDiagnosticScope
	r.DiagnosticSelector = targetStopSelector
	r.Gate = gateResult{}
	r.P02Gate = nil
	r.NativeCases = nil
	r.SameSessionControllers = nil
	r.Artifacts = nil
	r.Passed = false
	r.SourceArchiveSHA256 = strings.Repeat("d", 64)
	r.ScriptSHA256 = manifestScriptDigest(m)
	r.TestBinaries = []artifact{{"integration.test", strings.Repeat("c", 64)}}
	r.Commands = []commandRecord{{[]string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/integration.test", "./tests/integration"}, "<frozen-source>", true}, {append([]string{"go"}, fixtureCommand("<private-binaries>/integration.test", targetStopCase)...), "<frozen-source>/tests/integration", false}}
	r.CommandSHA256 = []string{strings.Repeat("e", 64), strings.Repeat("f", 64)}
	r.FixtureResults = []fixtureResult{{Case: targetStopCase, Executed: true, Passed: false, ChildResultAvailable: true, ChildCode: 1, Marker: targetStopMarker, Body: targetStopBody, Teardown: targetStopTeardown}}
	r.DiagnosticInvocationSHA256 = diagnosticInvocation(r)
	r.ReportSHA256 = nativeReportChecksum(r)
	return m, r
}
func TestP03NativeFailureCaseBinding(t *testing.T) {
	for _, selector := range []string{"target-stop-pty", "connection-drop-pty"} {
		t.Run(selector, func(t *testing.T) { testP03NativeFailureCaseBinding(t, selector) })
	}
}
func testP03NativeFailureCaseBinding(t *testing.T, selector string) {
	targetStopSelector := selector
	targetStopCase := "TestP03ProcessCleanup/" + strings.TrimSuffix(selector, "-pty") + "/pty"
	targetStopDiagnosticScope := "single " + strings.TrimSuffix(selector, "-pty") + "/pty diagnostic only"
	_, _, _ = targetStopSelector, targetStopCase, targetStopDiagnosticScope
	targetStopMarker, targetStopBody := targetStopMarker, targetStopBody
	if selector == "connection-drop-pty" {
		targetStopMarker = strings.Replace(targetStopMarker, "stage=stop-join", "stage=exit", 1)
		targetStopBody = strings.Replace(targetStopBody, "stage=stop-join", "stage=exit", 1)
	}
	_, _ = targetStopMarker, targetStopBody
	early := "TestP03ProcessCleanup/channel-close/pty"
	raw := []byte("--- FAIL: " + targetStopCase + "\n" + targetStopMarker + "\n" + targetStopBody + "\n" + targetStopTeardown)
	if strings.Contains(safeFailure(raw), "P03_FIXTURE") || strings.Contains(safeFailure(raw), "P03_STOP") {
		t.Fatal("unbound raw marker borrowed")
	}
	bound := "unsuccessful test action: " + targetStopCase + " (fail)"
	for _, m := range []string{targetStopMarker, targetStopBody, targetStopTeardown} {
		bound += "\nFIXTURE_BOUND package=" + checkresult.IntegrationPackage + " case=" + targetStopCase + " " + m
	}
	if got := safeFailure([]byte(bound)); !strings.Contains(got, targetStopMarker) || !strings.Contains(got, targetStopBody) || !strings.Contains(got, targetStopTeardown) {
		t.Fatal("current failure binding lost")
	}
	if got := safeFailure([]byte(strings.ReplaceAll(bound, "case="+targetStopCase, "case="+early))); strings.Contains(got, "P03_FIXTURE") {
		t.Fatal("wrong case attached")
	}
	if got := safeFailure([]byte(strings.ReplaceAll(bound, checkresult.IntegrationPackage, "wrong/package"))); strings.Contains(got, "P03_FIXTURE") {
		t.Fatal("wrong package attached")
	}
	good := fixtureJSON(targetStopCase, "fail", targetStopMarker+"\n"+targetStopBody+"\n"+targetStopTeardown)
	result, e := fixtureEvents(good, targetStopCase)
	if e != nil || !result.Executed || result.Passed || result.Marker != targetStopMarker || result.Body != targetStopBody || result.Teardown != targetStopTeardown {
		t.Fatal("actual failed diagnostic incomplete")
	}
	if _, e := fixtureEvents(fixtureJSON(targetStopCase, "pass", targetStopMarker+"\n"+targetStopBody+"\n"+targetStopTeardown), targetStopCase); e != nil {
		t.Fatal("actual pass not observed")
	}
	for _, bad := range [][]byte{nil, fixtureJSON(targetStopCase, "skip", targetStopMarker), fixtureJSON(early, "fail", targetStopMarker), fixtureJSON(targetStopCase, "fail", targetStopMarker), good[:len(good)-20], append(good, good...), bytes.ReplaceAll(good, []byte(checkresult.IntegrationPackage), []byte("wrong/package"))} {
		if _, e := fixtureEvents(bad, targetStopCase); e == nil {
			t.Fatal("missing/skip/provenance/duplicate/incomplete accepted")
		}
	}
}
func TestP03TargetStopDiagnosticSelection(t *testing.T) {
	for _, selector := range []string{"target-stop-pty", "connection-drop-pty"} {
		t.Run(selector, func(t *testing.T) { testP03TargetStopDiagnosticSelection(t, selector) })
	}
}
func testP03TargetStopDiagnosticSelection(t *testing.T, selector string) {
	targetStopSelector := selector
	targetStopCase := "TestP03ProcessCleanup/" + strings.TrimSuffix(selector, "-pty") + "/pty"
	targetStopDiagnosticScope := "single " + strings.TrimSuffix(selector, "-pty") + "/pty diagnostic only"
	_, _, _ = targetStopSelector, targetStopCase, targetStopDiagnosticScope
	targetStopMarker, targetStopBody := targetStopMarker, targetStopBody
	if selector == "connection-drop-pty" {
		targetStopMarker = strings.Replace(targetStopMarker, "stage=stop-join", "stage=exit", 1)
		targetStopBody = strings.Replace(targetStopBody, "stage=stop-join", "stage=exit", 1)
	}
	_, _ = targetStopMarker, targetStopBody
	invalidReason := rejectEvidence(evidenceReason("synthetic-secret /synthetic/private/path"))
	if !errors.Is(invalidReason, errEvidence) || rejectedEvidenceReason(invalidReason) != reasonUnknown || invalidReason.Error() != "native evidence rejection: UNKNOWN" {
		t.Fatal("typed rejection leaked unknown reason")
	}
	o := options{phase: "P03", host: "windows-vm", fixtureDiagnosticSelector: targetStopSelector, output: "explicit"}
	if validateDiagnosticSelection(o) != nil || len(selectedDiagnosticCases(targetStopSelector)) != 1 || selectedDiagnosticCases(targetStopSelector)[0] != targetStopCase {
		t.Fatal("closed selector unavailable")
	}
	for _, change := range []func(*options){func(o *options) { o.fixtureDiagnosticSelector = "channel-close-pty" }, func(o *options) { o.phase = "P02" }, func(o *options) { o.phase = "P04" }, func(o *options) { o.phase = "P03-PS7" }, func(o *options) { o.host = "matrix" }, func(o *options) { o.fixtureDiagnosticsOnly = true }, func(o *options) { o.traceBoundaryOnly = true }, func(o *options) { o.output = "" }} {
		bad := o
		change(&bad)
		if validateDiagnosticSelection(bad) == nil {
			t.Fatal("incompatible selector accepted")
		}
	}
	oldPrefix, e := remoteDiagnosticPrefix("")
	if e != nil || oldPrefix != "$FixtureDiagnosticsOnly=$true;\n" {
		t.Fatal("old boolean forwarding changed")
	}
	prefix, e := remoteDiagnosticPrefix(targetStopSelector)
	if e != nil || prefix != "$FixtureDiagnosticSelector='"+selector+"';\n" || strings.Contains(prefix, "FixtureDiagnosticsOnly") {
		t.Fatal("selector transport invalid")
	}
	if _, e := remoteDiagnosticPrefix("unknown"); e == nil {
		t.Fatal("unknown remote selector accepted")
	}
	script, e := os.ReadFile("remote.ps1")
	if e != nil || !bytes.Contains(script, []byte("$helperArguments=@('-fixture-diagnostic-selector',$FixtureDiagnosticSelector)")) || !bytes.Contains(script, []byte("$FixtureDiagnosticSelector -cne '"+selector+"'")) {
		t.Fatal("source-bound PowerShell forwarding missing")
	}
	for _, selected := range fixtureDiagnosticCases {
		expected := []string{"tool", "test2json", "-t", "-p", checkresult.IntegrationPackage, "binary", "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=^" + selected + "$"}
		if !equalArgv(fixtureCommand("binary", selected), expected) {
			t.Fatal("old two-case argv changed")
		}
	}
	m, r := selectedCaseEvidenceFixture(targetStopSelector, targetStopCase, targetStopDiagnosticScope)
	if validateFixtureDiagnosticResult(r, m) != nil {
		t.Fatal("valid single failed-case proof rejected")
	}
	raw, _ := json.Marshal(r)
	if _, e := decodeResult(raw, m, false); e != nil {
		t.Fatal("diagnostic envelope rejected")
	}
	if _, e := decodeResult(raw, m, true); e == nil {
		t.Fatal("diagnostic accepted as full native")
	}
	path := filepath.Join(t.TempDir(), "result.json")
	os.WriteFile(path, raw, 0600)
	if _, e := readNative(path, m, "windows", "amd64"); e == nil {
		t.Fatal("diagnostic accepted by matrix")
	}
	if preserveUnacceptedDiagnostic(path, m, r) != nil {
		t.Fatal("diagnostic preservation failed")
	}
	preserved, _ := os.ReadFile(path + ".unaccepted-envelope.json")
	var copy nativeResult
	json.Unmarshal(preserved, &copy)
	if copy.Scope != targetStopDiagnosticScope || copy.DiagnosticSelector != targetStopSelector || copy.DiagnosticInvocationSHA256 != r.DiagnosticInvocationSHA256 || copy.FixtureResults[0] != r.FixtureResults[0] {
		t.Fatal("single-case envelope overwritten")
	}
	for name, change := range map[string]func(*nativeResult){"cross-selector": func(r *nativeResult) {
		if r.DiagnosticSelector == "target-stop-pty" {
			r.DiagnosticSelector = "connection-drop-pty"
		} else {
			r.DiagnosticSelector = "target-stop-pty"
		}
	}, "checksum": func(r *nativeResult) { r.ReportSHA256 = strings.Repeat("a", 64) }, "missing-body": func(r *nativeResult) { r.FixtureResults[0].Body = "" }, "missing-teardown": func(r *nativeResult) { r.FixtureResults[0].Teardown = "" }, "failed-build": func(r *nativeResult) {
		r.Commands = r.Commands[:1]
		r.Commands[0].Passed = false
		r.CommandSHA256 = r.CommandSHA256[:1]
		r.TestBinaries = nil
		r.FixtureResults = nil
	}, "untrusted-marker": func(r *nativeResult) {
		r.FixtureResults[0].Marker += " secret=synthetic-secret /synthetic/private/path"
	}, "script": func(r *nativeResult) { r.ScriptSHA256 = strings.Repeat("a", 64) }, "dispatcher": func(r *nativeResult) { r.DispatcherSHA256 = "" }, "binary": func(r *nativeResult) { r.TestBinaries = nil }, "scope": func(r *nativeResult) { r.Scope = fixtureDiagnosticScope }, "selector": func(r *nativeResult) { r.DiagnosticSelector = "unknown" }, "source": func(r *nativeResult) { r.SourceSHA256 = strings.Repeat("e", 64) }, "invocation": func(r *nativeResult) { r.InvocationSHA256 = strings.Repeat("e", 64) }, "case": func(r *nativeResult) { r.FixtureResults[0].Case = fixtureDiagnosticCases[1] }, "missing": func(r *nativeResult) { r.FixtureResults = nil }, "duplicate": func(r *nativeResult) { r.FixtureResults = append(r.FixtureResults, r.FixtureResults[0]) }, "package": func(r *nativeResult) { r.Commands[1].Argv[5] = "wrong/package" }, "command": func(r *nativeResult) {
		r.Commands[1].Argv[len(r.Commands[1].Argv)-1] = "-test.run=^TestP03ProcessCleanup$"
	}} {
		t.Run(name, func(t *testing.T) {
			m, bad := selectedCaseEvidenceFixture(targetStopSelector, targetStopCase, targetStopDiagnosticScope)
			change(&bad)
			if name != "checksum" {
				bad.ReportSHA256 = nativeReportChecksum(bad)
			}
			b, _ := json.Marshal(bad)
			if validateFixtureDiagnosticResult(bad, m) == nil {
				t.Fatal("invalid single-case envelope accepted")
			}
			if _, e := decodeResult(b, m, false); e == nil {
				t.Fatal("invalid envelope decoded")
			}
			output := filepath.Join(t.TempDir(), "rejected.json")
			if name == "selector" {
				_, original := decodeResult(b, m, false)
				if !errors.Is(original, errEvidence) || rejectedEvidenceReason(original) != "selector" {
					t.Fatal("unsupported selector rejection reason lost")
				}
				if diagnosticRejectedEnvelope(output, m, b, "envelope") == nil {
					t.Fatal("unsupported selector accepted")
				}
				if _, e := os.Stat(output + ".rejected-envelope.json"); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("unsupported selector persisted records")
				}
			} else {
				assertRejectedSelectorRetention(t, output, m, b, "envelope", map[string]string{"cross-selector": "scope", "script": "script", "dispatcher": "hash", "binary": "cardinality", "scope": "scope", "source": "source", "invocation": "invocation", "case": "case", "missing": "cardinality", "duplicate": "cardinality", "package": "command", "command": "command", "checksum": "checksum", "missing-body": "case-observation", "missing-teardown": "case-observation", "failed-build": "cardinality", "untrusted-marker": "case-observation"}[name])
			}
		})
	}
	t.Run("malformed-untrusted-selected-fields", func(t *testing.T) {
		m, reported := selectedCaseEvidenceFixture(targetStopSelector, targetStopCase, targetStopDiagnosticScope)
		raw, _ := json.Marshal(reported)
		for name, bad := range map[string][]byte{
			"child-type": bytes.Replace(raw, []byte(`"child_code":1`), []byte(`"child_code":"synthetic-secret /synthetic/private/path"`), 1),
			"scope-type": bytes.Replace(raw, []byte(`"scope":"`+targetStopDiagnosticScope+`"`), []byte(`"scope":42`), 1),
		} {
			t.Run(name, func(t *testing.T) {
				if bytes.Equal(bad, raw) {
					t.Fatal("malformed input unchanged")
				}
				if _, e := decodeResult(bad, m, false); e == nil {
					t.Fatal("malformed envelope decoded")
				}
				assertRejectedSelectorRetention(t, filepath.Join(t.TempDir(), "rejected.json"), m, bad, "envelope", "shape")
			})
		}
	})
	for _, stage := range []string{"envelope", "profile-binding", "source-archive", "closed-case-contract"} {
		t.Run("unavailable-caller-binding/"+stage, func(t *testing.T) {
			m, reported := selectedCaseEvidenceFixture(targetStopSelector, targetStopCase, targetStopDiagnosticScope)
			// Self-reported, well-formed hashes cannot establish the expected
			// external profile, dispatcher or source archive at a rejected stage.
			if stage == "profile-binding" {
				reported.ProfileSHA256 = strings.Repeat("a", 64)
				reported.DispatcherSHA256 = strings.Repeat("b", 64)
			}
			if stage == "source-archive" {
				reported.SourceArchiveSHA256 = strings.Repeat("a", 64)
			}
			reported.ReportSHA256 = nativeReportChecksum(reported)
			if validateFixtureDiagnosticResult(reported, m) != nil {
				t.Fatal("structural control unexpectedly rejected")
			}
			raw, _ := json.Marshal(reported)
			assertRejectedSelectorRetention(t, filepath.Join(t.TempDir(), "rejected.json"), m, raw, stage, map[string]string{"envelope": "UNKNOWN", "profile-binding": "profile", "source-archive": "archive", "closed-case-contract": "UNKNOWN"}[stage])
		})
	}
	for _, callerReason := range []string{"dispatcher", "script"} {
		t.Run("caller-reason/"+callerReason, func(t *testing.T) {
			m, reported := selectedCaseEvidenceFixture(targetStopSelector, targetStopCase, targetStopDiagnosticScope)
			raw, _ := json.Marshal(reported)
			assertRejectedSelectorRetention(t, filepath.Join(t.TempDir(), "rejected.json"), m, raw, "profile-binding", callerReason)
		})
	}
	t.Run("unknown-original-error", func(t *testing.T) {
		m, reported := selectedCaseEvidenceFixture(targetStopSelector, targetStopCase, targetStopDiagnosticScope)
		raw, _ := json.Marshal(reported)
		output := filepath.Join(t.TempDir(), "rejected.json")
		err := diagnosticRejectedEnvelope(output, m, raw, "envelope", errors.New("synthetic-secret /synthetic/private/path OS exception"))
		safe, e := os.ReadFile(output + ".rejected-envelope.json")
		if e != nil || !errors.Is(err, errEvidence) || rejectedEvidenceReason(err) != reasonUnknown || !bytes.Contains(safe, []byte(`"reason": "UNKNOWN"`)) || bytes.Contains(safe, []byte("synthetic-secret")) || strings.Contains(err.Error(), "synthetic-secret") || strings.Contains(err.Error(), "/synthetic/private/path") || strings.Contains(err.Error(), "OS exception") || bytes.Contains(safe, []byte("OS exception")) {
			t.Fatal("untyped cause leaked or gained a reason")
		}
	})
	m.Phase = "P04"
	if validateFixtureDiagnosticResult(r, m) == nil {
		t.Fatal("wrong phase accepted")
	}
}
func TestP03TeardownDiagnosticBoundaries(t *testing.T) {
	for _, selector := range []string{"target-stop-pty", "connection-drop-pty"} {
		t.Run(selector, func(t *testing.T) { testP03TeardownDiagnosticBoundaries(t, selector) })
	}
}
func testP03TeardownDiagnosticBoundaries(t *testing.T, selector string) {
	targetStopSelector := selector
	targetStopCase := "TestP03ProcessCleanup/" + strings.TrimSuffix(selector, "-pty") + "/pty"
	targetStopDiagnosticScope := "single " + strings.TrimSuffix(selector, "-pty") + "/pty diagnostic only"
	_, _, _ = targetStopSelector, targetStopCase, targetStopDiagnosticScope
	targetStopMarker, targetStopBody := targetStopMarker, targetStopBody
	if selector == "connection-drop-pty" {
		targetStopMarker = strings.Replace(targetStopMarker, "stage=stop-join", "stage=exit", 1)
		targetStopBody = strings.Replace(targetStopBody, "stage=stop-join", "stage=exit", 1)
	}
	_, _ = targetStopMarker, targetStopBody
	good := targetStopMarker + "\n" + targetStopBody + "\n" + targetStopTeardown
	for name, bad := range map[string]string{"missing-body": targetStopMarker + "\n" + targetStopTeardown, "missing-teardown": targetStopMarker + "\n" + targetStopBody, "duplicate": good + "\n" + targetStopTeardown, "enum": strings.Replace(good, "stage=complete service", "stage=unknown service", 1), "unavailable": strings.Replace(good, "service_result_available=true", "service_result_available=false", 1), "numeric": strings.Replace(good, "timers=0", "timers=65537", 1), "availability": strings.Replace(good, "observed_available=true observed=false", "observed_available=false observed=true", 1),
		"cleanup-availability": strings.Replace(good, "cleanup_failed_available=false cleanup_failed=false", "cleanup_failed_available=false cleanup_failed=true", 1), "oversized": good + strings.Repeat("x", 4096), "secret": good + " secret=synthetic-secret"} {
		t.Run(name, func(t *testing.T) {
			if _, e := fixtureEvents(fixtureJSON(targetStopCase, "fail", bad), targetStopCase); e == nil {
				t.Fatal("invalid body/teardown accepted")
			}
		})
	}
	// Real events may split body, summary and registered cleanup across output events.
	raw := fixtureJSON(targetStopCase, "fail", good)
	var events []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte{'\n'}) {
		var e map[string]any
		json.Unmarshal(line, &e)
		events = append(events, e)
	}
	var split []byte
	for _, e := range events {
		if e["Action"] == "output" {
			for _, record := range []string{targetStopBody, targetStopMarker, targetStopTeardown} {
				e["Output"] = record + "\n"
				b, _ := json.Marshal(e)
				split = append(split, append(b, '\n')...)
			}
		} else {
			b, _ := json.Marshal(e)
			split = append(split, append(b, '\n')...)
		}
	}
	if _, e := fixtureEvents(split, targetStopCase); e != nil {
		t.Fatal("split teardown observation lost")
	}
	// Move a teardown record after the selected test fail; strict parser rejects it.
	late := fixtureJSON(targetStopCase, "fail", targetStopMarker+"\n"+targetStopBody)
	needle := []byte(`{"Action":"fail","Package":"` + checkresult.IntegrationPackage + `","Test":"TestP03ProcessCleanup","Output":""}`)
	e, _ := json.Marshal(struct{ Action, Package, Test, Output string }{"output", checkresult.IntegrationPackage, targetStopCase, targetStopTeardown})
	late = bytes.Replace(late, needle, append(append(e, '\n'), needle...), 1)
	if _, e := fixtureEvents(late, targetStopCase); e == nil {
		t.Fatal("late teardown accepted")
	}
}

func selectedCaseEvidenceFixture(selector, selected, scope string) (manifest, nativeResult) {
	m, r := targetStopEvidenceFixture()
	r.Scope, r.DiagnosticSelector = scope, selector
	r.Commands[1].Argv = append([]string{"go"}, fixtureCommand("<private-binaries>/integration.test", selected)...)
	r.FixtureResults[0].Case = selected
	if selector == "connection-drop-pty" {
		r.FixtureResults[0].Marker = strings.Replace(r.FixtureResults[0].Marker, "stage=stop-join", "stage=exit", 1)
		r.FixtureResults[0].Body = strings.Replace(r.FixtureResults[0].Body, "stage=stop-join", "stage=exit", 1)
	}
	r.DiagnosticInvocationSHA256 = diagnosticInvocation(r)
	r.ReportSHA256 = nativeReportChecksum(r)
	return m, r
}

// assertRejectedSelectorRetention exercises the remote rejection handoff without
// treating rejected fields as source-bound fixture observations.
func assertRejectedSelectorRetention(t *testing.T, output string, m manifest, raw []byte, selection ...string) {
	stage := "envelope"
	expectedReason := "UNKNOWN"
	if len(selection) >= 1 {
		stage = selection[0]
	}
	if len(selection) == 2 {
		expectedReason = selection[1]
	} else if len(selection) > 2 {
		t.Fatal("invalid test stage selection")
	}
	t.Helper()
	_, original := decodeResult(raw, m, false)
	if original == nil && expectedReason != "UNKNOWN" {
		original = rejectEvidence(evidenceReason(expectedReason))
	}
	err := diagnosticRejectedEnvelope(output, m, raw, stage, original)
	if original != nil && rejectedEvidenceReason(original) != reasonUnknown && !errors.Is(err, original) {
		t.Fatal("original typed rejection discarded")
	}
	if err == nil || !errors.Is(err, errEvidence) || rejectedEvidenceReason(err) != evidenceReason(expectedReason) || err.Error() != "fixture diagnostic rejected at "+stage+"; provenance unavailable\nnative evidence rejection: "+expectedReason {
		t.Fatal("rejection lost fixed stage/unavailable provenance")
	}
	path := output + ".rejected-envelope.json"
	safe, e := os.ReadFile(path)
	if e != nil {
		t.Fatal("rejection observation omitted")
	}
	var observation struct {
		SchemaVersion int             `json:"schema_version"`
		Stage         string          `json:"stage"`
		SourceSHA     string          `json:"source_manifest_sha256"`
		ReturnedSHA   string          `json:"returned_envelope_sha256"`
		Validated     bool            `json:"validated"`
		Records       []fixtureResult `json:"unaccepted_records"`
		Reason        string          `json:"reason"`
	}
	decoder := json.NewDecoder(bytes.NewReader(safe))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&observation) != nil || checkresult.CheckJSON(safe) != nil || observation.SchemaVersion != 1 || observation.Stage != stage || observation.SourceSHA != digest(manifestBytes(m)) || observation.ReturnedSHA != digest(raw) || observation.Validated || len(observation.Records) != 0 || observation.Reason != expectedReason {
		t.Fatal("rejected observations gained untrusted fields")
	}
	for _, secret := range []string{"synthetic-secret", "/synthetic/private/path", "P03_FIXTURE", "P03_STOP", "P03_TEARDOWN"} {
		if bytes.Contains(safe, []byte(secret)) || strings.Contains(err.Error(), secret) {
			t.Fatal("rejection forwarded untrusted content")
		}
	}
	if _, e := decodeResult(safe, m, true); e == nil {
		t.Fatal("rejected artifact accepted as full native")
	}
	if _, e := readNative(path, m, "windows", "amd64"); e == nil {
		t.Fatal("rejected artifact accepted by matrix")
	}
	if _, e := checkresult.DecodePS7Proof(safe); e == nil {
		t.Fatal("rejected artifact accepted by PS7")
	}
}
