package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestTraceHelperProofClosed(t *testing.T) {
	event := map[string]string{"Test": "TestNativeOwnedTraceReadBoundaries", "Action": "output", "Output": "    trace_windows_test.go:1: P04_TRACE_PROOF READ-BOUNDARIES-PASSED\n"}
	raw, _ := json.Marshal(event)
	if validateTraceHelperProof(raw) != nil {
		t.Fatal("exact Windows proof rejected")
	}
	for _, invalid := range [][]byte{nil, []byte("{}"), []byte(strings.Replace(string(raw), `"Action":"output"`, `"Action":"output","action":"output"`, 1)), append(append([]byte(nil), raw...), raw...), []byte(strings.Replace(string(raw), "READ-BOUNDARIES-PASSED", "READ-BOUNDARIES-PASSED extra", 1)), []byte(strings.Replace(string(raw), "TestNativeOwnedTraceReadBoundaries", "TestWrong", 1))} {
		if validateTraceHelperProof(invalid) == nil {
			t.Fatal("missing/duplicate/altered/wrong-test proof accepted")
		}
	}
}

func traceHelperFixture(osName string) (manifest, nativeResult) {
	arch := "amd64"
	if osName == "darwin" {
		arch = "arm64"
	}
	m, r := p04EvidenceFixture(osName, arch)
	r.Scope = traceHelperScope
	r.Gate = gateResult{}
	r.Artifacts = nil
	r.NativeCases = nil
	r.RaceCases = nil
	r.Commands = []commandRecord{{[]string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/nativep02-race.test", "./tests/integration/nativep02"}, "<frozen-source>", true}, {[]string{"go", "tool", "test2json", "-t", "-p", traceHelperPackage, "<private-binaries>/nativep02-race.test", "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=" + nativeRootPattern(traceHelperRequired(osName))}, "<frozen-source>/tests/integration/nativep02", true}}
	r.CommandSHA256 = r.CommandSHA256[:2]
	r.TestBinaries = []artifact{{"nativep02-race.test", strings.Repeat("b", 64)}}
	r.NativeHelperCases = traceHelperRequired(osName)[traceHelperPackage]
	sort.Strings(r.NativeHelperCases)
	r.TraceBoundaryProof = "Windows assertions inapplicable"
	if osName == "windows" {
		r.TraceBoundaryProof = "READ-BOUNDARIES-PASSED"
		r.Limits = append(r.Limits, "PowerShell7 parent comparison: P04_PS7_PARENT inapplicable=pwsh-unavailable")
	}
	r.ReportSHA256 = nativeReportChecksum(r)
	return m, r
}
func TestTraceHelperScopeAndBinding(t *testing.T) {
	for _, osName := range []string{"darwin", "windows"} {
		m, r := traceHelperFixture(osName)
		if validateTraceHelperResult(r, m) != nil {
			t.Fatal("valid helper envelope rejected", osName)
		}
		if validateP04NativeResult(r, m) == nil {
			t.Fatal("helper counted as full native")
		}
		good, _ := json.Marshal(r)
		for _, change := range []func(*nativeResult){func(r *nativeResult) { r.Scope = "" }, func(r *nativeResult) { r.TraceBoundaryProof = "" }, func(r *nativeResult) { r.NativeHelperCases = nil }, func(r *nativeResult) { r.NativeHelperCases = append(r.NativeHelperCases, r.NativeHelperCases[0]) }, func(r *nativeResult) { r.SourceAfterSHA256 = "" }, func(r *nativeResult) { r.ScriptSHA256 = strings.Repeat("e", 64) }, func(r *nativeResult) { r.Commands[1].Argv[len(r.Commands[1].Argv)-1] = "-test.run=^ZeroMatch$" }, func(r *nativeResult) { r.Go = "go version go1.26.5" }, func(r *nativeResult) { r.Dirty = !r.Dirty }, func(r *nativeResult) { r.Privilege = "token-unavailable" }} {
			var bad nativeResult
			json.Unmarshal(good, &bad)
			change(&bad)
			bad.ReportSHA256 = nativeReportChecksum(bad)
			if validateTraceHelperResult(bad, m) == nil {
				t.Fatal("invalid helper envelope accepted")
			}
		}
	}
}

func TestTraceHelperPreservesPriorEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	if protectPriorFullReport(path) != nil {
		t.Fatal("new ignored evidence output refused")
	}
	_, full := p04EvidenceFixture("darwin", "arm64")
	raw, _ := json.Marshal(full)
	os.WriteFile(path, raw, 0600)
	if protectPriorFullReport(path) == nil {
		t.Fatal("prior full report could be replaced")
	}
	_, helper := traceHelperFixture("darwin")
	raw, _ = json.Marshal(helper)
	os.WriteFile(path, raw, 0600)
	if protectPriorFullReport(path) != nil {
		t.Fatal("helper output refused")
	}
	for _, o := range []options{{phase: "P02", host: "local", traceBoundaryOnly: true}, {phase: "P03", host: "local", traceBoundaryOnly: true}, {phase: "P04", host: "matrix", traceBoundaryOnly: true}} {
		if run(context.Background(), o) == nil {
			t.Fatal("helper scope expanded to other phase/matrix")
		}
	}
}
