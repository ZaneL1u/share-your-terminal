package main

import (
	"errors"
	"strings"
	"testing"
)

func TestTraceBoundaryDiagnosticsClosed(t *testing.T) {
	raw := []byte("SECRET private path arbitrary error\nP04_TRACE stage=positiveRead status=failed class=runtime code=-2146233087\nSECRET")
	if result := traceBoundaryDiagnostic(raw, errors.New("secret")); strings.Contains(result, "SECRET") || !strings.Contains(result, "stage=positiveRead") {
		t.Fatal("unbounded diagnostic")
	}
	if validTraceBoundaryProof(raw) {
		t.Fatal("failed fabricated proof")
	}
	raw = []byte("READ-BOUNDARIES-PASSED")
	if !validTraceBoundaryProof(raw) {
		t.Fatal("actual fixed proof")
	}
	for _, bad := range [][]byte{append(raw, []byte("\nextra")...), raw[:len(raw)-1], []byte("P04_TRACE stage=positiveRead status=passed class=none code=0\nREAD-BOUNDARIES-PASSED")} {
		if validTraceBoundaryProof(bad) {
			t.Fatal("partial/duplicate/altered marker accepted")
		}
	}
}

func TestTraceBoundaryBothFailuresPreserved(t *testing.T) {
	raw := []byte("P04_TRACE stage=addRule status=failed class=runtime code=-2146233087\nP04_TRACE stage=restoreACL status=failed class=access code=-2147024891\n")
	got := traceBoundaryDiagnostic(raw, errors.New("private exception"))
	if !strings.Contains(got, "stage=addRule") || !strings.Contains(got, "stage=restoreACL") || strings.Contains(got, "private") {
		t.Fatal("primary/restoration failure lost or leaked")
	}
	if got = safeFailure(append([]byte("--- FAIL: TestNativeOwnedTraceReadBoundaries\n"), raw...)); !strings.Contains(got, "stage=addRule") || !strings.Contains(got, "stage=restoreACL") {
		t.Fatal("report omitted failure")
	}
}

func TestTraceBoundaryProofRejectsDuplicatesAndDiagnostics(t *testing.T) {
	for _, raw := range []string{"READ-BOUNDARIES-PASSED\nREAD-BOUNDARIES-PASSED", "READ-BOUNDARIES-PASSED\nP04_TRACE stage=restoreACL status=failed class=io code=1", "READ-BOUNDARIES-PASSED extra", "P04_TRACE stage=unknown status=failed class=runtime code=1"} {
		if validTraceBoundaryProof([]byte(raw)) {
			t.Fatal("altered proof accepted")
		}
	}
}

func TestTraceBoundaryScriptStagesAndRestoration(t *testing.T) {
	script := traceBoundaryScript("SYNTHETIC_IDENTITY", "'synthetic-dir'", "'synthetic-name'")
	for _, stage := range []string{"savedACL", "savedDescriptor", "freshACL", "foreignSID", "foreignRule", "addRule", "setACL", "effectiveACE", "protectedReject", "restoreACL", "restoreVerify", "restoredRead"} {
		if !strings.Contains(script, "$traceStage='"+stage+"'") {
			t.Fatalf("missing stage %s", stage)
		}
	}
	for _, assertion := range []string{"GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])", "InheritOnly", "S-1-1-0", "FileSystemRights]::Read", "finally", "TraceFailure $primaryStage $primary", "TraceFailure $restoreStage $restoreFailure", "GetSecurityDescriptorSddlForm"} {
		if !strings.Contains(script, assertion) {
			t.Fatalf("missing boundary assertion %s", assertion)
		}
	}
	if strings.Contains(script, ".Exception.Message") || strings.Count(script, "WriteLine('READ-BOUNDARIES-PASSED')") != 1 {
		t.Fatal("non-sensitive exact proof contract changed")
	}
}

func TestTraceBoundaryModuleDiagnosticClosed(t *testing.T) {
	raw := []byte("P04_TRACE stage=savedACL status=failed class=runtime code=-2146233087 reason=autoload inner=-2146233087 security_module=absent ps_edition=Desktop")
	got := traceBoundaryDiagnostic(raw, errors.New("private"))
	if !strings.Contains(got, "reason=autoload") || !strings.Contains(got, "security_module=absent") {
		t.Fatal("bounded module evidence missing")
	}
	if got = traceBoundaryDiagnostic([]byte(strings.Replace(string(raw), "reason=autoload", "reason=SECRET", 1)), nil); strings.Contains(got, "SECRET") {
		t.Fatal("unknown diagnostic leaked")
	}
}

func TestTracePowerShellEnvironmentIsolation(t *testing.T) {
	parent := []string{"PATH=synthetic", "PSModulePath=synthetic-7", "pSmOdUlEpAtH=synthetic-alias", "GOTOOLCHAIN=go1.26.10", "SystemRoot=synthetic-system", "OTHER=PSModulePath=literal"}
	before := append([]string(nil), parent...)
	child := tracePowerShellEnvironment(parent)
	if strings.Join(child, "\x00") != "PATH=synthetic\x00GOTOOLCHAIN=go1.26.10\x00SystemRoot=synthetic-system\x00OTHER=PSModulePath=literal" {
		t.Fatal("removed wrong child environment values")
	}
	if strings.Join(parent, "\x00") != strings.Join(before, "\x00") {
		t.Fatal("parent environment changed")
	}
	child[0] = "changed"
	if parent[0] != "PATH=synthetic" {
		t.Fatal("child aliases parent array")
	}
	if len(tracePowerShellEnvironment(nil)) != 0 {
		t.Fatal("empty environment expanded")
	}
}
