package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
	"io"
	"strings"
)

// evidenceReason names only an original validation boundary, never a reported
// value, OS error or inference about a product assertion.
type evidenceReason string

const reasonUnknown evidenceReason = "UNKNOWN"

func closedEvidenceReason(reason evidenceReason) evidenceReason {
	switch reason {
	case "p06-top-envelope", "p06-checksum", "p06-gate", "p06-cardinality", "p06-source-epoch", "p06-privilege", "p06-fixture", "p06-modes", "p06-native-cases", "p06-script", "p06-artifacts", "p06-test-binaries", "p06-hashes", "p06-commands", "p06-stop", reasonUnknown, "shape", "platform", "source", "profile", "scope", "phase", "selector", "invocation", "checksum", "cardinality", "hash", "asset", "script", "case", "case-observation", "command", "result", "dispatcher", "archive", "report-read":
		return reason
	default:
		return reasonUnknown
	}
}

type evidenceRejection struct{ reason evidenceReason }

func (e *evidenceRejection) Error() string {
	return "native evidence rejection: " + string(closedEvidenceReason(e.reason))
}
func (e *evidenceRejection) Unwrap() error { return errEvidence }
func rejectEvidence(reason evidenceReason) error {
	return &evidenceRejection{closedEvidenceReason(reason)}
}
func rejectedEvidenceReason(err error) evidenceReason {
	var rejected *evidenceRejection
	if errors.As(err, &rejected) {
		return closedEvidenceReason(rejected.reason)
	}
	return reasonUnknown
}

func decodeResult(raw []byte, m manifest, requiredPass bool) (nativeResult, error) {
	return decodeResultForPlatform(raw, m, requiredPass, "windows", "amd64")
}
func decodeResultForPlatform(raw []byte, m manifest, requiredPass bool, osName, arch string) (nativeResult, error) {
	var r nativeResult
	if len(raw) > outputLimit || checkresult.CheckJSON(raw) != nil {
		return r, rejectEvidence("shape")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil {
		return r, rejectEvidence("shape")
	}
	var extra any
	if d.Decode(&extra) != io.EOF || r.SchemaVersion != 1 {
		return r, rejectEvidence("shape")
	}
	if r.OS != osName || r.Arch != arch {
		return r, rejectEvidence("platform")
	}
	if r.SourceSHA256 != digest(manifestBytes(m)) || r.Commit != m.Commit || r.Dirty != m.Dirty {
		return r, rejectEvidence("source")
	}
	// Orchestration evidence exists only for P02/P03/P04 sources that carry it;
	// historical single-command reports keep their original shape.
	if r.IntegrationSuite != nil && (!integrationSuitePhase(manifestPhase(m)) || !integrationSuiteSource(m)) {
		return r, rejectEvidence("shape")
	}
	if r.OSVersion == "" || r.PowerShell == "" || r.Go != "go version "+toolchain.Name()+" "+osName+"/"+arch || !strings.HasPrefix(r.OpenSSH, "OpenSSH_") {
		return r, rejectEvidence("platform")
	}
	if r.Host != "local" && !remoteHost(r.Host) {
		return r, rejectEvidence("profile")
	}
	if remoteHost(r.Host) {
		if r.Profile != r.Host || !hashValue(r.ProfileSHA256) || !hashValue(r.ScriptSHA256) || (r.Host == "windows-vm" && !hashValue(r.ToolchainSHA256)) {
			return r, rejectEvidence("profile")
		}
	} else if r.Profile != "" || r.ProfileSHA256 != "" {
		return r, rejectEvidence("profile")
	}
	if manifestPhase(m) != "P04" && manifestPhase(m) != "P05" && manifestPhase(m) != "P06" && r.Scope != fixtureDiagnosticScope && r.Scope != targetStopDiagnosticScope && r.Scope != connectionDropDiagnosticScope && (r.ReportSHA256 != "" || r.SourceArchiveSHA256 != "" || (r.ScriptSHA256 != "" && !remoteHost(r.Host)) || len(r.RaceCases) != 0 || len(r.NativeHelperCases) != 0) {
		return r, rejectEvidence("scope")
	}
	if requiredPass && (r.Scope != "" || len(r.FixtureResults) != 0 || r.DiagnosticSelector != "" || r.DiagnosticInvocationSHA256 != "") {
		return r, rejectEvidence("scope")
	}
	if r.DiagnosticSelector == "" && r.DiagnosticInvocationSHA256 != "" {
		return r, rejectEvidence("invocation")
	}
	if r.DiagnosticSelector != "" || r.Scope == targetStopDiagnosticScope || r.Scope == connectionDropDiagnosticScope {
		if manifestPhase(m) != "P03" {
			return r, rejectEvidence("phase")
		}
		if !supportedDiagnosticSelector(r.DiagnosticSelector) {
			return r, rejectEvidence("selector")
		}
		if r.Scope != selectedDiagnosticScope(r.DiagnosticSelector) {
			return r, rejectEvidence("scope")
		}
		if err := validateFixtureDiagnosticResult(r, m); err != nil {
			return r, err
		}
	}
	if !requiredPass {
		return r, nil
	}
	if manifestPhase(m) == "P06" {
		return r, validateP06NativeResult(r, m)
	}
	if r.P06Fixture != nil {
		return r, errEvidence
	}
	if manifestPhase(m) == "P05" {
		return r, validateP05NativeResult(r, m)
	}
	if r.P05Fixture != nil || len(r.SourceModes) != 0 || r.SourceModesBeforeSHA256 != "" || r.SourceModesAfterSHA256 != "" {
		return r, errEvidence
	}
	if manifestPhase(m) == "P04" {
		return r, validateP04NativeResult(r, m)
	}
	supplemental := supplementalCommandCount(m)
	count, offset := 5+supplemental, 0
	if manifestPhase(m) == "P03" {
		count, offset = 9+supplemental, 2
	}
	if !r.Passed || checkresult.Validate(r.Gate, manifestPhase(m)) != nil || len(r.Commands) != count || len(r.Artifacts) != 3 {
		return r, errEvidence
	}
	artifacts := map[string]bool{}
	for _, a := range r.Artifacts {
		if artifacts[a.Name] || a.Name != "syt" && a.Name != "syt-server" && a.Name != "checktests" || len(a.SHA256) != 64 {
			return r, errEvidence
		}
		if _, e := hex.DecodeString(a.SHA256); e != nil {
			return r, errEvidence
		}
		artifacts[a.Name] = true
	}
	for i, c := range r.Commands {
		suiteDirectory := integrationSuiteSource(m) && i >= count-supplemental && c.CWD == integrationSuiteDirectory
		if !c.Passed || c.CWD != "<frozen-source>" && !suiteDirectory || len(c.Argv) == 0 {
			return r, errEvidence
		}
	}
	if strings.Join(r.Commands[0].Argv, " ") != "go mod verify" {
		return r, errEvidence
	}
	for i, name := range []string{"syt", "syt-server", "checktests"} {
		args := r.Commands[i+1].Argv
		pkg := "./cmd/" + name
		if name == "checktests" {
			pkg = "./tools/checktests"
		}
		expected := []string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "<private-binaries>/" + name, pkg}
		if strings.Join(args, "\x00") != strings.Join(expected, "\x00") {
			return r, errEvidence
		}
	}
	expectedChecker := "<private-binaries>/checktests -phase " + manifestPhase(m) + " -json"
	if manifestPhase(m) == "P03" {
		expectedChecker = "<private-binaries>/checktests -phase P03 -test-binary <private-binaries>/integration.test -json"
	}
	if strings.Join(r.Commands[4+offset].Argv, " ") != expectedChecker {
		return r, errEvidence
	}
	if integrationSuiteSource(m) {
		if validateIntegrationSuite(r, m, count-supplemental) != nil {
			return r, errEvidence
		}
	} else if strings.Join(r.Commands[count-1].Argv, "\x00") != strings.Join(append([]string{"go"}, nativeTestArgsPhase(manifestPhase(m))...), "\x00") {
		return r, errEvidence
	}
	if manifestPhase(m) != "P03" && r.P02Gate != nil {
		return r, errEvidence
	}
	if manifestPhase(m) == "P03" {
		if r.P02Gate == nil || checkresult.Validate(*r.P02Gate, "P02") != nil || strings.Join(r.Commands[8].Argv, " ") != "<private-binaries>/checktests -phase P02 -json" {
			return r, errEvidence
		}
		if r.SourceBeforeSHA256 != r.SourceSHA256 || r.SourceAfterSHA256 != r.SourceSHA256 {
			return r, errEvidence
		}
		expectedNative := []string{"go", "tool", "test2json", "-t", "-p", "github.com/ZaneL1u/share-your-terminal/tests/native", "<private-binaries>/native.test", "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=" + nativeRootPattern(nativeRequiredPhase("P03"))}
		if strings.Join(r.Commands[7].Argv, "\x00") != strings.Join(expectedNative, "\x00") {
			return r, errEvidence
		}
		required := nativeRequired()
		seen := map[string]bool{}
		previous := ""
		for _, name := range r.NativeCases {
			top, _, _ := strings.Cut(name, "/")
			allowed := false
			for _, root := range required["github.com/ZaneL1u/share-your-terminal/tests/native"] {
				if root == top {
					allowed = true
				}
			}
			if !allowed || name <= previous || seen[name] {
				return r, errEvidence
			}
			seen[name] = true
			previous = name
		}
		for _, name := range required["github.com/ZaneL1u/share-your-terminal/tests/native"] {
			if !seen[name] {
				return r, errEvidence
			}
		}
		if len(r.CommandSHA256) != 9+supplemental || len(r.TestBinaries) != 2 {
			return r, errEvidence
		}
		for _, value := range append(append([]string{r.DispatcherSHA256, r.EnvironmentSHA256, r.InvocationSHA256, r.WorkingDirectorySHA256}, r.CommandSHA256...), r.TestBinaries[0].SHA256, r.TestBinaries[1].SHA256) {
			if len(value) != 64 {
				return r, errEvidence
			}
			if _, e := hex.DecodeString(value); e != nil {
				return r, errEvidence
			}
		}
		if len(r.TestBinaries) != 2 || len(r.DispatcherSHA256) != 64 || len(r.EnvironmentSHA256) != 64 || r.Privilege == "" || r.Privilege == "token-unavailable" {
			return r, errEvidence
		}
		for i, name := range []string{"integration", "native"} {
			if r.TestBinaries[i].Name != name+".test" || len(r.TestBinaries[i].SHA256) != 64 {
				return r, errEvidence
			}
			if _, e := hex.DecodeString(r.TestBinaries[i].SHA256); e != nil {
				return r, errEvidence
			}
			expected := []string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/" + name + ".test", "./tests/" + name}
			if strings.Join(r.Commands[4+i].Argv, "\x00") != strings.Join(expected, "\x00") {
				return r, errEvidence
			}
		}
	}
	return r, nil
}
