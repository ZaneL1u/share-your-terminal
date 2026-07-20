package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

const traceHelperScope = "P04 trace-boundary helper only"
const traceHelperPackage = "github.com/ZaneL1u/share-your-terminal/tests/integration/nativep02"

func traceHelperRequired(osName string) map[string][]string {
	names := []string{"TestTraceBoundaryDiagnosticsClosed", "TestTraceBoundaryBothFailuresPreserved", "TestTraceBoundaryProofRejectsDuplicatesAndDiagnostics", "TestTraceBoundaryScriptStagesAndRestoration", "TestRemoteStageRecordStrict", "TestTracedWrapperReusesOwnedIdentity", "TestTraceHelperProofClosed", "TestTraceHelperScopeAndBinding", "TestTraceHelperPreservesPriorEvidence", "TestTraceBoundaryModuleDiagnosticClosed", "TestTracePowerShellEnvironmentIsolation"}
	if osName == "windows" {
		names = append(names, "TestNativePreflightWindowsChannel", "TestNativeOwnedTraceReadBoundaries", "TestNativeTraceBoundaryDiagnosticFailures", "TestNativeTracePowerShell7Parent")
	}
	return map[string][]string{traceHelperPackage: names}
}

// This submode shares the full dispatcher's staging, environment, source archive,
// report writer and owned cleanup. Only the selected helper execution is narrow.
func runTraceHelper(ctx context.Context, root string, m manifest, r *nativeResult) (err error) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		return errEvidence
	}
	r.Scope = traceHelperScope
	r.Limits = []string{"helper-only trace fixture/validator evidence; not full P04 native/matrix or release acceptance", "other architectures, ordinary-user Windows, manual desktop console, real >24h and signed release remain pending"}
	if runtime.GOOS != "windows" {
		r.Limits = append(r.Limits, "Windows GetAcl/Everyone ACE/protected Windows ReadTrace assertions inapplicable on this OS; portable proof/script/identity validators actually executed")
	}
	if runtime.GOOS == "windows" && r.Elevated {
		r.Limits = append(r.Limits, "Windows ordinary-user validation waived; elevated token does not prove ordinary-user support")
	}
	bin, e := privateTemp()
	if e != nil {
		return e
	}
	remove := ownedRemoval(bin)
	defer func() { err = errors.Join(err, remove()) }()
	env, e := raceEnvironment(ctx, root, bin)
	if e != nil {
		return e
	}
	r.EnvironmentSHA256 = digest([]byte(strings.Join(env, "\x00")))
	binary := nativeBinaryPath(bin, "nativep02-race")
	args := []string{"test", "-c", "-race", "-trimpath", "-o", binary, "./tests/integration/nativep02"}
	raw, e := command(ctx, root, env, "go", args...)
	r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, "go", args))
	r.Commands = append(r.Commands, commandRecord{[]string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/nativep02-race.test", "./tests/integration/nativep02"}, "<frozen-source>", e == nil})
	if e != nil {
		recordNativeCommandFailure(r, raw, e)
		return errors.New("trace helper build failed")
	}
	content, e := os.ReadFile(binary)
	if e != nil {
		return errEvidence
	}
	r.TestBinaries = []artifact{{"nativep02-race.test", digest(content)}}
	required := traceHelperRequired(runtime.GOOS)
	cwd := filepath.Join(root, "tests", "integration", "nativep02")
	args = []string{"tool", "test2json", "-t", "-p", traceHelperPackage, binary, "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=" + nativeRootPattern(required)}
	raw, e = command(ctx, cwd, env, "go", args...)
	r.CommandSHA256 = append(r.CommandSHA256, commandDigest(cwd, "go", args))
	cases, validation := checkresult.ValidateEvents(bytes.NewReader(raw), required)
	e = errors.Join(e, validation)
	if runtime.GOOS == "windows" {
		e = errors.Join(e, validateTraceHelperProof(raw))
		proof := regexp.MustCompile(`P04_PS7_PARENT (inherited=(autoload-failed|compatible) normalized=passed|inapplicable=pwsh-unavailable)`).FindAllString(string(raw), 2)
		if len(proof) != 1 {
			e = errors.Join(e, errEvidence)
		} else {
			r.Limits = append(r.Limits, "PowerShell7 parent comparison: "+proof[0])
		}
	}
	visible := append([]string{"go"}, args...)
	visible[6] = "<private-binaries>/nativep02-race.test"
	r.Commands = append(r.Commands, commandRecord{visible, "<frozen-source>/tests/integration/nativep02", e == nil})
	if e != nil {
		recordNativeCommandFailure(r, raw, e)
		return errors.New("trace helper boundary execution failed")
	}
	r.NativeHelperCases = cases[traceHelperPackage]
	if runtime.GOOS == "windows" {
		r.TraceBoundaryProof = "READ-BOUNDARIES-PASSED"
	} else {
		r.TraceBoundaryProof = "Windows assertions inapplicable"
	}
	content, e = os.ReadFile(binary)
	if e != nil || digest(content) != r.TestBinaries[0].SHA256 {
		return errEvidence
	}
	if verify(root, m) != nil || rejectExtraSource(root, m) != nil {
		return errEvidence
	}
	r.SourceAfterSHA256 = digest(manifestBytes(m))
	return nil
}

func validateTraceHelperProof(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	count := 0
	for {
		var encoded json.RawMessage
		e := d.Decode(&encoded)
		if e == io.EOF {
			break
		}
		if e != nil {
			return errEvidence
		}
		var event struct{ Test, Action, Output string }
		if checkresult.CheckJSON(encoded) != nil || json.Unmarshal(encoded, &event) != nil {
			return errEvidence
		}
		if event.Test == "TestNativeOwnedTraceReadBoundaries" && event.Action == "output" && strings.Contains(event.Output, "P04_TRACE_PROOF") {
			marker := strings.SplitN(event.Output, "P04_TRACE_PROOF ", 2)
			if len(marker) != 2 || !validTraceBoundaryProof([]byte(marker[1])) {
				return errEvidence
			}
			count++
		}
	}
	if count != 1 {
		return errEvidence
	}
	return nil
}

func validateTraceHelperResult(r nativeResult, m manifest) error {
	if !r.Passed || r.Scope != traceHelperScope || r.ReportSHA256 != nativeReportChecksum(r) || r.SourceBeforeSHA256 != r.SourceSHA256 || r.SourceAfterSHA256 != r.SourceSHA256 || r.SourceSHA256 != digest(manifestBytes(m)) || len(r.Commands) != 2 || len(r.CommandSHA256) != 2 || len(r.TestBinaries) != 1 || r.TestBinaries[0].Name != "nativep02-race.test" || len(r.Artifacts) != 0 || r.Privilege == "" || r.Privilege == "token-unavailable" {
		return errEvidence
	}
	if r.Commit != m.Commit || r.Dirty != m.Dirty || r.Go != "go version "+toolchain.Name()+" "+r.OS+"/"+r.Arch || r.OSVersion == "" || r.PowerShell == "" || r.Gate.Phase != "" || len(r.NativeCases) != 0 || len(r.RaceCases) != 0 || len(r.SameSessionControllers) != 0 {
		return errEvidence
	}
	if r.OS == "windows" {
		count := 0
		for _, limit := range r.Limits {
			for _, proof := range []string{"P04_PS7_PARENT inherited=autoload-failed normalized=passed", "P04_PS7_PARENT inherited=compatible normalized=passed", "P04_PS7_PARENT inapplicable=pwsh-unavailable"} {
				if limit == "PowerShell7 parent comparison: "+proof {
					count++
				}
			}
		}
		if count != 1 {
			return errEvidence
		}
		if r.TraceBoundaryProof != "READ-BOUNDARIES-PASSED" || !strings.HasPrefix(r.Privilege, "TokenElevation=") || strings.Contains(r.Privilege, "TokenElevation=true") != r.Elevated {
			return errEvidence
		}
	} else {
		if r.OS != "darwin" || r.TraceBoundaryProof != "Windows assertions inapplicable" || !strings.HasPrefix(r.Privilege, "effective_uid=") {
			return errEvidence
		}
	}
	for _, v := range append([]string{r.SourceArchiveSHA256, r.ScriptSHA256, r.DispatcherSHA256, r.EnvironmentSHA256, r.InvocationSHA256, r.WorkingDirectorySHA256, r.TestBinaries[0].SHA256}, r.CommandSHA256...) {
		if len(v) != 64 || strings.Trim(v, "0123456789abcdef") != "" {
			return errEvidence
		}
	}
	for _, c := range r.Commands {
		if !c.Passed {
			return errEvidence
		}
	}
	expected := []commandRecord{{[]string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/nativep02-race.test", "./tests/integration/nativep02"}, "<frozen-source>", true}, {[]string{"go", "tool", "test2json", "-t", "-p", traceHelperPackage, "<private-binaries>/nativep02-race.test", "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=" + nativeRootPattern(traceHelperRequired(r.OS))}, "<frozen-source>/tests/integration/nativep02", true}}
	for i, c := range expected {
		if !equalArgv(c.Argv, r.Commands[i].Argv) || c.CWD != r.Commands[i].CWD {
			return errEvidence
		}
	}
	if checkresult.ValidateCaseNames(map[string][]string{traceHelperPackage: r.NativeHelperCases}, traceHelperRequired(r.OS)) != nil {
		return errEvidence
	}
	scriptBound := false
	for _, f := range m.Files {
		if f.Path == "tests/integration/nativep02/remote.ps1" && f.SHA256 == r.ScriptSHA256 {
			scriptBound = true
		}
	}
	if !scriptBound {
		return errEvidence
	}
	return nil
}

func protectPriorFullReport(path string) error {
	if path == "" {
		return errEvidence
	}
	info, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil || !info.Mode().IsRegular() || info.Size() > outputLimit || !noReparse(path) {
		return errEvidence
	}
	raw, e := os.ReadFile(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return errEvidence
	}
	var prior nativeResult
	if json.Unmarshal(raw, &prior) != nil || prior.Scope != traceHelperScope {
		return errors.New("helper output would replace prior full or unknown evidence")
	}
	return nil
}
