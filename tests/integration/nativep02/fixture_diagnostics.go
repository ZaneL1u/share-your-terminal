package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

const targetStopSelector = "target-stop-pty"
const targetStopCase = "TestP03ProcessCleanup/target-stop/pty"
const targetStopDiagnosticScope = "single target-stop/pty diagnostic only"
const connectionDropSelector = "connection-drop-pty"
const connectionDropCase = "TestP03ProcessCleanup/connection-drop/pty"
const connectionDropDiagnosticScope = "single connection-drop/pty diagnostic only"

func supportedDiagnosticSelector(selector string) bool {
	return selector == targetStopSelector || selector == connectionDropSelector
}
func selectedDiagnosticScope(selector string) string {
	switch selector {
	case targetStopSelector:
		return targetStopDiagnosticScope
	case connectionDropSelector:
		return connectionDropDiagnosticScope
	case "":
		return fixtureDiagnosticScope
	default:
		return ""
	}
}

func validateDiagnosticSelection(o options) error {
	if o.fixtureDiagnosticSelector == "" {
		return nil
	}
	if !supportedDiagnosticSelector(o.fixtureDiagnosticSelector) || o.phase != "P03" || o.host == "matrix" || o.fixtureDiagnosticsOnly || o.traceBoundaryOnly || o.output == "" {
		return errEvidence
	}
	return nil
}
func remoteDiagnosticPrefix(selector string) (string, error) {
	if selector == "" {
		return "$FixtureDiagnosticsOnly=$true;\n", nil
	}
	if !supportedDiagnosticSelector(selector) {
		return "", errEvidence
	}
	return "$FixtureDiagnosticSelector='" + selector + "';\n", nil
}
func selectedDiagnosticCases(selector string) []string {
	if selector == connectionDropSelector {
		return []string{connectionDropCase}
	}
	if selector == targetStopSelector {
		return []string{targetStopCase}
	}
	if selector == "" {
		return fixtureDiagnosticCases
	}
	return nil
}
func diagnosticInvocation(r nativeResult) string {
	if r.DiagnosticSelector == connectionDropSelector {
		return digest([]byte(r.InvocationSHA256 + "\x00" + r.SourceSHA256 + "\x00P03\x00" + r.DiagnosticSelector + "\x00" + checkresult.IntegrationPackage + "\x00" + connectionDropCase + "\x00" + connectionDropDiagnosticScope))
	}
	return digest([]byte(r.InvocationSHA256 + "\x00" + r.SourceSHA256 + "\x00P03\x00" + r.DiagnosticSelector + "\x00" + checkresult.IntegrationPackage + "\x00" + targetStopCase))
}

const fixtureDiagnosticScope = "two fixed native fixture diagnostics only"

var fixtureDiagnosticCases = []string{"TestP02OpenSSHBoundary/managed-subprocess-cancel", "TestP03ProcessCleanup/channel-close/pty"}

type fixtureResult struct {
	Case                 string `json:"case"`
	Executed             bool   `json:"executed"`
	Passed               bool   `json:"passed"`
	ChildResultAvailable bool   `json:"child_result_available"`
	ChildCode            int    `json:"child_code"`
	Marker               string `json:"marker"`
	Body                 string `json:"body,omitempty"`
	Teardown             string `json:"teardown,omitempty"`
}

// fixtureEvents requires the exact selected real subcase and every observed
// root/package terminal event. Failed cases are evidence, skips/zero are not.
func fixtureEvents(raw []byte, selected string) (fixtureResult, error) {
	r := fixtureResult{Case: selected, ChildCode: -1}
	if len(raw) > outputLimit {
		return r, errEvidence
	}
	root, _, _ := strings.Cut(selected, "/")
	d := json.NewDecoder(bytes.NewReader(raw))
	states := map[string]string{}
	packageState := ""
	markerCount := 0
	var allRecords []string
	invalidMarker := false
	for {
		var encoded json.RawMessage
		err := d.Decode(&encoded)
		if err == io.EOF {
			break
		}
		if err != nil || checkresult.CheckJSON(encoded) != nil {
			return r, errEvidence
		}
		var e struct{ Action, Package, Test, Output string }
		if json.Unmarshal(encoded, &e) != nil || e.Package != checkresult.IntegrationPackage {
			return r, errEvidence
		}
		if packageState == "pass" || packageState == "fail" {
			return r, errEvidence
		}
		if e.Test == "" {
			switch e.Action {
			case "start":
				if packageState != "" {
					return r, errEvidence
				}
				packageState = "start"
			case "output":
				if packageState != "start" {
					return r, errEvidence
				}
			case "pass", "fail":
				if packageState != "start" || states[root] != e.Action || states[selected] != e.Action {
					return r, errEvidence
				}
				packageState = e.Action
			default:
				return r, errEvidence
			}
			continue
		}
		if packageState != "start" || (e.Test != root && e.Test != selected) {
			return r, errEvidence
		}
		switch e.Action {
		case "run":
			if states[e.Test] != "" || e.Test == selected && states[root] != "run" {
				return r, errEvidence
			}
			states[e.Test] = "run"
		case "output":
			if states[e.Test] != "run" {
				return r, errEvidence
			}
			if e.Test == selected {
				if strings.Contains(e.Output, "_FIXTURE ") || strings.Contains(e.Output, "P03_STOP ") || strings.Contains(e.Output, "P03_TEARDOWN ") {
					records := checkresult.CaseFixtureDiagnostics(e.Package, selected, e.Output)
					if len(records) == 0 {
						invalidMarker = true
					}
					allRecords = append(allRecords, records...)
					for _, marker := range records {
						if strings.HasPrefix(marker, "P03_STOP ") {
							r.Body = marker
						} else if strings.HasPrefix(marker, "P03_TEARDOWN ") {
							r.Teardown = marker
						} else {
							markerCount++
							r.Marker = marker
						}
					}
				}
			}
		case "pass", "fail":
			if states[e.Test] != "run" || e.Test == root && states[selected] != e.Action {
				return r, errEvidence
			}
			states[e.Test] = e.Action
		default:
			return r, errEvidence
		}
	}
	if (packageState != "pass" && packageState != "fail") || markerCount != 1 || invalidMarker || !checkresult.CompleteCaseFixtureDiagnostics(checkresult.IntegrationPackage, selected, allRecords) {
		return r, errEvidence
	}
	prefix := "P02_FIXTURE "
	if strings.HasPrefix(selected, "TestP03") {
		prefix = "P03_FIXTURE "
	}
	if !strings.HasPrefix(r.Marker, prefix) {
		return r, errEvidence
	}
	r.Executed = true
	r.Passed = packageState == "pass"
	return r, nil
}
func fixtureCommand(binary, selected string) []string {
	return []string{"tool", "test2json", "-t", "-p", checkresult.IntegrationPackage, binary, "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=^" + selected + "$"}
}
func runFixtureDiagnostics(ctx context.Context, root string, m manifest, output string, r *nativeResult) error {
	return runFixtureDiagnosticsSelected(ctx, root, m, output, r, "")
}
func runFixtureDiagnosticsSelected(ctx context.Context, root string, m manifest, output string, r *nativeResult, selector string) (err error) {
	if selector != "" && (!supportedDiagnosticSelector(selector) || manifestPhase(m) != "P03") {
		return errEvidence
	}

	if manifestPhase(m) == "P04" {
		return runDownloadDiagnostics(ctx, root, m, output, r)
	}
	r.Scope = fixtureDiagnosticScope
	if selector != "" {
		r.Scope = selectedDiagnosticScope(selector)
		r.DiagnosticSelector = selector
		r.DiagnosticInvocationSHA256 = diagnosticInvocation(*r)
		script, e := regularFile(root, "tests/integration/nativep02/remote.ps1")
		if e != nil || digest(script) != manifestScriptDigest(m) {
			return errEvidence
		}
		r.ScriptSHA256 = digest(script)
	}
	r.Limits = []string{"diagnostic prerequisites only; no full P02/P03/native/matrix acceptance", "ordinary-user Windows, other architectures, manual console, real 24h and signed release remain pending"}
	if _, e := os.Lstat(output); !errors.Is(e, os.ErrNotExist) {
		return errEvidence
	}
	if e := ensureSourceArchive(root, sourceArchivePath(output, m), m); e != nil {
		return e
	}
	archive, e := os.ReadFile(sourceArchivePath(output, m))
	if e != nil {
		return errEvidence
	}
	r.SourceArchiveSHA256 = digest(archive)
	defer func() {
		if verify(root, m) != nil || rejectExtraSource(root, m) != nil {
			err = errors.Join(err, errEvidence)
		} else {
			r.SourceAfterSHA256 = digest(manifestBytes(m))
		}
	}()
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
	binary := nativeBinaryPath(bin, "integration")
	args := []string{"test", "-c", "-race", "-trimpath", "-o", binary, "./tests/integration"}
	raw, e := command(ctx, root, env, "go", args...)
	r.Commands = append(r.Commands, commandRecord{[]string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/integration.test", "./tests/integration"}, "<frozen-source>", e == nil})
	r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, "go", args))
	if e != nil {
		recordNativeCommandFailure(r, raw, e)
		return errors.New("targeted integration build failed")
	}
	content, e := os.ReadFile(binary)
	if e != nil {
		return errEvidence
	}
	r.TestBinaries = []artifact{{"integration.test", digest(content)}}
	cwd := filepath.Join(root, "tests", "integration")
	for _, selected := range selectedDiagnosticCases(selector) {
		args = fixtureCommand(binary, selected)
		raw, childErr := command(ctx, cwd, env, "go", args...)
		observed, validation := fixtureEvents(raw, selected)
		observed.ChildResultAvailable = childErr == nil
		observed.ChildCode = 0
		if childErr != nil {
			var exit *exec.ExitError
			if errors.As(childErr, &exit) {
				observed.ChildResultAvailable = true
				observed.ChildCode = exit.ExitCode()
			} else {
				observed.ChildCode = -1
			}
		}
		visible := append([]string{"go"}, fixtureCommand("<private-binaries>/integration.test", selected)...)
		r.Commands = append(r.Commands, commandRecord{visible, "<frozen-source>/tests/integration", childErr == nil && validation == nil})
		r.CommandSHA256 = append(r.CommandSHA256, commandDigest(cwd, "go", args))
		r.FixtureResults = append(r.FixtureResults, observed)
		if validation != nil || childErr != nil {
			err = errors.Join(err, errors.New("targeted native fixture boundary failed"))
		}
	}
	content, e = os.ReadFile(binary)
	if e != nil || digest(content) != r.TestBinaries[0].SHA256 {
		return errors.Join(err, errEvidence)
	}
	return err
}
func validateFixtureDiagnosticResult(r nativeResult, m manifest) error {
	if manifestPhase(m) == "P04" {
		return validateDownloadDiagnostics(r, m)
	}
	if manifestPhase(m) != "P03" {
		return rejectEvidence("phase")
	}
	selector := r.DiagnosticSelector
	cases := selectedDiagnosticCases(selector)
	scope := fixtureDiagnosticScope
	if selector != "" {
		scope = selectedDiagnosticScope(selector)
		if !supportedDiagnosticSelector(selector) {
			return rejectEvidence("selector")
		}
		if r.DiagnosticInvocationSHA256 != diagnosticInvocation(r) {
			return rejectEvidence("invocation")
		}
	} else if r.DiagnosticInvocationSHA256 != "" {
		return rejectEvidence("invocation")
	}
	if r.Scope != scope {
		return rejectEvidence("scope")
	}
	if r.SourceBeforeSHA256 != r.SourceSHA256 || r.SourceAfterSHA256 != r.SourceSHA256 || r.SourceSHA256 != digest(manifestBytes(m)) {
		return rejectEvidence("source")
	}
	if r.ReportSHA256 != nativeReportChecksum(r) {
		return rejectEvidence("checksum")
	}
	if len(r.FixtureResults) != len(cases) || len(r.Commands) != 1+len(cases) || len(r.CommandSHA256) != 1+len(cases) || len(r.TestBinaries) != 1 {
		return rejectEvidence("cardinality")
	}
	if r.TestBinaries[0].Name != "integration.test" {
		return rejectEvidence("asset")
	}
	if len(r.Artifacts) != 0 || r.Gate.Phase != "" || r.P02Gate != nil || len(r.NativeCases) != 0 || len(r.SameSessionControllers) != 0 {
		return rejectEvidence("scope")
	}
	for _, hash := range append([]string{r.SourceArchiveSHA256, r.ScriptSHA256, r.DispatcherSHA256, r.EnvironmentSHA256, r.InvocationSHA256, r.WorkingDirectorySHA256, r.TestBinaries[0].SHA256}, r.CommandSHA256...) {
		if !hashValue(hash) {
			return rejectEvidence("hash")
		}
	}
	if r.ScriptSHA256 != manifestScriptDigest(m) {
		return rejectEvidence("script")
	}
	allPassed := true
	for i, selected := range cases {
		f := r.FixtureResults[i]
		records := checkresult.CaseFixtureDiagnostics(checkresult.IntegrationPackage, selected, f.Marker)
		if selected == targetStopCase || selected == connectionDropCase {
			if !checkresult.CompleteCaseFixtureDiagnostics(checkresult.IntegrationPackage, selected, []string{f.Marker, f.Body, f.Teardown}) {
				return rejectEvidence("case-observation")
			}
		} else if f.Body != "" || f.Teardown != "" {
			return rejectEvidence("case-observation")
		}
		expectedPrefix := "P02_FIXTURE source=managed-wrapper "
		if strings.HasPrefix(selected, "TestP03") {
			expectedPrefix = "P03_FIXTURE source=activity-events "
		}
		if !strings.HasPrefix(f.Marker, expectedPrefix) {
			return rejectEvidence("case-observation")
		}
		if f.Case != selected {
			return rejectEvidence("case")
		}
		if !f.Executed || !f.ChildResultAvailable || len(records) != 1 || records[0] != f.Marker {
			return rejectEvidence("case-observation")
		}
		if f.ChildCode < 0 || uint64(f.ChildCode) > 4294967295 || f.Passed != (f.ChildCode == 0) {
			return rejectEvidence("result")
		}
		if !equalArgv(r.Commands[i+1].Argv, append([]string{"go"}, fixtureCommand("<private-binaries>/integration.test", selected)...)) || r.Commands[i+1].Passed != f.Passed || r.Commands[i+1].CWD != "<frozen-source>/tests/integration" {
			return rejectEvidence("command")
		}
		allPassed = allPassed && f.Passed
	}
	if !r.Commands[0].Passed || !equalArgv(r.Commands[0].Argv, []string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/integration.test", "./tests/integration"}) {
		return rejectEvidence("command")
	}
	if r.Passed != allPassed {
		return rejectEvidence("result")
	}
	return nil
}
