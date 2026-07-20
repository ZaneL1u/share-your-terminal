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
	"runtime"
	"strings"

	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

const downloadDiagnosticScope = "fixed public OpenSSH download representative; diagnostics only"

// The retired native downloader's controller and native cases were deleted
// with `syt connect`; helpers copy files with standard OpenSSH scp/sftp. The
// remaining closed case is the exact public 0/Unicode/space/1GiB download.
// This closed prerequisite remains separate from full phase/native acceptance.
var downloadDiagnosticCases = []struct{ binary, pkg, cwd, selected string }{
	{"integration", "./tests/integration", "tests/integration", "TestP04DownloadConfinement/compiled-public-0-unicode-space-1GiB"},
}

// downloadDiagnosticBuilds are the race test binaries the cases execute.
var downloadDiagnosticBuilds = []struct{ name, pkg string }{{"integration", "./tests/integration"}}

func downloadCommand(binary, pkg, selected string) []string {
	return []string{"tool", "test2json", "-t", "-p", "github.com/ZaneL1u/share-your-terminal/" + strings.TrimPrefix(pkg, "./"), binary, "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=^" + selected + "$"}
}
func downloadDiagnosticEvents(raw []byte, pkg, selected string) (fixtureResult, error) {
	r := fixtureResult{Case: selected, ChildCode: -1}
	root, _, _ := strings.Cut(selected, "/")
	packageName := "github.com/ZaneL1u/share-your-terminal/" + strings.TrimPrefix(pkg, "./")
	states := map[string]string{}
	packageState := ""
	var markers []string
	var outputPending string
	d := json.NewDecoder(bytes.NewReader(raw))
	for {
		var encoded json.RawMessage
		e := d.Decode(&encoded)
		if e == io.EOF {
			break
		}
		if e != nil || checkresult.CheckJSON(encoded) != nil {
			return r, errEvidence
		}
		var ev struct{ Action, Package, Test, Output string }
		if json.Unmarshal(encoded, &ev) != nil || ev.Package != packageName || packageState == "pass" || packageState == "fail" {
			return r, errEvidence
		}
		if ev.Test == "" {
			switch ev.Action {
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
				if packageState != "start" || states[root] != ev.Action || states[selected] != ev.Action {
					return r, errEvidence
				}
				packageState = ev.Action
			default:
				return r, errEvidence
			}
			continue
		}
		if packageState != "start" || (ev.Test != root && ev.Test != selected) {
			return r, errEvidence
		}
		switch ev.Action {
		case "run":
			if states[ev.Test] != "" || ev.Test == selected && states[root] != "run" {
				return r, errEvidence
			}
			states[ev.Test] = "run"
		case "output":
			if states[ev.Test] != "run" {
				return r, errEvidence
			}
			if ev.Test == selected {
				outputPending += ev.Output
				if len(outputPending) > checkresult.CompiledObservationMaxSize+1024 {
					return r, errEvidence
				}
				for {
					line, rest, complete := strings.Cut(outputPending, "\n")
					if !complete {
						break
					}
					outputPending = rest
					if at := strings.Index(line, "P04_COMPILED "); at >= 0 {
						if _, e := checkresult.ParseCompiledObservation(strings.TrimPrefix(strings.TrimSpace(line[at:]), "P04_COMPILED ") + "\n"); e != nil {
							return r, errEvidence
						}
					}
					markers = append(markers, checkresult.DownloadDiagnostics(line)...)
					if len(markers) > 32 {
						return r, errEvidence
					}
				}
			}
		case "pass", "fail":
			if states[ev.Test] != "run" || ev.Test == root && states[selected] != ev.Action {
				return r, errEvidence
			}
			states[ev.Test] = ev.Action
		default:
			return r, errEvidence
		}
	}
	if outputPending != "" || (packageState != "pass" && packageState != "fail") || len(markers) == 0 || len(markers) > 32 {
		return r, errEvidence
	}
	if selected == "TestP04DownloadConfinement/compiled-public-0-unicode-space-1GiB" {
		if hostCompiledMarkers(strings.Join(markers, "\n")) != nil {
			return r, errEvidence
		}
	} else if strings.Contains(strings.Join(markers, "\n"), "P04_COMPILED ") {
		return r, errEvidence
	}
	r.Executed = true
	r.Passed = packageState == "pass"
	r.Marker = strings.Join(markers, "\n")
	return r, nil
}
func runDownloadDiagnostics(ctx context.Context, root string, m manifest, output string, r *nativeResult) (err error) {
	r.Scope = downloadDiagnosticScope
	r.Limits = []string{"closed P04 download diagnostics only; no canonical full phase/native/matrix acceptance"}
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
	for _, build := range downloadDiagnosticBuilds {
		binary := nativeBinaryPath(bin, build.name)
		args := []string{"test", "-c", "-race", "-trimpath", "-o", binary, build.pkg}
		raw, e := command(ctx, root, env, "go", args...)
		visible := []string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/" + build.name + ".test", build.pkg}
		r.Commands = append(r.Commands, commandRecord{visible, "<frozen-source>", e == nil})
		r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, "go", args))
		if e != nil {
			recordNativeCommandFailure(r, raw, e)
			return errors.New("download diagnostic build failed")
		}
		content, e := os.ReadFile(binary)
		if e != nil {
			return errEvidence
		}
		r.TestBinaries = append(r.TestBinaries, artifact{build.name + ".test", digest(content)})
	}
	for _, name := range []string{"syt", "syt-server"} {
		path := filepath.Join(bin, name)
		if runtime.GOOS == "windows" {
			path += ".exe"
		}
		args := []string{"build", "-trimpath", "-buildvcs=false", "-o", path, "./cmd/" + name}
		raw, e := command(ctx, root, environment("CGO_ENABLED=0"), "go", args...)
		r.Commands = append(r.Commands, commandRecord{[]string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "<private-binaries>/" + name, "./cmd/" + name}, "<frozen-source>", e == nil})
		r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, "go", args))
		if e != nil {
			recordNativeCommandFailure(r, raw, e)
			return errors.New("download diagnostic public asset build failed")
		}
		content, e := os.ReadFile(path)
		if e != nil {
			return errEvidence
		}
		r.Artifacts = append(r.Artifacts, artifact{name, digest(content)})
	}
	for _, c := range downloadDiagnosticCases {
		binary := nativeBinaryPath(bin, c.binary)
		args := downloadCommand(binary, c.pkg, c.selected)
		cwd := filepath.Join(root, filepath.FromSlash(c.cwd))
		raw, childErr := command(ctx, cwd, env, "go", args...)
		observed, validation := downloadDiagnosticEvents(raw, c.pkg, c.selected)
		observed.ChildResultAvailable = childErr == nil
		observed.ChildCode = 0
		if childErr != nil {
			observed.ChildCode = -1
			var exit *exec.ExitError
			if errors.As(childErr, &exit) {
				observed.ChildResultAvailable = true
				observed.ChildCode = exit.ExitCode()
			}
		}
		r.Commands = append(r.Commands, commandRecord{append([]string{"go"}, downloadCommand("<private-binaries>/"+c.binary+".test", c.pkg, c.selected)...), "<frozen-source>/" + c.cwd, childErr == nil && validation == nil})
		r.CommandSHA256 = append(r.CommandSHA256, commandDigest(cwd, "go", args))
		r.FixtureResults = append(r.FixtureResults, observed)
		if validation != nil || childErr != nil {
			err = errors.Join(err, errors.New("actual download diagnostic boundary failed"))
		}
	}
	for _, a := range r.Artifacts {
		path := filepath.Join(bin, a.Name)
		if runtime.GOOS == "windows" {
			path += ".exe"
		}
		content, e := os.ReadFile(path)
		if e != nil || digest(content) != a.SHA256 {
			err = errors.Join(err, errEvidence)
		}
	}
	for _, a := range r.TestBinaries {
		content, e := os.ReadFile(nativeBinaryPath(bin, strings.TrimSuffix(a.Name, ".test")))
		if e != nil || digest(content) != a.SHA256 {
			err = errors.Join(err, errEvidence)
		}
	}
	return err
}
func validateDownloadDiagnostics(r nativeResult, m manifest) error {
	if r.Scope != downloadDiagnosticScope || r.SourceBeforeSHA256 != r.SourceSHA256 || r.SourceAfterSHA256 != r.SourceSHA256 || r.SourceSHA256 != digest(manifestBytes(m)) || r.ReportSHA256 != nativeReportChecksum(r) || len(r.FixtureResults) != len(downloadDiagnosticCases) || len(r.Commands) != len(downloadDiagnosticBuilds)+2+len(downloadDiagnosticCases) || len(r.CommandSHA256) != len(r.Commands) || len(r.TestBinaries) != len(downloadDiagnosticBuilds) || len(r.Artifacts) != 2 || r.Gate.Phase != "" || r.P02Gate != nil || len(r.NativeCases) != 0 {
		return errEvidence
	}
	for _, hash := range append([]string{r.SourceArchiveSHA256, r.ScriptSHA256, r.DispatcherSHA256, r.EnvironmentSHA256, r.InvocationSHA256, r.WorkingDirectorySHA256}, r.CommandSHA256...) {
		if !hashValue(hash) {
			return errEvidence
		}
	}
	if r.ScriptSHA256 != manifestScriptDigest(m) {
		return errEvidence
	}
	for i, c := range downloadDiagnosticBuilds {
		expected := []string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/" + c.name + ".test", c.pkg}
		if !r.Commands[i].Passed || !equalArgv(r.Commands[i].Argv, expected) || r.Commands[i].CWD != "<frozen-source>" || r.TestBinaries[i].Name != c.name+".test" || !hashValue(r.TestBinaries[i].SHA256) {
			return errEvidence
		}
	}
	for i, name := range []string{"syt", "syt-server"} {
		expected := []string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "<private-binaries>/" + name, "./cmd/" + name}
		at := i + len(downloadDiagnosticBuilds)
		if !r.Commands[at].Passed || !equalArgv(r.Commands[at].Argv, expected) || r.Commands[at].CWD != "<frozen-source>" || r.Artifacts[i].Name != name || !hashValue(r.Artifacts[i].SHA256) {
			return errEvidence
		}
	}
	allPassed := true
	first := len(downloadDiagnosticBuilds) + 2
	for i, c := range downloadDiagnosticCases {
		f := r.FixtureResults[i]
		records := checkresult.DownloadDiagnostics(f.Marker)
		if f.Case != c.selected || !f.Executed || !f.ChildResultAvailable || f.ChildCode < 0 || uint64(f.ChildCode) > 4294967295 || f.Passed != (f.ChildCode == 0) || len(records) == 0 || strings.Join(records, "\n") != f.Marker || !equalArgv(r.Commands[first+i].Argv, append([]string{"go"}, downloadCommand("<private-binaries>/"+c.binary+".test", c.pkg, c.selected)...)) || r.Commands[first+i].CWD != "<frozen-source>/"+c.cwd || r.Commands[first+i].Passed != f.Passed {
			return errEvidence
		}
		if c.selected == "TestP04DownloadConfinement/compiled-public-0-unicode-space-1GiB" {
			if hostCompiledMarkers(f.Marker) != nil {
				return errEvidence
			}
		} else if strings.Contains(f.Marker, "P04_COMPILED ") {
			return errEvidence
		}
		allPassed = allPassed && f.Passed
	}
	if r.Passed != allPassed {
		return errEvidence
	}
	return nil
}

// Unaccepted diagnosis copies retain only decoded fields whose free-text values
// are replaced with closed records. They cannot be consumed as native results.
func diagnosticVocabulary(m manifest, selection ...string) (map[string]bool, func(string) []string, string, error) {
	allowed := map[string]bool{}
	selector := ""
	if len(selection) > 1 {
		return nil, nil, "", errEvidence
	}
	if len(selection) == 1 {
		selector = selection[0]
	}
	if selector != "" {
		if !supportedDiagnosticSelector(selector) || manifestPhase(m) != "P03" {
			return nil, nil, "", errEvidence
		}
		selected := selectedDiagnosticCases(selector)[0]
		return map[string]bool{selected: true}, func(raw string) []string {
			return checkresult.CaseFixtureDiagnostics(checkresult.IntegrationPackage, selected, raw)
		}, selectedDiagnosticScope(selector), nil
	}
	switch manifestPhase(m) {
	case "P03":
		for _, name := range fixtureDiagnosticCases {
			allowed[name] = true
		}
		return allowed, checkresult.FixtureDiagnostics, fixtureDiagnosticScope, nil
	case "P04":
		for _, c := range downloadDiagnosticCases {
			allowed[c.selected] = true
		}
		return allowed, checkresult.DownloadDiagnostics, downloadDiagnosticScope, nil
	default:
		return nil, nil, "", errEvidence
	}
}
func preserveUnacceptedDiagnostic(output string, m manifest, r nativeResult) error {
	allowed, parse, scope, e := diagnosticVocabulary(m, r.DiagnosticSelector)
	if e != nil {
		return e
	}
	if (r.Scope == targetStopDiagnosticScope || r.Scope == connectionDropDiagnosticScope) && r.DiagnosticSelector == "" {
		return errEvidence
	}
	if r.DiagnosticSelector != "" && (r.Scope != scope || validateFixtureDiagnosticResult(r, m) != nil) {
		return errEvidence
	}
	// A value copy still shares its slices with the caller. Sanitize a new slice.
	original := r.FixtureResults
	r.FixtureResults = make([]fixtureResult, 0, min(len(original), len(allowed)))
	seen := map[string]bool{}
	for _, f := range original {
		if !allowed[f.Case] || seen[f.Case] || len(r.FixtureResults) >= len(allowed) {
			continue
		}
		seen[f.Case] = true
		f.Marker = strings.Join(parse(f.Marker), "\n")
		if r.DiagnosticSelector == "" {
			f.Body = ""
			f.Teardown = ""
		}
		r.FixtureResults = append(r.FixtureResults, f)
	}
	r.Scope = scope
	r.Passed = false
	r.Limits = []string{"UNACCEPTED diagnostic envelope; not canonical or native acceptance"}
	raw, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return errEvidence
	}
	return os.WriteFile(output+".unaccepted-envelope.json", append(raw, '\n'), 0600)
}
func diagnosticRejectedEnvelope(output string, m manifest, raw []byte, stage string, original ...error) error {
	if len(original) > 1 {
		return rejectEvidence("shape")
	}
	reason := reasonUnknown
	cause := rejectEvidence(reasonUnknown)
	if len(original) == 1 {
		reason = rejectedEvidenceReason(original[0])
		var rejected *evidenceRejection
		if errors.As(original[0], &rejected) {
			cause = rejected
		}
	}
	if stage != "envelope" && stage != "profile-binding" && stage != "source-archive" && stage != "closed-case-contract" {
		return errEvidence
	}
	var decoded struct {
		FixtureResults     []fixtureResult `json:"fixture_results"`
		DiagnosticSelector string          `json:"diagnostic_selector"`
		Scope              string          `json:"scope"`
	}
	if len(raw) > outputLimit {
		return errors.New("download diagnostic envelope malformed")
	}
	decodeErr := json.Unmarshal(raw, &decoded)
	if decodeErr != nil && decoded.DiagnosticSelector == "" {
		return errors.New("download diagnostic envelope malformed")
	}
	// A recognized selected rejection retains no reported fields, including
	// partially decoded fields after a type error. Unrecognized input fails closed.
	allowed, parse, _, e := diagnosticVocabulary(m, decoded.DiagnosticSelector)
	if e != nil {
		return e
	}
	provenanceUnavailable := decoded.DiagnosticSelector != ""
	if provenanceUnavailable {
		// This rejected handoff lacks the caller's expected profile, dispatcher
		// and archive bindings. Even structurally valid self-reported hashes
		// cannot establish fixture provenance. Preserve only local metadata;
		// strict accepted decoding and the separate unaccepted copy are unchanged.
		decoded.FixtureResults = nil
	}
	var records []fixtureResult
	seen := map[string]bool{}
	for _, f := range decoded.FixtureResults {
		if !allowed[f.Case] || seen[f.Case] || len(records) >= len(allowed) {
			continue
		}
		seen[f.Case] = true
		f.Marker = strings.Join(parse(f.Marker), "\n")
		if decoded.DiagnosticSelector == "" {
			f.Body = ""
			f.Teardown = ""
		}
		if f.ChildCode < -1 || int64(f.ChildCode) > 4294967295 {
			f.ChildCode = -1
			f.ChildResultAvailable = false
		}
		records = append(records, f)
	}
	envelope := struct {
		SchemaVersion int             `json:"schema_version"`
		Stage         string          `json:"stage"`
		SourceSHA     string          `json:"source_manifest_sha256"`
		ReturnedSHA   string          `json:"returned_envelope_sha256"`
		Validated     bool            `json:"validated"`
		Records       []fixtureResult `json:"unaccepted_records"`
		Reason        evidenceReason  `json:"reason"`
	}{1, stage, digest(manifestBytes(m)), digest(raw), false, records, reason}
	safe, e := json.MarshalIndent(envelope, "", "  ")
	if e != nil || os.WriteFile(output+".rejected-envelope.json", append(safe, '\n'), 0600) != nil {
		return errEvidence
	}
	if provenanceUnavailable {
		return errors.Join(errors.New("fixture diagnostic rejected at "+stage+"; provenance unavailable"), cause)
	}
	return errors.Join(errors.New("download diagnostic rejected at "+stage+"; unaccepted closed observations preserved"), cause)
}

// hostCompiledMarkers accepts exactly the compiled public host's initial,
// active and final local observations, in order, each with its required
// target availability. Helpers download with standard OpenSSH, so no product
// controller child record exists any more.
func hostCompiledMarkers(raw string) error {
	var records []checkresult.CompiledObservation
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "P04_COMPILED ") {
			v, e := checkresult.ParseCompiledObservation(strings.TrimPrefix(line, "P04_COMPILED ") + "\n")
			if e != nil {
				return e
			}
			records = append(records, v)
		}
	}
	if len(records) != 3 {
		return errEvidence
	}
	for i, v := range records {
		if v.Role != 1 || int(v.Phase) != i || v.Phase == 0 && (v.Target.Current.Available || v.Target.Last.Available) || v.Phase == 1 && !v.Target.Current.Available || v.Phase == 2 && !v.Target.Last.Available {
			return errEvidence
		}
	}
	return nil
}
