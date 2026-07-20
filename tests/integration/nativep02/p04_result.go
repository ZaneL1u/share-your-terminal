package main

import (
	"encoding/json"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"strings"
)

func equalArgv(a, b []string) bool { return strings.Join(a, "\x00") == strings.Join(b, "\x00") }
func p04ExpectedCommands(osName string) []commandRecord {
	records := []commandRecord{{[]string{"go", "mod", "verify"}, "<frozen-source>", true}}
	for _, name := range []string{"syt", "syt-server", "checktests"} {
		pkg := "./cmd/" + name
		if name == "checktests" {
			pkg = "./tools/checktests"
		}
		records = append(records, commandRecord{[]string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "<private-binaries>/" + name, pkg}, "<frozen-source>", true})
	}
	for _, spec := range nativeTestBuilds("P04") {
		args := []string{"go", "test", "-c"}
		if spec.race {
			args = append(args, "-race")
		}
		args = append(args, "-trimpath", "-o", "<private-binaries>/"+spec.name+".test", spec.pkg)
		records = append(records, commandRecord{args, "<frozen-source>", true})
	}
	records = append(records, commandRecord{[]string{"<private-binaries>/checktests", "-phase", "P04", "-test-binary", "<private-binaries>/integration.test", "-json"}, "<frozen-source>", true})
	for _, spec := range []struct {
		name, pkg, cwd string
		required       map[string][]string
	}{{"native", "github.com/ZaneL1u/share-your-terminal/tests/native", "<frozen-source>", nativeRequiredPhase("P04")}, {"integration-race", checkresult.IntegrationPackage, "<frozen-source>", p04RaceRequired()}, {"nativep02-race", "github.com/ZaneL1u/share-your-terminal/tests/integration/nativep02", "<frozen-source>/tests/integration/nativep02", nativeHelperRequired(osName)}} {
		records = append(records, commandRecord{[]string{"go", "tool", "test2json", "-t", "-p", spec.pkg, "<private-binaries>/" + spec.name + ".test", "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=" + nativeRootPattern(spec.required)}, spec.cwd, true})
	}
	records = append(records, commandRecord{append([]string{"go"}, nativeTestArgsPhase("P04")...), "<frozen-source>", true})
	return records
}

// p04ExpectedSourceCommands replaces the original single supplemental record
// with the actually executed orchestration records for a suite source.
func p04ExpectedSourceCommands(r nativeResult, m manifest) ([]commandRecord, error) {
	records := p04ExpectedCommands(r.OS)
	if !integrationSuiteSource(m) {
		if r.IntegrationSuite != nil {
			return nil, errEvidence
		}
		return records, nil
	}
	suite, e := integrationSuiteCommands("P04", r.IntegrationSuite)
	if e != nil {
		return nil, e
	}
	return append(records[:len(records)-1], suite...), nil
}
func validateP04NativeResult(r nativeResult, m manifest) error {
	expected, e := p04ExpectedSourceCommands(r, m)
	if e != nil {
		return errEvidence
	}
	if integrationSuiteSource(m) && validateIntegrationSuite(r, m, len(expected)-supplementalCommandCount(m)) != nil {
		return errEvidence
	}
	if r.ReportSHA256 != nativeReportChecksum(r) {
		return errEvidence
	}
	if r.Scope != "" || r.TraceBoundaryProof != "" || !r.Passed || checkresult.Validate(r.Gate, "P04") != nil || len(r.Commands) != len(expected) || len(r.CommandSHA256) != len(expected) || r.SourceBeforeSHA256 != r.SourceSHA256 || r.SourceAfterSHA256 != r.SourceSHA256 || len(r.TestBinaries) != 4 || len(r.Artifacts) != 3 {
		return errEvidence
	}
	if r.Privilege == "" || r.Privilege == "token-unavailable" {
		return errEvidence
	}
	if r.OS == "windows" {
		if !strings.HasPrefix(r.Privilege, "TokenElevation=") || strings.Contains(r.Privilege, "TokenElevation=true") != r.Elevated {
			return errEvidence
		}
	} else {
		if !strings.HasPrefix(r.Privilege, "effective_uid=") {
			return errEvidence
		}
	}
	hashes := []string{r.ReportSHA256, r.SourceArchiveSHA256, r.DispatcherSHA256, r.ScriptSHA256, r.EnvironmentSHA256, r.InvocationSHA256, r.WorkingDirectorySHA256}
	hashes = append(hashes, r.CommandSHA256...)
	scriptBound := false
	for _, f := range m.Files {
		if f.Path == "tests/integration/nativep02/remote.ps1" && f.SHA256 == r.ScriptSHA256 {
			scriptBound = true
		}
	}
	if !scriptBound {
		return errEvidence
	}
	seen := map[string]bool{}
	for _, a := range r.Artifacts {
		if seen[a.Name] || a.Name != "syt" && a.Name != "syt-server" && a.Name != "checktests" {
			return errEvidence
		}
		seen[a.Name] = true
		hashes = append(hashes, a.SHA256)
	}
	for j, spec := range nativeTestBuilds("P04") {
		if r.TestBinaries[j].Name != spec.name+".test" {
			return errEvidence
		}
		hashes = append(hashes, r.TestBinaries[j].SHA256)
	}
	for _, hash := range hashes {
		if !hexValue(hash, 64) {
			return errEvidence
		}
	}
	for j, command := range r.Commands {
		if !command.Passed || command.CWD != expected[j].CWD || !equalArgv(command.Argv, expected[j].Argv) {
			return errEvidence
		}
	}
	for _, spec := range []struct {
		cases    []string
		required map[string][]string
	}{{r.NativeCases, nativeRequiredPhase("P04")}, {r.RaceCases, p04RaceRequired()}, {r.NativeHelperCases, nativeHelperRequired(r.OS)}} {
		pkg := ""
		for name := range spec.required {
			pkg = name
		}
		if checkresult.ValidateCaseNames(map[string][]string{pkg: spec.cases}, spec.required) != nil {
			return errEvidence
		}
	}
	return nil
}

// nativeReportChecksum detects altered development evidence; it is not a release signature.
func nativeReportChecksum(r nativeResult) string {
	r.ReportSHA256 = ""
	raw, _ := json.Marshal(r)
	return digest(raw)
}

// validateP04CoordinatedResult checks the Windows coordination proof before
// matrix validation projects it onto the local native acceptance envelope.
func validateP04CoordinatedResult(r nativeResult) error {
	// The local count follows the returned shape; the strict source-bound
	// decoder independently requires the orchestration shape for its source.
	localCount := 13
	if r.IntegrationSuite != nil {
		localCount = 12 + 6
	}
	expected := []commandRecord{
		{remoteDispatcherArgvPS7("P04", r.Host, r.ToolchainSHA256 != "", remoteSuitePS7("P04", r)), "<protected-run-directory>", true},
		coordinatedHelperRecords()[0],
		coordinatedHelperRecords()[1],
	}
	if !remoteHost(r.Host) || r.OS != "windows" || r.Arch != "amd64" || len(r.Commands) != localCount+len(expected) || len(r.Artifacts) != 6 {
		return errEvidence
	}
	for i, want := range expected {
		got := r.Commands[localCount+i]
		if !got.Passed || got.CWD != want.CWD || !equalArgv(got.Argv, want.Argv) {
			return errEvidence
		}
	}
	seen := map[string]string{}
	for _, a := range r.Artifacts {
		if !hexValue(a.SHA256, 64) || seen[a.Name] != "" {
			return errEvidence
		}
		switch a.Name {
		case "syt", "syt-server", "checktests", "nativep02.exe", "remote.ps1", "same-session-macos-controller":
		default:
			return errEvidence
		}
		seen[a.Name] = a.SHA256
	}
	if seen["nativep02.exe"] != r.DispatcherSHA256 || seen["remote.ps1"] != r.ScriptSHA256 {
		return errEvidence
	}
	return nil
}

// The coordinated macOS controller uses the same frozen source, pinned Go and
// CGO=0/trimpath build as the independently accepted macOS public CLI.
func validateP04ControllerBinding(mac, win nativeResult) error {
	if mac.Host != "local" || mac.OS != "darwin" || mac.Arch != "arm64" || !remoteHost(win.Host) || validateP04CoordinatedResult(win) != nil {
		return errEvidence
	}
	public, coordinated := "", ""
	for _, a := range mac.Artifacts {
		if a.Name == "syt" {
			public = a.SHA256
		}
	}
	for _, a := range win.Artifacts {
		if a.Name == "same-session-macos-controller" {
			coordinated = a.SHA256
		}
	}
	if !hexValue(public, 64) || public != coordinated {
		return errEvidence
	}
	return nil
}
