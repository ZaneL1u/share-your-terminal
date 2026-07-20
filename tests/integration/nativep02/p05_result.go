package main

import (
	"bytes"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"sort"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/release"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

func checkP05JSON(b []byte) error { return checkresult.CheckJSON(b) }
func p05ExpectedCases(osName string) []string {
	shells := []string{"sh"}
	if osName == "windows" {
		shells = []string{"powershell.exe", "pwsh.exe"}
	}
	out := []string{"local-console-contract"}
	for _, shell := range shells {
		for _, suffix := range []string{"malicious-script-not-executed", "native-verifier-policy-fail-closed", "concurrent-cold-download-once", "cache-link-replacement-refused", "no-tty-exact-refusal", "headless-version-exact-result", "cached-version-no-redownload", "ephemeral-parent-wait-cleanup", "explicit-yes-SSH-stop-reconnect-no-replay", "real-terminal-consent"} {
			if osName == "windows" && suffix == "real-terminal-consent" {
				out = append(out, shell+"-native-result-contract")
			}
			out = append(out, shell+"-"+suffix)
		}
	}
	return out
}
func validateP05Fixture(p p05FixtureProof, r nativeResult, m manifest) error {
	if !equalArgv(p.Cases, p05ExpectedCases(r.OS)) || validateP05FixtureIdentity(p, r, m) != nil {
		return errEvidence
	}
	if validateP05HeadlessVersions(p, r) != nil || validateP05CachedVersions(p, r) != nil {
		return errEvidence
	}
	return validateP05ResultFixtures(p, r)
}
func validateP05FixtureIdentity(p p05FixtureProof, r nativeResult, m manifest) error {
	if p.SchemaVersion != 1 || p.OS != r.OS || p.Arch != r.Arch || p.Publisher != "test-p05-native" || len(p.Bindings) != 7 {
		return errEvidence
	}
	expectedShells := []string{"sh"}
	if r.OS == "windows" {
		expectedShells = []string{"powershell.exe", "pwsh.exe"}
	}
	if len(p.Shells) != len(expectedShells) {
		return errEvidence
	}
	for i, shell := range p.Shells {
		if shell.Name != expectedShells[i] || shell.Version == "" || len(shell.Version) > 64 || strings.ContainsAny(shell.Version, "\r\n\x00") || !hashValue(shell.SHA256) {
			return errEvidence
		}
		if r.OS == "windows" && ((i == 0 && (shell.Version != r.PowerShell || !strings.HasPrefix(shell.Version, "5.1."))) || (i == 1 && !strings.HasPrefix(shell.Version, "7."))) {
			return errEvidence
		}
	}
	names := []string{"syt", "syt-server", "bootstrap", "manifest", "signature", "archive", "publisher-certificate"}
	values := map[string]string{}
	for i, b := range p.Bindings {
		if b.Name != names[i] || !hashValue(b.SHA256) {
			return errEvidence
		}
		values[b.Name] = b.SHA256
	}
	if values["bootstrap"] != digest(p.Script) || values["manifest"] != digest(p.Manifest) || values["signature"] != digest(p.Signature) {
		return errEvidence
	}
	for _, a := range r.Artifacts {
		if a.Name == "syt" || a.Name == "syt-server" {
			if values[a.Name] != a.SHA256 {
				return errEvidence
			}
		}
	}
	modulus, e := base64.StdEncoding.DecodeString(p.Modulus)
	if e != nil {
		return errEvidence
	}
	exponent, e := base64.StdEncoding.DecodeString(p.Exponent)
	if e != nil || new(big.Int).SetBytes(exponent).Int64() != 65537 {
		return errEvidence
	}
	policy := release.PublisherPolicy{Publisher: p.Publisher, Mode: release.TestCandidate, PublicKey: &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537}, ScriptSHA256: values["bootstrap"]}
	// Only the isolated synthetic publisher is recorded; this URL never contains
	// a target route or credential. Reconstruct the actual trusted one-line bytes.
	u, urlErr := url.Parse(p.BootstrapURL)
	if urlErr != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Path != "/bootstrap" || u.RawPath != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errEvidence
	}
	launcher, launcherErr := release.TrustedLauncher(p.Script, p.BootstrapURL, policy, r.OS)
	if launcherErr != nil || launcher != p.Launcher || !hashValue(p.LauncherSHA256) || digest([]byte(p.Launcher)) != p.LauncherSHA256 {
		return errEvidence
	}
	asset := "syt.tar.gz"
	ext := "sh"
	if r.OS == "windows" {
		asset = "syt.zip"
		ext = "ps1"
	}
	want := release.Expectation{Version: "0.0.0-p05-synthetic", OS: r.OS, Arch: r.Arch, Asset: asset}
	manifest, e := release.VerifyManifest(p.Manifest, p.Signature, policy, want)
	if e != nil || manifest.SHA256 != values["archive"] || manifest.BinarySHA256 != values["syt"] {
		return errEvidence
	}
	// Template bytes are in the whole authored source manifest. The fixture also
	// binds their actual rendered form, fixed publisher key and target selection.
	templateHash := ""
	for _, v := range m.Files {
		if v.Path == "scripts/bootstrap/bootstrap."+ext {
			templateHash = v.SHA256
		}
	}
	rendered, renderErr := release.RenderBootstrap(p.Template, policy, want)
	if renderErr != nil || digest(p.Template) != templateHash || !bytes.Equal(rendered, p.Script) || !hashValue(templateHash) || !bytes.Contains(p.Script, []byte(p.Publisher)) || strings.Contains(string(p.Script), "@@") {
		return errEvidence
	}
	return nil
}
func p05ExpectedCommands() []commandRecord {
	records := []commandRecord{{[]string{"go", "mod", "verify"}, "<frozen-source>", true}}
	for _, name := range []string{"syt", "syt-server", "checktests"} {
		pkg := "./cmd/" + name
		if name == "checktests" {
			pkg = "./tools/checktests"
		}
		records = append(records, commandRecord{[]string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "<private-binaries>/" + name, pkg}, "<frozen-source>", true})
	}
	for _, s := range nativeTestBuilds("P05") {
		records = append(records, commandRecord{[]string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/" + s.name + ".test", s.pkg}, "<frozen-source>", true})
	}
	records = append(records, commandRecord{[]string{"<private-binaries>/checktests", "-phase", "P05", "-bootstrap-test-binary", "<private-binaries>/bootstrap.test", "-native-test-binary", "<private-binaries>/native.test", "-json"}, "<frozen-source>", true}, commandRecord{append([]string{"go"}, nativeTestArgsPhase("P05")...), "<frozen-source>", true})
	records = append(records, commandRecord{[]string{"go", "test", "-p=1", "-count=1", "-race", "-timeout=10m", "./internal/consent"}, "<frozen-source>", true})
	return records
}
func validateP05NativeResult(r nativeResult, m manifest) error {
	if (r.OS != "darwin" || r.Arch != "arm64") && (r.OS != "windows" || r.Arch != "amd64") {
		return errEvidence
	}
	if manifestPhase(m) != "P05" || r.Scope != "" || r.TraceBoundaryProof != "" || len(r.FixtureResults) != 0 || r.P02Gate != nil || !r.Passed || checkresult.Validate(r.Gate, "P05") != nil || r.ReportSHA256 != nativeReportChecksum(r) || r.SourceBeforeSHA256 != r.SourceSHA256 || r.SourceAfterSHA256 != r.SourceSHA256 || len(r.Artifacts) != 3 || len(r.TestBinaries) != 2 || len(r.RaceCases) != 0 || len(r.NativeHelperCases) != 0 || len(r.SameSessionControllers) != 0 || r.P05Fixture == nil {
		return errEvidence
	}
	if validateP05Modes(r.SourceModes, m) != nil || r.SourceModesBeforeSHA256 != p05ModesDigest(r.SourceModes) || r.SourceModesAfterSHA256 != r.SourceModesBeforeSHA256 {
		return errEvidence
	}
	expected := p05ExpectedCommands()
	if len(r.Commands) != len(expected) || len(r.CommandSHA256) != len(expected) {
		return errEvidence
	}
	hashes := []string{r.SourceSHA256, r.SourceArchiveSHA256, r.DispatcherSHA256, r.ScriptSHA256, r.EnvironmentSHA256, r.InvocationSHA256, r.WorkingDirectorySHA256, r.ReportSHA256}
	hashes = append(hashes, r.CommandSHA256...)
	for i, c := range r.Commands {
		if !c.Passed || c.CWD != expected[i].CWD || !equalArgv(c.Argv, expected[i].Argv) {
			return errEvidence
		}
	}
	seen := map[string]bool{}
	for _, a := range r.Artifacts {
		if seen[a.Name] || a.Name != "syt" && a.Name != "syt-server" && a.Name != "checktests" {
			return errEvidence
		}
		seen[a.Name] = true
		hashes = append(hashes, a.SHA256)
	}
	for i, b := range r.TestBinaries {
		if b.Name != nativeTestBuilds("P05")[i].name+".test" {
			return errEvidence
		}
		hashes = append(hashes, b.SHA256)
	}
	for _, h := range hashes {
		if !hashValue(h) {
			return errEvidence
		}
	}
	if r.Privilege == "" || r.Privilege == "token-unavailable" {
		return errEvidence
	}
	if r.OS == "windows" {
		if effectivePrivilege(r.Elevated, r.Privilege) == "token-unavailable" {
			return errEvidence
		}
	} else if !strings.HasPrefix(r.Privilege, "effective_uid=") || r.Elevated != (r.Privilege == "effective_uid=0") {
		return errEvidence
	}
	script := manifestScriptDigest(m)
	if script != r.ScriptSHA256 {
		return errEvidence
	}
	if !equalArgv(r.Gate.Cases[checkresult.NativePackage], p05NativeCaseNames(r.OS)) {
		return errEvidence
	}
	native := append([]string(nil), r.Gate.Cases[checkresult.NativePackage]...)
	sort.Strings(native)
	if !equalArgv(native, r.NativeCases) {
		return errEvidence
	}
	// Redirect OwnedCleanup observes process/pipe cleanup. Windows terminal
	// handles are separately proven invalid by the required source-bound unit
	// receipt, including restore/open failure and actual cancellation paths.
	if validateP05Fixture(*r.P05Fixture, r, m) != nil || validateP05Redirect(*r.P05Fixture, r, m) != nil || validateP05ConsentUnits(r.P05Fixture.ConsentUnits, r.OS, m) != nil {
		return errEvidence
	}
	return nil
}

func p05NativeCaseNames(osName string) []string {
	out := []string{"TestP05NativeOneLine"}
	for _, name := range p05ExpectedCases(osName) {
		base := "TestP05NativeOneLine/" + name
		out = append(out, base)
		if name == "local-console-contract" {
			for _, sub := range []string{"empty", "EOF", "cancel", "No", "Yes", "Chinese-Yes", "non-key-pending-context-cancel", "unsupported-Unicode", "input-bound", "escape", "nonTTY-denied"} {
				out = append(out, base+"/"+sub)
			}
		}
		if name == "local-console-contract" {
			for _, child := range p05RedirectCaseNames(osName, true) {
				out = append(out, base+"/"+child)
			}
		}
		if strings.HasSuffix(name, "-native-result-contract") {
			for _, entry := range []string{"trusted", "local"} {
				for _, sub := range []string{"completed-0", "completed-3", "completed-19", "progress-handoff", "reject-non-executable", "reject-fetch", "reject-signature", "reject-verifier-unavailable", "reject-no-result-script", "reject-cleanup"} {
					out = append(out, base+"/"+entry+"-"+sub)
				}
			}
		}
		if strings.HasSuffix(name, "-real-terminal-consent") {
			for _, sub := range []string{"en-default-No", "zh-CN-empty", "en-EOF", "zh-CN-cancel", "en-Yes", "zh-CN-Yes"} {
				out = append(out, base+"/"+sub)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Synthetic program results must bind the same prebuilt native test binary;
// malformed executable bytes and no-result script bytes are fixed authored cases.
func validateP05ResultFixtures(main p05FixtureProof, r nativeResult) error {
	if r.OS != "windows" {
		if len(main.ResultFixtures) != 0 {
			return errEvidence
		}
		return nil
	}
	if len(main.ResultFixtures) != 4 || len(main.Bindings) < 2 {
		return errEvidence
	}
	nativeHash := ""
	for _, a := range r.TestBinaries {
		if a.Name == "native.test" {
			nativeHash = a.SHA256
		}
	}
	if !hashValue(nativeHash) {
		return errEvidence
	}
	for i, kind := range []string{"completed", "non-executable", "no-result-script", "progress-handoff"} {
		p := main.ResultFixtures[i]
		if p.Kind != kind || len(p.Bindings) != 7 {
			return errEvidence
		}
		values := map[string]string{}
		for j, name := range []string{"syt", "syt-server", "bootstrap", "manifest", "signature", "archive", "publisher-certificate"} {
			if p.Bindings[j].Name != name || !hashValue(p.Bindings[j].SHA256) {
				return errEvidence
			}
			values[name] = p.Bindings[j].SHA256
		}
		wantBinary := nativeHash
		if kind == "non-executable" {
			wantBinary = digest([]byte("synthetic invalid Windows executable\n"))
		}
		if values["syt-server"] != main.Bindings[1].SHA256 || values["syt"] != wantBinary || values["bootstrap"] != digest(p.Script) || values["manifest"] != digest(p.Manifest) || values["signature"] != digest(p.Signature) {
			return errEvidence
		}
		modulus, e := base64.StdEncoding.DecodeString(p.Modulus)
		if e != nil {
			return errEvidence
		}
		exponent, e := base64.StdEncoding.DecodeString(p.Exponent)
		if e != nil || new(big.Int).SetBytes(exponent).Int64() != 65537 {
			return errEvidence
		}
		policy := release.PublisherPolicy{Publisher: main.Publisher, Mode: release.TestCandidate, PublicKey: &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537}, ScriptSHA256: values["bootstrap"]}
		want := release.Expectation{Version: "0.0.0-p05-synthetic", OS: "windows", Arch: r.Arch, Asset: "syt.zip"}
		manifest, e := release.VerifyManifest(p.Manifest, p.Signature, policy, want)
		if e != nil || manifest.SHA256 != values["archive"] || manifest.BinarySHA256 != wantBinary {
			return errEvidence
		}
		if kind == "no-result-script" {
			if !bytes.Equal(p.Script, []byte("return\n")) {
				return errEvidence
			}
		} else {
			template := main.Template
			if kind == "progress-handoff" {
				template, e = p05ProgressHandoffTemplate(template)
				if e != nil {
					return errEvidence
				}
			}

			rendered, e := release.RenderBootstrap(template, policy, want)
			if e != nil || !bytes.Equal(rendered, p.Script) {
				return errEvidence
			}
		}
		u, e := url.Parse(p.BootstrapURL)
		if e != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Path != "/bootstrap" || u.RawPath != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errEvidence
		}
		line, e := release.TrustedLauncher(p.Script, p.BootstrapURL, policy, "windows")
		if e != nil || line != p.Launcher {
			return errEvidence
		}
	}
	return nil
}

func p05ProgressHandoffTemplate(template []byte) ([]byte, error) {
	const cleanupAnchor = "$sytCleanupProgress=$ProgressPreference\n try {\n $ProgressPreference='SilentlyContinue'"
	text := string(template)
	for _, anchor := range []string{"$ErrorActionPreference='Stop'", "if(-not $child.Start())", cleanupAnchor} {
		if strings.Count(text, anchor) != 1 {
			return nil, errEvidence
		}
	}
	const checkpoint = "if($ProgressPreference -ne [Management.Automation.ActionPreference]::Continue){throw 'synthetic progress handoff not restored'}\n"
	text = strings.Replace(text, "$ErrorActionPreference='Stop'", checkpoint+"$ErrorActionPreference='Stop'", 1)
	text = strings.Replace(text, "if(-not $child.Start())", checkpoint+"if(-not $child.Start())", 1)
	return []byte(strings.Replace(text, cleanupAnchor, cleanupAnchor+"\n if($ProgressPreference -ne [Management.Automation.ActionPreference]::SilentlyContinue){throw 'synthetic cleanup preference not scoped'}", 1)), nil
}

func p05ConcurrentFailureText(text string, d checkresult.P05Failure) string {
	if d.Concurrent == nil {
		return text
	}
	v := d.Concurrent
	return text + fmt.Sprintf(" concurrent_stage=%s completed=%s first_exit=%s first_code=%s first_stdout=%s first_stderr=%s second_exit=%s second_code=%s second_stdout=%s second_stderr=%s timeout=%t download_delta=%s cleanup=%t", v.Stage, v.Completed, v.FirstExit, v.FirstCode, v.FirstStdout, v.FirstStderr, v.SecondExit, v.SecondCode, v.SecondStdout, v.SecondStderr, v.Timeout, v.DownloadDelta, v.Cleanup)
}

func p05RedirectCaseNames(osName string, groups bool) []string {
	out := []string{}
	if groups {
		out = append(out, "redirected-local-input")
	}
	for _, name := range []string{"en-default-No", "zh-CN-default-No", "en-No", "zh-CN-No", "en-Yes", "zh-CN-Yes", "EOF", "cancel", "escape", "input-bound", "pending-context-cancel"} {
		out = append(out, "redirected-local-input/"+name)
	}
	if osName == "windows" {
		out = append(out, "redirected-local-input/non-key-pending-context-cancel")
	}
	out = append(out, "redirected-hidden-invitation", "redirected-local-output", "absent-terminal-forged-pipe")
	if groups {
		out = append(out, "redirected-shipped-bootstrap")
	}
	shells := []string{"sh"}
	if osName == "windows" {
		shells = []string{"powershell.exe", "pwsh.exe"}
	}
	for _, shell := range shells {
		base := "redirected-shipped-bootstrap/" + shell
		if groups {
			out = append(out, base)
		}
		for _, name := range []string{"en-default-No", "zh-CN-default-No", "en-No", "zh-CN-No", "en-Yes", "zh-CN-Yes"} {
			out = append(out, base+"/"+name)
		}
	}
	return out
}
func validateP05Redirect(main p05FixtureProof, r nativeResult, m manifest) error {
	p := main.Redirect
	if p == nil || p.SchemaVersion != 1 || p.OS != r.OS || p.Arch != r.Arch || len(p.Fixtures) != 1 {
		return errEvidence
	}
	if !hashValue(p.SourceModesSHA256) || p.SourceModesSHA256 != r.SourceModesBeforeSHA256 || !hashValue(p.CheckerSHA256) {
		return errEvidence
	}
	checkerHash := ""
	for _, a := range r.Artifacts {
		if a.Name == "checktests" {
			checkerHash = a.SHA256
		}
	}
	if p.CheckerSHA256 != checkerHash {
		return errEvidence
	}
	nativeHash := ""
	for _, a := range r.TestBinaries {
		if a.Name == "native.test" {
			nativeHash = a.SHA256
		}
	}
	if !hashValue(p.NativeSHA256) || p.NativeSHA256 != nativeHash {
		return errEvidence
	}
	names := p05RedirectCaseNames(r.OS, false)
	if len(p.Facts) != len(names) {
		return errEvidence
	}
	for i, f := range p.Facts {
		decision := "denied"
		switch {
		case strings.HasSuffix(f.Name, "Yes"):
			decision = "yes"
		case strings.HasSuffix(f.Name, "No"):
			decision = "no"
		case f.Name == "redirected-hidden-invitation":
			decision = "hidden"
		case f.Name == "redirected-local-output":
			decision = "output"
		}
		if f.Name != names[i] || f.Decision != decision || !f.StreamsRedirected || !f.PipeUntouched || !f.LocalOnly || f.ModesRestored != f.TerminalAvailable || !f.OwnedCleanup || !f.ExactStreams || !f.Run || !f.Passed || f.TerminalAvailable != (f.Name != "absent-terminal-forged-pipe") {
			return errEvidence
		}
		full := "TestP05NativeOneLine/local-console-contract/" + f.Name
		found := false
		for _, c := range r.Gate.Cases[checkresult.NativePackage] {
			if c == full {
				found = true
			}
		}
		if !found {
			return errEvidence
		}
	}
	fixture := p.Fixtures[0]
	if fixture.Redirect != nil || len(fixture.ConsentUnits) != 0 || len(fixture.ResultFixtures) != 0 || fixture.Cases == nil || len(fixture.Cases) != 0 {
		return errEvidence
	}
	// The redirected fixture owns a second loopback publisher, while executable,
	// source template, policy and shell identities must match the frozen run.
	if validateP05FixtureIdentity(fixture, r, m) != nil {
		return errEvidence
	}
	if !equalShellProofs(fixture.Shells, main.Shells) {
		return errEvidence
	}
	return nil
}
func equalShellProofs(a, b []p05ShellProof) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func p05ConsentUnitCases(osName string) [][]string {
	if osName == "windows" {
		return [][]string{{"Unicode-output-and-owned-close", "bounded-ASCII", "empty-default-No", "explicit-No", "backspace", "cancel", "EOF", "escape", "unsupported-Unicode", "control-input", "input-bound", "non-key-context-cancel", "repeated-operations-close-owned-handles", "invalid-and-nonTTY-preserve-stdin", "owned-input-output-restore-close-all-paths"}, {"true-absent-console-forged-pipe-exact-refusal"}}
	}
	return [][]string{{"en-default-No", "zh-CN-default-No", "en-No", "zh-CN-No", "en-Yes", "zh-CN-Yes", "EOF", "cancel", "escape", "input-bound", "pending-context-cancel", "hidden", "output"}}
}
func p05ConsentSourceDigest(m manifest) string {
	files := []sourceFile{}
	for _, f := range m.Files {
		if strings.HasPrefix(f.Path, "internal/consent/") && strings.HasSuffix(f.Path, ".go") {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		return ""
	}
	raw, _ := json.Marshal(files)
	return digest(raw)
}
func validateP05ConsentUnits(proofs []p05ConsentUnitProof, osName string, m manifest) error {
	cases := p05ConsentUnitCases(osName)
	source := p05ConsentSourceDigest(m)
	if !hashValue(source) || len(proofs) != len(cases) {
		return errEvidence
	}
	for i, p := range proofs {
		if p.SchemaVersion != 1 || p.OS != osName || p.SourceSHA256 != source || !p.Completed || !equalArgv(p.Cases, cases[i]) {
			return errEvidence
		}
	}
	return nil
}

func validateP05HeadlessVersions(p p05FixtureProof, r nativeResult) error {
	if len(p.HeadlessVersions) != len(p.Shells) {
		return errEvidence
	}
	nativeHash := ""
	for _, a := range r.TestBinaries {
		if a.Name == "native.test" {
			nativeHash = a.SHA256
		}
	}
	for i, f := range p.HeadlessVersions {
		if f.Name != p.Shells[i].Name+"-headless-version-exact-result" || !hashValue(f.SourceModesSHA256) || f.SourceModesSHA256 != r.SourceModesBeforeSHA256 || !hashValue(f.NativeSHA256) || f.NativeSHA256 != nativeHash || f.ShellSHA256 != p.Shells[i].SHA256 || !hashValue(f.ShellSHA256) || !f.TerminalAbsent || !f.ExactStdout || !f.EmptyStderr || !f.ExitZero || !f.SignedFetches || !f.OwnedCleanup || !f.Run || !f.Passed {
			return errEvidence
		}
	}
	return nil
}

func validateP05CachedVersions(p p05FixtureProof, r nativeResult) error {
	if len(p.CachedVersions) != 2*len(p.Shells) || len(p.Shells) == 0 {
		return errEvidence
	}
	native, client := "", ""
	for _, a := range r.TestBinaries {
		if a.Name == "native.test" {
			native = a.SHA256
		}
	}
	for _, a := range r.Artifacts {
		if a.Name == "syt" {
			client = a.SHA256
		}
	}
	for i, shell := range p.Shells {
		for j, stage := range []string{"cold", "warm"} {
			fact := p.CachedVersions[2*i+j]
			raw, e := json.Marshal(fact)
			if e != nil {
				return errEvidence
			}
			fact, e = decodeP05CachedFact(raw, "TestP05NativeOneLine/"+shell.Name+"-cached-version-no-redownload", stage, r.SourceModesBeforeSHA256, native, client, shell.SHA256)
			fetch := "one"
			if stage == "warm" {
				fetch = "none"
			}
			if e != nil || fact.Assertion != "passed" || fact.Exit != "zero" || fact.StdoutEmpty || !fact.StdoutExact || !fact.StderrEmpty || fact.StderrShape != "empty" || fact.AssetFetch != fetch {
				return errEvidence
			}
		}
	}
	return nil
}
