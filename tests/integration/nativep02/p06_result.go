package main

import (
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"net/url"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"github.com/ZaneL1u/share-your-terminal/internal/tui"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

func p06CheckerArgv() []string {
	return []string{"<private-binaries>/checktests", "-phase", "P06", "-test-binary", "<private-binaries>/integration.test", "-e2e-test-binary", "<private-binaries>/e2e.test", "-json"}
}
func p06ExpectedCommands() []commandRecord {
	records := []commandRecord{{[]string{"go", "mod", "verify"}, "<frozen-source>", true}}
	for _, name := range []string{"syt", "syt-server", "checktests"} {
		pkg := "./cmd/" + name
		if name == "checktests" {
			pkg = "./tools/checktests"
		}
		records = append(records, commandRecord{[]string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "<private-binaries>/" + name, pkg}, "<frozen-source>", true})
	}
	for _, spec := range nativeTestBuilds("P06") {
		records = append(records, commandRecord{[]string{"go", "test", "-c", "-race", "-trimpath", "-o", "<private-binaries>/" + spec.name + ".test", spec.pkg}, "<frozen-source>", true})
	}
	records = append(records, commandRecord{p06CheckerArgv(), "<frozen-source>", true}, commandRecord{[]string{"go", "tool", "test2json", "-t", "-p", checkresult.NativePackage, "<private-binaries>/native.test", "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=" + nativeRootPattern(nativeRequiredPhase("P06"))}, "<frozen-source>", true}, commandRecord{append([]string{"go"}, nativeTestArgsPhase("P06")...), "<frozen-source>", true})
	return records
}
func validateP06Fixture(p p06FixtureProof, r nativeResult) error {
	expectedTerminal := "POSIX-PTY"
	if r.OS == "windows" {
		expectedTerminal = "Windows-ConPTY"
	}
	if e := validateP06Stop(p.Stop); e != nil {
		return e
	}
	if p.OpenSSHVersion != r.OpenSSH || p.SchemaVersion != 1 || p.OS != r.OS || p.Arch != r.Arch || p.AutomatedTerminal != expectedTerminal || p.AutomatedSettings != "TERM=xterm;120x24;owned-console;redirected-stdio;default-No;explicit-y;dark-TUI" || p.DesktopStatus != "UNVERIFIED" || p.DesktopProduct != "unknown" || p.DesktopVersion != "unknown" || p.ClipboardSettings != "unknown" || p.TitleSettings != "unknown" || p.IntegrationSettings != "unknown" || p.Publisher != "test-p05-native" || len(p.Bindings) != 7 || !equalArgv(p.Cases, []string{"redirected-bootstrap-Chinese-consent-to-TUI", "B-exact-raw-SSH", "C-standard-SSH-native-PTY-fixture", "F10-stop-restoration-owned-cleanup"}) {
		return rejectEvidence("p06-fixture")
	}
	names := []string{"syt", "syt-server", "bootstrap", "manifest", "signature", "archive", "publisher-certificate"}
	values := map[string]string{}
	for i, b := range p.Bindings {
		if b.Name != names[i] || !hashValue(b.SHA256) {
			return rejectEvidence("p06-fixture")
		}
		values[b.Name] = b.SHA256
	}
	if values["bootstrap"] != digest(p.Script) || values["manifest"] != digest(p.Manifest) || values["signature"] != digest(p.Signature) || digest([]byte(p.Launcher)) != p.LauncherSHA256 {
		return rejectEvidence("p06-fixture")
	}
	for _, a := range r.Artifacts {
		if (a.Name == "syt" || a.Name == "syt-server") && values[a.Name] != a.SHA256 {
			return rejectEvidence("p06-fixture")
		}
	}
	n, e := base64.StdEncoding.DecodeString(p.Modulus)
	if e != nil {
		return rejectEvidence("p06-fixture")
	}
	exp, e := base64.StdEncoding.DecodeString(p.Exponent)
	if e != nil || new(big.Int).SetBytes(exp).Int64() != 65537 {
		return rejectEvidence("p06-fixture")
	}
	policy := release.PublisherPolicy{Publisher: p.Publisher, Mode: release.TestCandidate, PublicKey: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}, ScriptSHA256: values["bootstrap"]}
	u, e := url.Parse(p.BootstrapURL)
	if e != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Path != "/bootstrap" || u.RawPath != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return rejectEvidence("p06-fixture")
	}
	launcher, e := release.TrustedLauncher(p.Script, p.BootstrapURL, policy, r.OS)
	if e != nil || launcher != p.Launcher {
		return rejectEvidence("p06-fixture")
	}
	asset := "syt.tar.gz"
	if r.OS == "windows" {
		asset = "syt.zip"
	}
	m, e := release.VerifyManifest(p.Manifest, p.Signature, policy, release.Expectation{Version: "0.0.0-p05-synthetic", OS: r.OS, Arch: r.Arch, Asset: asset})
	if e != nil || m.SHA256 != values["archive"] || m.BinarySHA256 != values["syt"] {
		return rejectEvidence("p06-fixture")
	}
	shells := []string{"sh"}
	if r.OS == "windows" {
		shells = []string{"powershell.exe", "pwsh.exe"}
	}
	if len(p.Shells) != len(shells) {
		return rejectEvidence("p06-fixture")
	}
	for i, s := range p.Shells {
		if s.Name != shells[i] || s.Version == "" || len(s.Version) > 64 || strings.ContainsAny(s.Version, "\r\n\x00") || !hashValue(s.SHA256) {
			return rejectEvidence("p06-fixture")
		}
		if r.OS == "windows" && ((i == 0 && (s.Version != r.PowerShell || !strings.HasPrefix(s.Version, "5.1."))) || (i == 1 && s.Version != "7.6.6")) {
			return rejectEvidence("p06-fixture")
		}
	}
	return nil
}
func validateP06NativeResult(r nativeResult, m manifest) error {
	expected := p06ExpectedCommands()

	if manifestPhase(m) != "P06" || !r.Passed || r.Scope != "" || r.TraceBoundaryProof != "" || r.P05Fixture != nil || r.P02Gate != nil || r.P06Fixture == nil || len(r.RaceCases) != 0 || len(r.NativeHelperCases) != 0 {
		return rejectEvidence("p06-top-envelope")
	}
	if r.ReportSHA256 != nativeReportChecksum(r) {
		return rejectEvidence("p06-checksum")
	}
	if checkresult.Validate(r.Gate, "P06") != nil {
		return rejectEvidence("p06-gate")
	}
	if len(r.Commands) != len(expected) || len(r.CommandSHA256) != len(expected) || len(r.TestBinaries) != 3 || len(r.Artifacts) != 3 {
		return rejectEvidence("p06-cardinality")
	}
	if r.SourceBeforeSHA256 != r.SourceSHA256 || r.SourceAfterSHA256 != r.SourceSHA256 {
		return rejectEvidence("p06-source-epoch")
	}
	if r.Privilege == "" || r.Privilege == "token-unavailable" {
		return rejectEvidence("p06-privilege")
	}
	if r.OS == "windows" {
		if !strings.HasPrefix(r.Privilege, "TokenElevation=") || strings.Contains(r.Privilege, "TokenElevation=true") != r.Elevated {
			return rejectEvidence("p06-privilege")
		}
	} else if !strings.HasPrefix(r.Privilege, "effective_uid=") {
		return rejectEvidence("p06-privilege")
	}
	if e := validateP06Fixture(*r.P06Fixture, r); e != nil {
		return e
	}
	if validateP05Modes(r.SourceModes, m) != nil || r.SourceModesBeforeSHA256 != p05ModesDigest(r.SourceModes) || r.SourceModesAfterSHA256 != r.SourceModesBeforeSHA256 {
		return rejectEvidence("p06-modes")
	}
	if checkresult.ValidateCaseNames(map[string][]string{checkresult.NativePackage: r.NativeCases}, nativeRequiredPhase("P06")) != nil {
		return rejectEvidence("p06-native-cases")
	}
	hashes := []string{r.ReportSHA256, r.SourceArchiveSHA256, r.DispatcherSHA256, r.ScriptSHA256, r.EnvironmentSHA256, r.InvocationSHA256, r.WorkingDirectorySHA256}
	hashes = append(hashes, r.CommandSHA256...)
	if r.ScriptSHA256 != manifestScriptDigest(m) {
		return rejectEvidence("p06-script")
	}
	seen := map[string]bool{}
	for _, a := range r.Artifacts {
		if seen[a.Name] || a.Name != "syt" && a.Name != "syt-server" && a.Name != "checktests" {
			return rejectEvidence("p06-artifacts")
		}
		seen[a.Name] = true
		hashes = append(hashes, a.SHA256)
	}
	for i, spec := range nativeTestBuilds("P06") {
		if r.TestBinaries[i].Name != spec.name+".test" {
			return rejectEvidence("p06-test-binaries")
		}
		hashes = append(hashes, r.TestBinaries[i].SHA256)
	}
	for _, h := range hashes {
		if !hashValue(h) {
			return rejectEvidence("p06-hashes")
		}
	}
	for i, c := range r.Commands {
		if !c.Passed || c.CWD != expected[i].CWD || !equalArgv(c.Argv, expected[i].Argv) {
			return rejectEvidence("p06-commands")
		}
	}
	return nil
}
func validateP06ControllerBinding(mac, win nativeResult) error {
	if mac.Host != "local" || mac.OS != "darwin" || mac.Arch != "arm64" || validateRemoteEnvelope(win, manifest{Phase: "P06", Files: []sourceFile{{"tests/integration/nativep02/remote.ps1", win.ScriptSHA256}}}) != nil {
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
	if !hashValue(public) || public != coordinated {
		return errEvidence
	}
	return nil
}

func validateP06Stop(p *p06StopProof) error {
	if p == nil || p.SchemaVersion != 1 || p.Events != 100000 || p.OutputBytes < 100<<20 || p.ResidentBytes == 0 || p.ResidentBytes > 256<<20 || p.StoreBytes > uint64(activity.MaxBytes) || p.ViewBytes > uint64(tui.MaxViewBytes) || p.AdmissionMilliseconds < 0 || p.AdmissionMilliseconds > 1000 || p.StopMilliseconds < p.AdmissionMilliseconds || p.StopMilliseconds > 5000 || !p.ExistingExecRefused || !p.NewChannelRefused || !p.NewConnectionRefused || !p.SentinelAbsent {
		return rejectEvidence("p06-stop")
	}
	return nil
}
