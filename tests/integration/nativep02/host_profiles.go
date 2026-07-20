package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

// Profiles are validation infrastructure only. Private machine paths never
// enter a result; the digest binds the selected profile without exposing it.
type hostProfile struct {
	PS7Executable     string `json:"ps7_executable,omitempty"`
	PS7SHA256         string `json:"ps7_sha256,omitempty"`
	SSHHost           string `json:"ssh_host"`
	SSHUser           string `json:"ssh_user"`
	BatchMode         bool   `json:"batch_mode"`
	ExpectedOS        string `json:"expected_os,omitempty"`
	ExpectedArch      string `json:"expected_arch,omitempty"`
	ExpectedPrivilege string `json:"expected_privilege,omitempty"`
	GoExecutable      string `json:"go_executable,omitempty"`
	CCExecutable      string `json:"cc_executable,omitempty"`
	CXXExecutable     string `json:"cxx_executable,omitempty"`
	Host              string `json:"-"`
}
type hostConfig struct {
	SchemaVersion int                    `json:"schema_version"`
	Hosts         map[string]hostProfile `json:"hosts"`
}

func remoteHost(host string) bool { return host == "windows-legacy" || host == "windows-vm" }
func hashValue(value string) bool {
	b, e := hex.DecodeString(value)
	return e == nil && len(b) == 32 && value == strings.ToLower(value)
}
func windowsExecutable(path string) bool {
	if len(path) > 1024 || !regexp.MustCompile(`^[A-Za-z]:\\`).MatchString(path) || !strings.HasSuffix(strings.ToLower(path), ".exe") || strings.ContainsAny(path, " \x00\r\n\t\"'`;|&<>$%/?!*") {
		return false
	}
	parts := strings.Split(path[3:], `\`)
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || strings.Contains(part, ":") {
			return false
		}
	}
	return true
}
func legacyProfile(p hostProfile) bool {
	return p.PS7Executable == "" && p.PS7SHA256 == "" && p.ExpectedOS == "" && p.ExpectedArch == "" && p.ExpectedPrivilege == "" && p.GoExecutable == "" && p.CCExecutable == "" && p.CXXExecutable == ""
}
func validateHostProfile(p hostProfile, version int) error {
	if !remoteHost(p.Host) || !p.BatchMode || len(p.SSHHost) > 128 || !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`).MatchString(p.SSHHost) || len(p.SSHUser) == 0 || len(p.SSHUser) > 128 || strings.HasPrefix(p.SSHUser, "-") || strings.ContainsAny(p.SSHUser, "\x00\r\n\t\"'`;|&<>$%\\/") {
		return errEvidence
	}
	if (p.PS7Executable != "" || p.PS7SHA256 != "") && (!windowsExecutable(p.PS7Executable) || !strings.HasSuffix(strings.ToLower(p.PS7Executable), `\pwsh.exe`) || !hashValue(p.PS7SHA256)) {
		return errEvidence
	}
	if p.Host == "windows-legacy" && legacyProfile(p) {
		return nil
	}
	if version != 2 || p.ExpectedOS != "windows" || p.ExpectedArch != "amd64" || (p.ExpectedPrivilege != "elevated" && p.ExpectedPrivilege != "non-elevated") {
		return errEvidence
	}
	if !windowsExecutable(p.GoExecutable) || !windowsExecutable(p.CCExecutable) || !windowsExecutable(p.CXXExecutable) || !strings.HasSuffix(strings.ToLower(p.GoExecutable), `\go.exe`) || p.CCExecutable == p.CXXExecutable {
		return errEvidence
	}
	return nil
}
func parseHosts(raw []byte, selected ...string) (hostProfile, error) {
	host := "windows-legacy"
	if len(selected) == 1 {
		host = selected[0]
	} else if len(selected) > 1 {
		return hostProfile{}, errEvidence
	}
	if !remoteHost(host) || len(raw) > 16384 || checkresult.CheckJSON(raw) != nil {
		return hostProfile{}, errEvidence
	}
	var cfg hostConfig
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil {
		return hostProfile{}, errors.New("native host configuration invalid")
	}
	var extra any
	if d.Decode(&extra) != io.EOF || (cfg.SchemaVersion != 1 && cfg.SchemaVersion != 2) || len(cfg.Hosts) == 0 || len(cfg.Hosts) > 2 {
		return hostProfile{}, errEvidence
	}
	for label, p := range cfg.Hosts {
		p.Host = label
		if validateHostProfile(p, cfg.SchemaVersion) != nil || (cfg.SchemaVersion == 1 && label != "windows-legacy") {
			return hostProfile{}, errEvidence
		}
		cfg.Hosts[label] = p
	}
	p, ok := cfg.Hosts[host]
	if !ok {
		return hostProfile{}, errEvidence
	}
	return p, nil
}
func loadHost(root string, selected ...string) (hostProfile, error) {
	c := exec.Command("git", "rev-parse", "--git-common-dir")
	c.Dir = root
	b, e := c.Output()
	if e != nil {
		return hostProfile{}, errors.New("native host configuration unavailable")
	}
	common := strings.TrimSpace(string(b))
	if !filepath.IsAbs(common) {
		common = filepath.Join(root, common)
	}
	path := filepath.Join(common, "native-validation", "hosts.json")
	info, statErr := os.Lstat(path)
	if statErr != nil || !info.Mode().IsRegular() || info.Size() > 16384 || !noReparse(path) {
		return hostProfile{}, errors.New("native host configuration unavailable")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return hostProfile{}, errors.New("native host configuration unavailable")
	}
	return parseHosts(raw, selected...)
}
func profileDigest(p hostProfile) string {
	b, _ := json.Marshal(struct {
		Host    string      `json:"host"`
		Profile hostProfile `json:"profile"`
	}{p.Host, p})
	return digest(b)
}
func profileScript(p hostProfile) string {
	// Base64 is data, never a shell expression. Both ends validate the typed fields.
	b, _ := json.Marshal(struct {
		Host    string      `json:"host"`
		Profile hostProfile `json:"profile"`
		Digest  string      `json:"digest"`
	}{p.Host, p, profileDigest(p)})
	return "$NativeProfileData='" + base64.StdEncoding.EncodeToString(b) + "';\n"
}
func validateOptionsBinding(o options) error {
	if o.ps7Executable != "" || o.ps7SHA256 != "" {
		if (o.phase != "P05" && o.phase != "P06") || o.host != "local" || o.manifest == "" || !windowsExecutable(o.ps7Executable) || !strings.HasSuffix(strings.ToLower(o.ps7Executable), `\pwsh.exe`) || !hashValue(o.ps7SHA256) {
			return errEvidence
		}
	}
	if (o.phase == "P05" || o.phase == "P06") && o.nativeProfile != "" && (o.ps7Executable == "" || o.ps7SHA256 == "") {
		return errEvidence
	}
	// P02/P03/P04 receive the profile-declared PS7 only from remote.ps1 after
	// the same owner/DACL/reparse/digest/version validation, and only to bind
	// PATH inside their own supplemental children.
	if o.suitePS7Executable != "" || o.suitePS7SHA256 != "" {
		if (o.phase != "P02" && o.phase != "P03" && o.phase != "P04") || o.host != "local" || o.manifest == "" || o.nativeProfile == "" || o.ps7Executable != "" || o.ps7SHA256 != "" || !windowsExecutable(o.suitePS7Executable) || !strings.HasSuffix(strings.ToLower(o.suitePS7Executable), `\pwsh.exe`) || !hashValue(o.suitePS7SHA256) {
			return errEvidence
		}
	}
	if o.host != "local" && o.host != "matrix" && !remoteHost(o.host) {
		return errEvidence
	}
	if o.host == "matrix" {
		if !remoteHost(o.windowsHost) {
			return errEvidence
		}
	} else if o.windowsHost != "" {
		return errEvidence
	}
	if o.nativeProfile == "" {
		if o.profileSHA256 != "" || o.expectedPrivilege != "" || o.toolchainSHA256 != "" || o.remoteScriptSHA256 != "" {
			return errEvidence
		}
		return nil
	}
	if o.host != "local" || o.manifest == "" || !remoteHost(o.nativeProfile) || !hashValue(o.profileSHA256) || !hashValue(o.remoteScriptSHA256) || (o.nativeProfile == "windows-vm" && !hashValue(o.toolchainSHA256)) || (o.expectedPrivilege != "elevated" && o.expectedPrivilege != "non-elevated") {
		return errEvidence
	}
	return nil
}
func validateProfileResult(r nativeResult, p hostProfile) error {
	// A P02/P03/P04 orchestration record binds exactly the profile-declared PS7.
	if r.IntegrationSuite != nil && r.IntegrationSuite.PS7SHA256 != p.PS7SHA256 {
		return errEvidence
	}
	if r.Gate.Phase == "P06" {
		if p.PS7Executable == "" || !hashValue(p.PS7SHA256) || r.P06Fixture == nil || len(r.P06Fixture.Shells) != 2 || r.P06Fixture.Shells[1].Version != "7.6.6" || r.P06Fixture.Shells[1].SHA256 != p.PS7SHA256 {
			return errEvidence
		}
	}
	if r.Gate.Phase == "P05" {
		if p.PS7Executable == "" || !hashValue(p.PS7SHA256) || r.P05Fixture == nil || len(r.P05Fixture.Shells) != 2 || r.P05Fixture.Shells[1].Version != "7.6.6" || r.P05Fixture.Shells[1].SHA256 != p.PS7SHA256 {
			return errEvidence
		}
	}
	if r.Host != p.Host || r.Profile != p.Host || r.ProfileSHA256 != profileDigest(p) || r.OS != "windows" || r.Arch != "amd64" {
		return errEvidence
	}
	if !legacyProfile(p) && (!hashValue(r.ToolchainSHA256) || r.EffectivePrivilege != p.ExpectedPrivilege || effectivePrivilege(r.Elevated, r.Privilege) != r.EffectivePrivilege || r.Elevated != (p.ExpectedPrivilege == "elevated")) {
		return errEvidence
	}
	return nil
}

func effectivePrivilege(elevated bool, detail string) string {
	if elevated && strings.Contains(detail, "TokenElevation=true;") && strings.Contains(detail, "effective_admin=true;") {
		return "elevated"
	}
	if !elevated && strings.Contains(detail, "TokenElevation=false;") && strings.Contains(detail, "effective_admin=false;") {
		return "non-elevated"
	}
	return "token-unavailable"
}

func remoteDispatcherArgv(phase, host string, tools ...bool) []string {
	bound := host == "windows-vm"
	if len(tools) == 1 {
		bound = tools[0]
	}
	return remoteDispatcherArgvPS7(phase, host, bound, phase == "P05" || phase == "P06")
}

// remoteDispatcherArgvPS7 adds the pinned PS7 placeholders whenever remote.ps1
// passed the profile-declared PS7 binding (always for P05/P06; for P02/P03/P04
// only when the selected profile declares PS7).
func remoteDispatcherArgvPS7(phase, host string, bound, ps7 bool) []string {
	args := []string{"nativep02.exe", "-host", "local", "-source", "<frozen-source>", "-manifest", "<frozen-manifest>", "-output", "<native-report>", "-native-profile", host, "-profile-sha256", "<profile-digest>", "-expected-privilege", "<actual-token-privilege>"}
	if bound {
		args = append(args, "-toolchain-sha256", "<tool-files-digest>")
	}
	args = append(args, "-remote-script-sha256", "<script-digest>")
	if ps7 && (phase == "P05" || phase == "P06") {
		args = append(args, "-p05-ps7-executable", "<pinned-ps7-executable>", "-p05-ps7-sha256", "<pinned-ps7-sha256>")
	} else if ps7 && integrationSuitePhase(phase) {
		args = append(args, "-supplemental-ps7-executable", "<pinned-ps7-executable>", "-supplemental-ps7-sha256", "<pinned-ps7-sha256>")
	}
	if phase == "P03" || phase == "P04" || phase == "P05" || phase == "P06" {
		args = append([]string{"nativep02.exe", "-phase", phase}, args[1:]...)
	}
	return args
}

// nativeLocalCommandCount is the number of local commands before the three
// remote coordination records; the supplemental part depends on the source.
func nativeLocalCommandCount(m manifest) int {
	switch manifestPhase(m) {
	case "P06":
		return len(p06ExpectedCommands())
	case "P04":
		return 12 + supplementalCommandCount(m)
	}
	return 9 + supplementalCommandCount(m)
}

// remoteSuitePS7 reports whether the dispatcher received the pinned PS7.
func remoteSuitePS7(phase string, r nativeResult) bool {
	return phase == "P05" || phase == "P06" || r.IntegrationSuite != nil && r.IntegrationSuite.PS7SHA256 != ""
}

func validateRemoteEnvelope(r nativeResult, m manifest) error {
	count := nativeLocalCommandCount(m)
	if manifestPhase(m) != "P03" && manifestPhase(m) != "P04" && manifestPhase(m) != "P06" {
		return errEvidence
	}
	if !remoteHost(r.Host) || len(r.Commands) != count+3 || len(r.Artifacts) != 6 || len(r.SameSessionControllers) != 3 {
		return errEvidence
	}
	expected := []commandRecord{
		{remoteDispatcherArgvPS7(manifestPhase(m), r.Host, r.ToolchainSHA256 != "", remoteSuitePS7(manifestPhase(m), r)), "<protected-run-directory>", true},
		coordinatedHelperRecords()[0],
		coordinatedHelperRecords()[1],
	}
	for i, want := range expected {
		got := r.Commands[count+i]
		if !got.Passed || got.CWD != want.CWD || !equalArgv(got.Argv, want.Argv) {
			return errEvidence
		}
	}
	seen := map[string]string{}
	for _, a := range r.Artifacts {
		if !hashValue(a.SHA256) || seen[a.Name] != "" {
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
	script := manifestScriptDigest(m)
	if !hashValue(script) || script != r.ScriptSHA256 {
		return errEvidence
	}
	return nil
}
func validateMatrixWindows(r nativeResult, p hostProfile) error {
	if !remoteHost(p.Host) {
		return errEvidence
	}
	return validateProfileResult(r, p)
}
