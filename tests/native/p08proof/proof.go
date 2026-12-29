// Package p08proof validates protected raw native acceptance observations.
package p08proof

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

type HostInput struct {
	NativeSHA256          string `json:"native_expected_sha256"`
	CandidateDirectory    string `json:"candidate_directory"`
	CandidateRecordSHA256 string `json:"candidate_record_sha256"`
	CandidateID           string `json:"candidate_id"`
	BuildCommit           string `json:"build_commit"`
	BaseURL               string `json:"base_url"`
	PublicPolicy          string `json:"public_policy"`
	Proof                 string `json:"proof"`
	HarnessSHA256         string `json:"harness_sha256"`
	Wave                  string `json:"wave"`
	Nonce                 string `json:"nonce"`
	Machine               string `json:"machine"`
}

const MacProbe = "sw_vers -productVersion; uname -m; id -u"
const WindowsProbe = `$ErrorActionPreference='Stop';[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false);$s=Get-MpComputerStatus;$id=[Security.Principal.WindowsIdentity]::GetCurrent();$admin=([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);$os=Get-CimInstance Win32_OperatingSystem;[ordered]@{os_version=($os.Caption+' '+$os.Version+' build'+$os.BuildNumber);elevated=$admin;realtime=$(if($s.RealTimeProtectionEnabled -and $s.AntivirusEnabled){'on'}else{'off'});defender_engine=$s.AMEngineVersion;defender_definitions=$s.AntivirusSignatureVersion;smartscreen='unknown';smart_app_control='unknown'}|ConvertTo-Json -Compress`

func QuietProbe(script string) string {
	return "$sytProbeProgress=$ProgressPreference;try{$ProgressPreference='SilentlyContinue';" + script + "}finally{$ProgressPreference=$sytProbeProgress}"
}
func SigningScript(binary string) string {
	return QuietProbe(`$ErrorActionPreference='Stop';$s=Get-AuthenticodeSignature -LiteralPath '` + strings.ReplaceAll(binary, "'", "''") + `';[ordered]@{status=$s.Status.ToString();subject=$(if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''});sign_tool_available=([bool](Get-Command signtool.exe -ErrorAction SilentlyContinue))}|ConvertTo-Json -Compress`)
}

func Encoded(s string) string {
	v := utf16.Encode([]rune(s))
	b := make([]byte, len(v)*2)
	for i, c := range v {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}

type Security struct {
	Raw                 string `json:"raw"`
	ProbeSource         string `json:"probe_source"`
	OSVersion           string `json:"os_version"`
	Elevated            bool   `json:"elevated"`
	Realtime            string `json:"realtime"`
	DefenderEngine      string `json:"defender_engine"`
	DefenderDefinitions string `json:"defender_definitions"`
	SmartScreen         string `json:"smartscreen"`
	SmartAppControl     string `json:"smart_app_control"`
	ProbeSHA256         string `json:"probe_sha256"`
	Observed            string `json:"observed"`
}
type ToolResult struct {
	Stdout       string   `json:"stdout"`
	Stderr       string   `json:"stderr"`
	StdoutSHA256 string   `json:"stdout_sha256"`
	StderrSHA256 string   `json:"stderr_sha256"`
	Command      []string `json:"command"`
	Exit         int      `json:"exit"`
	Output       string   `json:"output"`
	OutputSHA256 string   `json:"output_sha256"`
	Started      string   `json:"started"`
	Finished     string   `json:"finished"`
}

type HostProof struct {
	NativeIdentitySource string                     `json:"native_identity_source"`
	NativePID            int                        `json:"native_pid"`
	PostRead             PostRead                   `json:"native_post_read"`
	Command              []string                   `json:"command"`
	ToolResults          []ToolResult               `json:"tool_results"`
	Schema               int                        `json:"schema_version"`
	Input                HostInput                  `json:"input"`
	NativeSHA256         string                     `json:"native_sha256"`
	Started              string                     `json:"started"`
	Finished             string                     `json:"finished"`
	Observation          model.P08NativeObservation `json:"observation"`
	FrozenBefore         map[string]string          `json:"frozen_before"`
	ModesBefore          map[string]uint32          `json:"modes_before"`
	ModesAfter           map[string]uint32          `json:"modes_after"`
	FrozenAfter          map[string]string          `json:"frozen_after"`
	Relay                string                     `json:"relay"`
	SecurityBefore       Security                   `json:"security_before"`
	SecurityAfter        Security                   `json:"security_after"`
}
type Receipt struct {
	Schema               int                                     `json:"schema_version"`
	Binding              model.P08Binding                        `json:"binding"`
	CandidateDirectory   string                                  `json:"candidate_directory"`
	RecordSHA256         string                                  `json:"record_sha256"`
	Proofs               map[string]string                       `json:"proofs"`
	Events               map[string]string                       `json:"events"`
	NativeBinaries       map[string]string                       `json:"native_binaries"`
	Supports             []model.P08Support                      `json:"supports"`
	TransportFiles       map[string]string                       `json:"transport_files"`
	SecurityEnvironments map[string]model.P08SecurityEnvironment `json:"security_environments"`
	Acceptances          map[string]model.P08Acceptance          `json:"acceptances"`
	Limitations          []string                                `json:"limitations"`
}

var ErrInvalid = errors.New("P08 native evidence absent, stale or invalid")

// ReadPrivate enforces the same OS ownership boundary as private product input,
// with a separate bounded evidence budget.
func ReadPrivate(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrInvalid
	}
	f, e := controller.OpenPrivateInput(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, ErrInvalid
	}
	return b, nil
}
func Write(path string, value any) error {
	b, e := json.MarshalIndent(value, "", "  ")
	if e != nil || len(b) > 16<<20 {
		return ErrInvalid
	}
	return WriteBytes(path, append(b, '\n'))
}
func WriteBytes(path string, b []byte) error {
	if len(b) > 16<<20 || controller.CheckDirectory(filepath.Dir(path)) != nil {
		return ErrInvalid
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	// An elevated Windows token would otherwise leave the Administrators
	// group as owner, and the private readers below would refuse the file.
	if e = controller.ProtectNewFile(f); e != nil {
		return errors.Join(e, f.Close())
	}
	_, e = f.Write(b)
	syncErr := f.Sync()
	return errors.Join(e, syncErr, f.Close())
}
func Decode(path string, out any) error {
	b, e := ReadPrivate(path, 16<<20)
	if e != nil {
		return e
	}
	return model.DecodeP08Evidence(b, out)
}
func HashFile(path string) (string, error) {
	b, e := candidate.ReadFile(path, 64<<20)
	if e != nil {
		return "", e
	}
	return candidate.Digest(b), nil
}
func HostCases(osName string) []string {
	out := []string{"consent-tui", "exec-streams-concurrency", "auth-reverse-denied", "sftp-unicode-zero-gib", "sftp-cancel-permission-reparse", "terminal-profiles-pty", "metrics-boundary", "os-trust-rejection", "stop-cleanup"}
	shells := []string{"sh"}
	if osName == "windows" {
		shells = []string{"powershell.exe", "pwsh.exe"}
	}
	for _, shell := range shells {
		for _, name := range []string{"bootstrap-version-", "bootstrap-no-tty-", "bootstrap-tamper-", "terminal-consent-", "explicit-yes-cache-"} {
			out = append(out, name+shell)
		}
	}
	return out
}

// ValidateEvents consumes the closed actual host inventory including package
// completion. Summaries, skip, duplicate and zero-match output cannot pass.
func ValidateEvents(raw []byte, osName string) error {
	type event struct{ Action, Package, Test, Output string }
	expected := map[string]bool{"TestP08NativeHost": true}
	for _, name := range EventCases(osName) {
		expected["TestP08NativeHost/"+name] = true
	}
	runs, passes := map[string]int{}, map[string]int{}
	start, complete := 0, 0
	d := json.NewDecoder(bytes.NewReader(raw))
	count := 0
	for {
		var e event
		err := d.Decode(&e)
		if err == io.EOF {
			break
		}
		if err != nil {
			return ErrInvalid
		}
		count++
		if count > 100000 || e.Package != model.NativePackage {
			return ErrInvalid
		}
		if e.Test != "" && !expected[e.Test] {
			return ErrInvalid
		}
		switch e.Action {
		case "start":
			if e.Test != "" {
				return ErrInvalid
			}
			start++
		case "run":
			if e.Test == "" || runs[e.Test] != 0 || passes[e.Test] != 0 || start != 1 || complete != 0 {
				return ErrInvalid
			}
			parent := e.Test[:max(0, strings.LastIndex(e.Test, "/"))]
			if e.Test != "TestP08NativeHost" && (runs[parent] != 1 || passes[parent] != 0) {
				return ErrInvalid
			}
			runs[e.Test]++
		case "pass":
			if e.Test == "" {
				if passes["TestP08NativeHost"] != 1 || complete != 0 {
					return ErrInvalid
				}
				complete++
			} else {
				if runs[e.Test] != 1 || passes[e.Test] != 0 || complete != 0 {
					return ErrInvalid
				}
				if true {
					for name := range expected {
						if strings.HasPrefix(name, e.Test+"/") && passes[name] != 1 {
							return ErrInvalid
						}
					}
				}
				passes[e.Test]++
			}
		case "output":
			if start != 1 || complete != 0 {
				return ErrInvalid
			}
		case "fail", "skip", "pause", "cont", "bench":
			return ErrInvalid
		default:
			return ErrInvalid
		}
	}
	if start != 1 || complete != 1 || len(runs) != len(expected) || len(passes) != len(expected) {
		return ErrInvalid
	}
	for name := range expected {
		if runs[name] != 1 || passes[name] != 1 {
			return ErrInvalid
		}
	}
	return nil
}

// Load binds current wave/harness to the frozen product and independently
// rechecks raw executions. Native state is never inferred from compilation.
func Load(ctx context.Context, path, root, wave string) (Receipt, error) {
	var receipt Receipt
	harness, e := candidate.HarnessDigest(ctx, root)
	if e != nil {
		return receipt, e
	}
	h, e := model.LoadP08Handoff(path, "native", wave, harness, candidate.EnvironmentDigest())
	if e != nil {
		return receipt, e
	}
	if CheckSlot(path) != nil || len(h.EvidenceFiles) < 5 {
		return receipt, ErrInvalid
	}
	receiptName := ""
	for name := range h.EvidenceFiles {
		if strings.HasSuffix(name, "/receipt.json") {
			if receiptName != "" {
				return receipt, ErrInvalid
			}
			receiptName = name
		}
	}
	if receiptName == "" {
		return receipt, ErrInvalid
	}
	evidenceDir := filepath.Dir(filepath.Join(filepath.Dir(path), receiptName))
	if e = Decode(filepath.Join(evidenceDir, "receipt.json"), &receipt); e != nil {
		return receipt, e
	}
	if receipt.Schema != 1 || !reflect.DeepEqual(receipt.Binding, h.Binding) || len(receipt.Proofs) != 2 || len(receipt.Events) != 2 || len(receipt.NativeBinaries) != 2 || len(receipt.Supports) != 6 || len(receipt.Acceptances) != 2 || len(receipt.SecurityEnvironments) != 2 || len(receipt.TransportFiles) < 16 {
		return receipt, ErrInvalid
	}
	record, e := candidate.Load(ctx, receipt.CandidateDirectory, false)
	if e != nil {
		return receipt, e
	}
	hash, e := HashFile(filepath.Join(receipt.CandidateDirectory, "candidate.json"))
	if e != nil || !reflect.DeepEqual(h.Artifacts, record.Candidate.Artifacts) || hash != receipt.RecordSHA256 || record.Candidate.Binding.CandidateID != h.Binding.CandidateID || record.Candidate.Binding.Commit != h.Binding.Commit || !reflect.DeepEqual(record.Candidate.Binding.BuildInputs, h.Binding.BuildInputs) {
		return receipt, ErrInvalid
	}
	// VerifyAcceptedInputs reconstructs the exact accepted commit, not a report's
	// header. Test/docs-only harness changes do not mutate build identity.
	source, e := candidate.Reconstruct(ctx, root, record.Candidate.Binding.Commit)
	if e != nil {
		return receipt, e
	}
	if !reflect.DeepEqual(source.Inputs, record.Build.Source.Inputs) {
		return receipt, ErrInvalid
	}
	for _, machine := range []string{"macos", "windows-vmdows"} {
		p, e := LoadHost(evidenceDir, receipt, machine)
		if e != nil {
			return receipt, fmt.Errorf("%s: %w", machine, e)
		}
		if p.Input.CandidateRecordSHA256 != receipt.RecordSHA256 || p.Input.CandidateID != h.Binding.CandidateID || p.Input.BuildCommit != h.Binding.Commit || p.Input.HarnessSHA256 != harness || p.Input.Wave != wave || p.Input.Nonce != h.Binding.Nonce {
			return receipt, ErrInvalid
		}
		if e := ValidateFrozen(p, record, receipt.RecordSHA256); e != nil {
			return receipt, e
		}
		security := SecurityEnvelope(p)
		if !reflect.DeepEqual(receipt.SecurityEnvironments[machine], security) || model.ValidateP08SecurityEnvironment(security) != nil || model.P08DefaultProtectionPassed(security, p.Observation.ArtifactSHA256) {
			return receipt, ErrInvalid
		}
		a := receipt.Acceptances[machine]
		platform := p.Observation.OS + "-" + p.Observation.Arch
		binary := "share-your-terminal-" + platform
		ext := ".sh"
		if p.Observation.OS == "windows" {
			binary += ".exe"
			ext = ".ps1"
		}
		if !reflect.DeepEqual(a.Binding, h.Binding) || a.Started != p.Started || a.Finished != p.Finished || a.Machine != machine || a.OS != p.Observation.OS || a.Arch != p.Observation.Arch || a.OSVersion != p.Observation.OSVersion || a.Result != "pass" || model.ValidateP08Acceptance(a, wave, harness, h.Binding.EnvironmentSHA256, p.FrozenBefore[binary], p.FrozenBefore[platform+".bootstrap"+ext], p.FrozenBefore[platform+".manifest"], "TestP08NativeHost/"+machine, HostCommand()) != nil {
			return receipt, ErrInvalid
		}

	}
	if ValidateTransport(evidenceDir, receipt) != nil {
		return receipt, ErrInvalid
	}
	seen := map[string]bool{}
	for _, support := range receipt.Supports {
		key := support.OS + "/" + support.Arch
		if seen[key] || model.ValidateP08Support(support) != nil {
			return receipt, ErrInvalid
		}
		seen[key] = true
		tested := key == "darwin/arm64" || key == "windows/amd64"
		if tested {
			if support.Exec != "pass" || support.PTY != "pass" || support.Bootstrap != "pass" || support.Cleanup != "pass" || support.TerminalProfile != "pass" || support.E2E != "pass" || support.Console != "pending" {
				return receipt, ErrInvalid
			}
			if key == "darwin/arm64" && support.OrdinaryUser != "pass" {
				return receipt, ErrInvalid
			}
			if key == "windows/amd64" && support.OrdinaryUser != "pending" {
				return receipt, ErrInvalid
			}
		} else {
			for _, state := range []string{support.Exec, support.PTY, support.Bootstrap, support.Cleanup, support.TerminalProfile, support.E2E, support.Console, support.OrdinaryUser} {
				if state != "pending" {
					return receipt, ErrInvalid
				}
			}
		}
	}
	for _, osName := range []string{"darwin", "windows", "linux"} {
		for _, arch := range []string{"amd64", "arm64"} {
			if !seen[osName+"/"+arch] {
				return receipt, ErrInvalid
			}
		}
	}
	return receipt, nil
}

func LoadHost(dir string, r Receipt, machine string) (HostProof, error) {
	var p HostProof
	osName, arch := "darwin", "arm64"
	if machine == "windows-vmdows" {
		osName, arch = "windows", "amd64"
	}
	proofName, eventName, nativeName := r.Proofs[machine], r.Events[machine], r.NativeBinaries[machine]
	for _, n := range []string{proofName, eventName, nativeName} {
		if n == "" || filepath.Base(n) != n || strings.Contains(n, "..") {
			return p, ErrInvalid
		}
	}
	if e := Decode(filepath.Join(dir, proofName), &p); e != nil {
		return p, e
	}
	inputName := "macos-input.json"
	if machine == "windows-vmdows" {
		inputName = "windows-input.json"
	}
	var input HostInput
	if Decode(filepath.Join(dir, inputName), &input) != nil || !reflect.DeepEqual(input, p.Input) {
		return p, ErrInvalid
	}
	eventBytes, e := ReadPrivate(filepath.Join(dir, eventName), 16<<20)
	if e != nil || ValidateEvents(eventBytes, osName) != nil {
		return p, ErrInvalid
	}
	nativeHash, e := HashFile(filepath.Join(dir, nativeName))
	if e != nil || nativeHash != p.NativeSHA256 || p.NativeSHA256 != p.Input.NativeSHA256 || p.NativeIdentitySource != "external-prelaunch" || p.NativePID <= 0 {
		return p, ErrInvalid
	}
	start, e1 := time.Parse(time.RFC3339Nano, p.Started)
	finish, e2 := time.Parse(time.RFC3339Nano, p.Finished)
	if p.Schema != 1 || !reflect.DeepEqual(p.Command, []string{"-test.v=test2json", "-test.run=^TestP08NativeHost$", "-test.timeout=15m"}) || e1 != nil || e2 != nil || !finish.After(start) || finish.Sub(start) > 20*time.Minute || p.Input.Machine != machine || p.Relay != "in-process accepted-source" || !reflect.DeepEqual(p.FrozenBefore, p.FrozenAfter) || !reflect.DeepEqual(p.ModesBefore, p.ModesAfter) || len(p.ModesBefore) != len(p.FrozenBefore) || p.FrozenBefore["candidate.json"] != r.RecordSHA256 || len(p.FrozenBefore) < 9 {
		return p, ErrInvalid
	}
	expected := map[string]string{}
	for _, name := range HostCases(osName) {
		expected[name] = "pass"
	}
	if !reflect.DeepEqual(expected, p.Observation.Cases) {
		return p, ErrInvalid
	}
	binaryName := "share-your-terminal-" + osName + "-" + arch
	if osName == "windows" {
		binaryName += ".exe"
	}
	if model.ValidateP08Native(p.Observation, p.FrozenBefore[binaryName], osName, arch, "go1.26.12") != nil || p.Observation.DesktopConsole || p.Observation.Machine != machine || p.Observation.OSVersion != p.SecurityBefore.OSVersion || p.Observation.Elevated != p.SecurityBefore.Elevated {
		return p, ErrInvalid
	}
	for _, s := range []Security{p.SecurityBefore, p.SecurityAfter} {
		if ValidateSecurity(s, start, finish, osName) != nil {
			return p, ErrInvalid
		}
	}

	if !reflect.DeepEqual(p.SecurityBefore, p.SecurityAfter) {
		a, b := p.SecurityBefore, p.SecurityAfter
		a.Observed = ""
		b.Observed = ""
		if !reflect.DeepEqual(a, b) {
			return p, ErrInvalid
		}
	}
	expectedTools := 2
	if osName == "windows" {
		expectedTools = 1
	}
	if len(p.ToolResults) != expectedTools {
		return p, ErrInvalid
	}
	for _, tool := range p.ToolResults {
		started, e1 := time.Parse(time.RFC3339Nano, tool.Started)
		finished, e2 := time.Parse(time.RFC3339Nano, tool.Finished)
		if e1 != nil || e2 != nil || !finished.After(started) || started.Before(start) || finished.After(finish) || len(tool.Output) > 16<<10 || tool.Output != tool.Stdout+tool.Stderr || candidate.Digest([]byte(tool.Stdout)) != tool.StdoutSHA256 || candidate.Digest([]byte(tool.Stderr)) != tool.StderrSHA256 || candidate.Digest([]byte(tool.Output)) != tool.OutputSHA256 || len(tool.Command) < 2 {
			return p, ErrInvalid
		}
	}
	if osName == "windows" {
		cmd := p.ToolResults[0].Command
		bin := p.Input.CandidateDirectory + `\` + binaryName
		if len(cmd) != 6 || !strings.HasSuffix(strings.ToLower(strings.ReplaceAll(cmd[0], `\`, "/")), "/system32/windowspowershell/v1.0/powershell.exe") || !reflect.DeepEqual(cmd[1:], []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", Encoded(SigningScript(bin))}) {
			return p, ErrInvalid
		}
		var status struct {
			Status   string `json:"status"`
			Subject  string `json:"subject"`
			SignTool bool   `json:"sign_tool_available"`
		}
		if p.ToolResults[0].Stderr != "" || p.ToolResults[0].Exit != 0 || json.Unmarshal([]byte(p.ToolResults[0].Output), &status) != nil || status.Status == "" || status.Status == "Valid" {
			return p, ErrInvalid
		}
	} else {
		if p.PostRead.Status != "verified" || p.PostRead.SHA256 != nativeHash || p.PostRead.Error != 0 {
			return p, ErrInvalid
		}
		bin := filepath.Join(p.Input.CandidateDirectory, binaryName)
		if !reflect.DeepEqual(p.ToolResults[0].Command, []string{"/usr/bin/codesign", "--display", "--verbose=4", bin}) || !reflect.DeepEqual(p.ToolResults[1].Command, []string{"/usr/sbin/spctl", "--assess", "--type", "execute", "--verbose=4", bin}) {
			return p, ErrInvalid
		}
		if p.ToolResults[0].Exit != 0 || p.ToolResults[1].Exit == 0 || !strings.Contains(p.ToolResults[0].Output, "Signature=adhoc") {
			return p, ErrInvalid
		}
	}

	return p, nil
}

// RuntimeEnvironment is intentionally the narrow shared harness contract.
func RuntimeEnvironment() string {
	raw, _ := json.Marshal(struct{ OS, Arch, Go string }{runtime.GOOS, runtime.GOARCH, runtime.Version()})
	return candidate.Digest(raw)
}

// EventCases includes exact nested consent cases from the reused real launcher
// fixture, while HostCases lists the independently checked host assertions.
func EventCases(osName string) []string {
	out := append([]string{}, HostCases(osName)...)
	shells := []string{"sh"}
	if osName == "windows" {
		shells = []string{"powershell.exe", "pwsh.exe"}
	}
	for _, shell := range shells {
		for _, name := range []string{"en-default-No", "zh-CN-empty", "en-EOF", "zh-CN-cancel", "en-Yes", "zh-CN-Yes"} {
			out = append(out, "terminal-consent-"+shell+"/"+name)
		}
	}
	return out
}

// HostCommand is independently prescribed rather than copied from a proof.
func HostCommand() []string {
	return []string{"-test.v=test2json", "-test.run=^TestP08NativeHost$", "-test.timeout=15m"}
}

// ValidateFrozen compares each staged byte with the independently loaded complete
// release closure. Windows intentionally stages only the selected client closure.
func ValidateFrozen(p HostProof, r candidate.Record, recordHash string) error {
	osName, arch := p.Observation.OS, p.Observation.Arch
	platform := osName + "-" + arch
	ext, binary := ".sh", "share-your-terminal-"+platform
	if osName == "windows" {
		ext = ".ps1"
		binary += ".exe"
	}
	expected := map[string]string{"candidate.json": recordHash}
	for name, file := range r.Files {
		expected[name] = file.SHA256
	}
	for name, hash := range r.Run.EvidenceRefs {
		expected[name] = hash
	}
	for name, hash := range r.Run.ArtifactRefs {
		expected[name] = hash
	}
	for _, a := range r.Candidate.Artifacts {
		if a.OS == osName && a.Arch == arch {
			expected[binary] = a.BinarySHA256
			expected["share-your-terminal-"+platform+".zip"] = a.SHA256
			expected[platform+".bootstrap"+ext] = a.BootstrapSHA256
			expected[platform+".manifest.sig"] = a.ManifestSignatureSHA256
		}
	}
	required := []string{"candidate.json", binary, "share-your-terminal-" + platform + ".zip", platform + ".bootstrap" + ext, platform + ".launcher.txt", platform + ".manifest", platform + ".manifest.sig", "sbom.json", "provenance.json"}
	if osName == "windows" && len(p.FrozenBefore) != len(required) {
		return ErrInvalid
	}
	if osName == "darwin" {
		if len(p.FrozenBefore) != len(expected) {
			return ErrInvalid
		}
		for name, hash := range expected {
			if p.FrozenBefore[name] != hash {
				return ErrInvalid
			}
		}
	}
	for _, name := range required {
		if expected[name] == "" || p.FrozenBefore[name] != expected[name] {
			return ErrInvalid
		}
	}
	for name, hash := range p.FrozenBefore {
		if expected[name] == "" || hash != expected[name] || p.FrozenAfter[name] != hash {
			return ErrInvalid
		}
		mode, ok := p.ModesBefore[name]
		if !ok || mode == 0 || p.ModesAfter[name] != mode {
			return ErrInvalid
		}
	}
	return nil
}

type slotLedger struct {
	Schema int    `json:"schema_version"`
	Owner  string `json:"owner_sha256"`
	Slot   string `json:"slot_sha256"`
}

func slotIdentity(path string) (string, string, error) {
	var owner struct {
		Schema  int    `json:"schema_version"`
		Token   string `json:"owner_token"`
		Purpose string `json:"purpose"`
	}
	dir := filepath.Dir(path)
	if Decode(filepath.Join(dir, "owner-marker.json"), &owner) != nil || owner.Schema != 1 || len(owner.Token) < 32 || owner.Purpose == "" {
		return "", "", ErrInvalid
	}
	hash, e := HashFile(path)
	if e != nil {
		return "", "", e
	}
	return candidate.Digest([]byte(owner.Token)), hash, nil
}

// SealSlot writes an immutable owner-bound ledger while the producer holds the
// persistent OS lock. A crash between publication steps fails closed.
func SealSlot(path string) error {
	owner, hash, e := slotIdentity(path)
	if e != nil {
		return e
	}
	ledger := filepath.Join(filepath.Dir(path), "native-ledger-"+hash+".json")
	if _, e := os.Lstat(ledger); e == nil {
		return CheckSlot(path)
	}
	return Write(ledger, slotLedger{1, owner, hash})
}
func CheckSlot(path string) error {
	owner, hash, e := slotIdentity(path)
	if e != nil {
		return e
	}
	var ledger slotLedger
	if Decode(filepath.Join(filepath.Dir(path), "native-ledger-"+hash+".json"), &ledger) != nil || ledger.Schema != 1 || ledger.Owner != owner || ledger.Slot != hash {
		return ErrInvalid
	}
	return nil
}

// ValidateSecurity checks the raw read-only observation as well as its summary.
func ValidateSecurity(s Security, start, finish time.Time, osName string) error {
	observed, e := time.Parse(time.RFC3339Nano, s.Observed)
	probe := MacProbe
	if osName == "windows" {
		probe = WindowsProbe
	}
	if e != nil || observed.Before(start) || observed.After(finish) || s.OSVersion == "" || s.Raw == "" || len(s.Raw) > 4096 || s.ProbeSource != probe || candidate.Digest([]byte(probe)) != s.ProbeSHA256 {
		return ErrInvalid
	}
	if osName == "windows" {
		var raw Security
		if json.Unmarshal([]byte(s.Raw), &raw) != nil || raw.OSVersion != s.OSVersion || raw.Elevated != s.Elevated || raw.Realtime != s.Realtime || raw.DefenderEngine != s.DefenderEngine || raw.DefenderDefinitions != s.DefenderDefinitions || raw.SmartScreen != s.SmartScreen || raw.SmartAppControl != s.SmartAppControl || s.Realtime != "on" || !s.Elevated || s.DefenderEngine == "" || s.DefenderDefinitions == "" || s.SmartScreen != "unknown" || s.SmartAppControl != "unknown" {
			return ErrInvalid
		}
	} else {
		parts := strings.Fields(s.Raw)
		if len(parts) != 3 || parts[1] != "arm64" || parts[2] == "0" || s.Elevated || s.OSVersion != "macOS "+parts[0] || s.Realtime != "unsupported" || s.SmartScreen != "unsupported" || s.SmartAppControl != "unsupported" {
			return ErrInvalid
		}
	}
	return nil
}

// SecurityEnvelope preserves unsupported/unknown dimensions separately from
// functional native success; it cannot produce default-protection PASS.
func SecurityEnvelope(p HostProof) model.P08SecurityEnvironment {
	b, a := p.SecurityBefore, p.SecurityAfter
	privilege, result := "ordinary", "unsupported"
	if b.Elevated {
		privilege = "elevated"
	}
	if p.Observation.OS == "windows" {
		result = "pending"
	}
	before, after := b.Realtime, a.Realtime
	if before == "unsupported" {
		before = "unknown"
	}
	if after == "unsupported" {
		after = "unknown"
	}
	s := model.P08SecurityEnvironment{Machine: p.Input.Machine, OSBuild: b.OSVersion, Arch: p.Observation.Arch, Privilege: privilege, DefenderEngine: b.DefenderEngine, DefenderDefinitions: b.DefenderDefinitions, RealtimeBefore: before, RealtimeAfter: after, SmartScreen: b.SmartScreen, SmartAppControl: b.SmartAppControl, ArtifactSHA256: p.Observation.ArtifactSHA256, Result: result, Limitations: []string{"production signing and desktop policy validation pending"}}
	if p.PostRead.Status == "blocked-av" {
		s.Limitations = append(s.Limitations, "test harness quarantined by Defender; default protection acceptance pending")
	}
	return s
}

func ValidateTransport(dir string, r Receipt) error {
	for _, name := range []string{"macos.raw", "macos.raw.command.json", "windows-vmdows.raw", "windows-vmdows.stderr", "windows-vmdows-process.json", "windows-invocation.raw.command.json", "transport-probe.raw", "transport-probe.stderr", "transport-probe.process.json", "acl-before.json", "acl-after.json", "private-input-probe.raw", "private-input-probe.stderr", "private-input-probe.process.json", "windows-invocation.raw.stdin", "windows-vmdows-av.json", "remote-cleanup.json", "plan.json", "build-darwin.raw.command.json", "build-windows.raw.command.json"} {
		if r.TransportFiles[name] == "" {
			return ErrInvalid
		}
	}
	for name, hash := range r.TransportFiles {
		if filepath.Base(name) != name || strings.Contains(name, "..") {
			return ErrInvalid
		}
		raw, e := ReadPrivate(filepath.Join(dir, name), 16<<20)
		if e != nil || candidate.Digest(raw) != hash {
			return ErrInvalid
		}
	}
	var proc ProcessReceipt
	raw, e := ReadPrivate(filepath.Join(dir, "windows-vmdows-process.json"), 128<<10)
	if e != nil || model.DecodeP08Evidence(raw, &proc) != nil || proc.PID <= 0 || !proc.Complete || (proc.Exit == nil || *proc.Exit != 0) || proc.Arguments != strings.Join(HostCommand(), " ") || proc.Executable != proc.CWD+`\native.exe` {
		return ErrInvalid
	}
	started, e1 := time.Parse(time.RFC3339Nano, proc.Started)
	finished, e2 := time.Parse(time.RFC3339Nano, proc.Finished)
	birth, e3 := time.Parse(time.RFC3339Nano, proc.Birth)
	if e1 != nil || e2 != nil || e3 != nil || !finished.After(started) || birth.Before(started) || birth.After(finished) {
		return ErrInvalid
	}
	var p HostProof
	var av AVEvidence
	if Decode(filepath.Join(dir, r.Proofs["windows-vmdows"]), &p) != nil || Decode(filepath.Join(dir, "windows-vmdows-av.json"), &av) != nil {
		return ErrInvalid
	}
	local, e := HashFile(filepath.Join(dir, r.NativeBinaries["windows-vmdows"]))
	if e != nil {
		return e
	}
	input, e := HashFile(filepath.Join(dir, "windows-input.json"))
	if e != nil {
		return e
	}
	if ValidateWindowsIdentity(p, proc, av, local, input) != nil {
		return ErrInvalid
	}
	var clean struct {
		Stage    string `json:"stage"`
		Complete bool   `json:"complete"`
	}
	if Decode(filepath.Join(dir, "remote-cleanup.json"), &clean) != nil || !clean.Complete || clean.Stage != proc.CWD {
		return ErrInvalid
	}
	privateProbe, e := ReadPrivate(filepath.Join(dir, "private-input-probe.raw"), 16384)
	if e != nil || !bytes.Contains(privateProbe, []byte("--- PASS: TestP08NativeTransportInput")) || bytes.Contains(privateProbe, []byte("--- FAIL")) || bytes.Contains(privateProbe, []byte("--- SKIP")) {
		return ErrInvalid
	}
	privateErr, e := ReadPrivate(filepath.Join(dir, "private-input-probe.stderr"), 16384)
	if e != nil || len(privateErr) != 0 {
		return ErrInvalid
	}
	probe, e := ReadPrivate(filepath.Join(dir, "transport-probe.raw"), 1024)
	if e != nil || string(probe) != "TestP08NativeHost\n" {
		return ErrInvalid
	}
	stderr, e := ReadPrivate(filepath.Join(dir, "transport-probe.stderr"), 1024)
	if e != nil || len(stderr) != 0 {
		return ErrInvalid
	}
	return nil
}
