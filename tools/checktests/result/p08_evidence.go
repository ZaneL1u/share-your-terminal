package result

import (
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

// P08Binding keeps product build inputs separate from the tested harness snapshot.
// Dirty worker snapshots are useful harness evidence but never clean candidates.
type P08Binding struct {
	CandidateID       string            `json:"candidate_id"`
	Commit            string            `json:"build_commit"`
	Clean             bool              `json:"clean_build"`
	BuildInputs       map[string]string `json:"build_inputs"`
	HarnessSHA256     string            `json:"harness_sha256"`
	EnvironmentSHA256 string            `json:"environment_sha256"`
	Wave              string            `json:"wave_id"`
	Nonce             string            `json:"nonce"`
}
type P08Artifact struct {
	ID                      string `json:"id"`
	OS                      string `json:"os"`
	Arch                    string `json:"arch"`
	SHA256                  string `json:"sha256"`
	Bytes                   int64  `json:"bytes"`
	BinarySHA256            string `json:"binary_sha256"`
	BinaryBytes             int64  `json:"binary_bytes"`
	BootstrapSHA256         string `json:"bootstrap_sha256"`
	ManifestSHA256          string `json:"manifest_sha256"`
	SBOMSHA256              string `json:"sbom_sha256"`
	ProvenanceSHA256        string `json:"provenance_sha256"`
	Publisher               string `json:"publisher"`
	ManifestSignatureSHA256 string `json:"manifest_signature_sha256"`
}
type P08NativeObservation struct {
	Machine        string            `json:"machine_alias"`
	OS             string            `json:"os"`
	OSVersion      string            `json:"os_version"`
	Arch           string            `json:"arch"`
	Go             string            `json:"go"`
	Shell          string            `json:"shell_version"`
	Elevated       bool              `json:"elevated"`
	DesktopConsole bool              `json:"desktop_console"`
	ArtifactSHA256 string            `json:"artifact_sha256"`
	Cases          map[string]string `json:"cases"`
	Limitations    []string          `json:"limitations"`
}
type P08Signing struct {
	Platform                string `json:"platform"`
	Provider                string `json:"provider"`
	IdentityClass           string `json:"identity_class"`
	PublicSubject           string `json:"public_subject"`
	CertificateID           string `json:"certificate_id"`
	InputSHA256             string `json:"input_sha256"`
	FinalSHA256             string `json:"final_sha256"`
	DigestAlgorithm         string `json:"digest_algorithm"`
	Timestamp               string `json:"timestamp_status"`
	TimestampEvidenceSHA256 string `json:"timestamp_evidence_sha256"`
	Chain                   string `json:"chain_status"`
	Status                  string `json:"status"`
	Tool                    string `json:"verification_tool_version"`
	Exit                    int    `json:"exit_status"`
	Started                 string `json:"started"`
	Finished                string `json:"finished"`
}
type P08SecurityEnvironment struct {
	Machine             string   `json:"machine_alias"`
	OSBuild             string   `json:"os_build"`
	Arch                string   `json:"arch"`
	Privilege           string   `json:"effective_privilege"`
	DefenderEngine      string   `json:"defender_engine"`
	DefenderDefinitions string   `json:"defender_definitions"`
	RealtimeBefore      string   `json:"realtime_before"`
	RealtimeAfter       string   `json:"realtime_after"`
	SmartScreen         string   `json:"smartscreen_policy"`
	SmartAppControl     string   `json:"smart_app_control_policy"`
	ArtifactSHA256      string   `json:"artifact_sha256"`
	Result              string   `json:"result"`
	Limitations         []string `json:"limitations"`
}
type P08Support struct {
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	Compilation     string `json:"compilation"`
	Exec            string `json:"native_exec"`
	PTY             string `json:"native_pty"`
	Bootstrap       string `json:"bootstrap"`
	Cleanup         string `json:"cleanup"`
	Console         string `json:"desktop_console"`
	OrdinaryUser    string `json:"ordinary_user"`
	TerminalProfile string `json:"terminal_profile"`
	E2E             string `json:"e2e"`
}
type P08CI struct {
	Job            string `json:"job"`
	Commit         string `json:"commit"`
	RunID          string `json:"run_id"`
	URL            string `json:"url"`
	Status         string `json:"status"`
	ArtifactSHA256 string `json:"artifact_sha256"`
}
type P08LongRun struct {
	Mode                   string `json:"mode"`
	Started                string `json:"started"`
	Finished               string `json:"finished"`
	MonotonicNanoseconds   int64  `json:"monotonic_nanoseconds"`
	SampleCount            int    `json:"sample_count"`
	MaxGapNanoseconds      int64  `json:"max_gap_nanoseconds"`
	Operations             uint64 `json:"operations"`
	Faults                 uint64 `json:"faults"`
	Reconnects             uint64 `json:"reconnects"`
	ReplayCount            uint64 `json:"replay_count"`
	StopRejectMilliseconds int64  `json:"stop_reject_milliseconds"`
	CleanupMilliseconds    int64  `json:"cleanup_milliseconds"`
	EventsSHA256           string `json:"events_sha256"`
}

// P08Handoff is a protected explicit handoff, never a newest-file lookup. It
// references independently hashed evidence; an envelope alone proves no behavior.
type P08Handoff struct {
	Schema        int               `json:"schema_version"`
	Stage         string            `json:"stage"`
	Binding       P08Binding        `json:"binding"`
	Artifacts     []P08Artifact     `json:"artifacts"`
	EvidenceFiles map[string]string `json:"evidence_files"`
}

func DecodeP08Evidence(raw []byte, out any) error { return DecodeP07Evidence(raw, out) }
func ValidateP08Binding(b P08Binding, wave, harness, environment string) error {
	bad := errors.New("P08 candidate/source/harness/environment binding invalid")
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(b.Commit) || !b.Clean || b.CandidateID == "" || len(b.CandidateID) > 128 || len(b.BuildInputs) < 3 || len(b.BuildInputs) > 10000 || b.Wave == "" || b.Wave != wave || !p07Hash(harness) || b.HarnessSHA256 != harness || !p07Hash(environment) || b.EnvironmentSHA256 != environment || len(b.Nonce) < 32 || len(b.Nonce) > 128 {
		return bad
	}
	for name, hash := range b.BuildInputs {
		if !p08Relative(name) || !p07Hash(hash) {
			return bad
		}
	}
	return nil
}
func p08Relative(name string) bool {
	return name != "" && !filepath.IsAbs(name) && filepath.ToSlash(filepath.Clean(name)) == name && name != ".." && !strings.HasPrefix(name, "../") && !strings.Contains(name, "\\")
}
func LoadP08Handoff(path, stage, wave, harness, environment string) (P08Handoff, error) {
	var h P08Handoff
	bad := errors.New("P08 explicit protected source-bound handoff required")
	if !p08ExternalStage(stage) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return h, bad
	}
	raw, e := p08ReadPrivateEvidence(path, 128<<10)
	if e != nil || DecodeP08Evidence(raw, &h) != nil || h.Schema != 1 || h.Stage != stage || ValidateP08Binding(h.Binding, wave, harness, environment) != nil || len(h.Artifacts) == 0 || len(h.Artifacts) > 32 || len(h.EvidenceFiles) == 0 || len(h.EvidenceFiles) > 256 {
		return h, bad
	}
	for name, hash := range h.EvidenceFiles {
		if !p08Relative(name) || !p07Hash(hash) {
			return h, bad
		}
		if !p08SafeEvidencePath(filepath.Dir(path), name) {
			return h, bad
		}
		b, e := p08ReadPrivateEvidence(filepath.Join(filepath.Dir(path), name), 16<<20)
		if e != nil || PS7Digest(b) != hash {
			return h, bad
		}
	}
	seen := map[string]bool{}
	for _, a := range h.Artifacts {
		if a.ID == "" || len(a.ID) > 128 || seen[a.ID] || !p08Platform(a.OS, a.Arch) || a.Bytes <= 0 || a.BinaryBytes <= 0 || (a.Publisher != "test" && a.Publisher != "production") {
			return h, bad
		}
		seen[a.ID] = true
		for _, v := range []string{a.SHA256, a.BinarySHA256, a.BootstrapSHA256, a.ManifestSHA256, a.SBOMSHA256, a.ProvenanceSHA256, a.ManifestSignatureSHA256} {
			if !p07Hash(v) {
				return h, bad
			}
		}
	}
	return h, nil
}

// P08LongRunRequired is the continuous real duration SC-009 requires; the user
// shortened it from 24h to 2h on 2026-11-03.
const P08LongRunRequired = p08LongRunMinutes * time.Minute

const p08LongRunMinutes = 120

// P08LongRunSamples is one sample per maximum allowed one-minute gap.
const P08LongRunSamples = p08LongRunMinutes + 1

func ValidateP08LongRun(p P08LongRun) error {
	start, e := time.Parse(time.RFC3339Nano, p.Started)
	finish, e2 := time.Parse(time.RFC3339Nano, p.Finished)
	if e != nil || e2 != nil || finish.Sub(start) <= P08LongRunRequired || p.MonotonicNanoseconds <= int64(P08LongRunRequired) || p.MonotonicNanoseconds > int64(finish.Sub(start)+time.Minute) || p.SampleCount < P08LongRunSamples || p.MaxGapNanoseconds <= 0 || p.MaxGapNanoseconds > int64(time.Minute) || p.ReplayCount != 0 || p.Faults == 0 || p.Reconnects == 0 || p.StopRejectMilliseconds < 0 || p.StopRejectMilliseconds > 1000 || p.CleanupMilliseconds < 0 || p.CleanupMilliseconds > 5000 || !p07Hash(p.EventsSHA256) || (p.Mode != "active" && p.Mode != "idle") || (p.Mode == "active" && p.Operations < P08LongRunSamples) || (p.Mode == "idle" && p.Operations != 0) {
		return errors.New("P08 actual continuous >2h evidence incomplete")
	}
	return nil
}
func P08Status(s string) bool {
	return s == "pending" || s == "pass" || s == "fail" || s == "unsupported"
}

func p08ExternalStage(stage string) bool {
	switch stage {
	case "candidate", "native", "security", "long-run", "audit", "delivery":
		return true
	}
	return false
}
func p08Platform(osName, arch string) bool {
	return (osName == "darwin" || osName == "windows" || osName == "linux") && (arch == "amd64" || arch == "arm64")
}

// P08SigningSidecar is independent of the P05 download manifest. Structural
// validation cannot replace the later runner's native signature verification.
type P08SigningSidecar struct {
	Schema     int                `json:"schema_version"`
	Binding    P08Binding         `json:"binding"`
	ArtifactID string             `json:"artifact_id"`
	Signing    P08Signing         `json:"signing"`
	Identity   P08SigningIdentity `json:"identity"`
}

func ValidateP08Signing(p P08Signing) error {
	bad := errors.New("P08 signing observation incomplete or inconsistent")
	start, e := time.Parse(time.RFC3339Nano, p.Started)
	finish, e2 := time.Parse(time.RFC3339Nano, p.Finished)
	if e != nil || e2 != nil || finish.Before(start) || (p.Platform != "windows" && p.Platform != "darwin") || p.Provider == "" || (p.IdentityClass != "test" && p.IdentityClass != "production") || p.PublicSubject == "" || p.CertificateID == "" || !p07Hash(p.InputSHA256) || !p07Hash(p.FinalSHA256) || p.DigestAlgorithm != "sha256" || p.Tool == "" || !p07Hash(p.TimestampEvidenceSHA256) {
		return bad
	}
	switch p.Status {
	case "pass":
		if p.Exit != 0 || p.Timestamp != "verified" || p.Chain != "verified" {
			return bad
		}
	case "fail", "timeout", "unknown", "rejected", "unavailable":
	default:
		return bad
	}
	return nil
}
func ValidateP08Native(p P08NativeObservation, artifact, osName, arch, toolchain string) error {
	if p.Machine == "" || p.ArtifactSHA256 != artifact || p.OS != osName || p.Arch != arch || p.Go != toolchain || !p08Platform(p.OS, p.Arch) || p.OSVersion == "" || p.Go == "" || p.Shell == "" || !p07Hash(p.ArtifactSHA256) || len(p.Cases) == 0 || len(p.Cases) > 256 || len(p.Limitations) > 64 {
		return errors.New("P08 native observation incomplete")
	}
	for name, status := range p.Cases {
		if name == "" || !P08Status(status) {
			return errors.New("P08 native case status invalid")
		}
	}
	return nil
}
func ValidateP08Support(p P08Support) error {
	if !p08Platform(p.OS, p.Arch) {
		return errors.New("P08 support platform invalid")
	}
	for _, v := range []string{p.Compilation, p.Exec, p.PTY, p.Bootstrap, p.Cleanup, p.Console, p.OrdinaryUser, p.TerminalProfile, p.E2E} {
		if !P08Status(v) {
			return errors.New("P08 support state invalid")
		}
	}

	if p.TerminalProfile == "pass" && p.PTY != "pass" {
		return errors.New("P08 terminal profile lacks native PTY proof")
	}
	if p.E2E == "pass" {
		for _, state := range []string{p.Compilation, p.Exec, p.PTY, p.Bootstrap, p.Cleanup, p.TerminalProfile} {
			if state != "pass" {
				return errors.New("P08 E2E claimed despite incomplete support")
			}
		}
	}
	return nil
}

// P08DefaultProtectionPassed distinguishes development realtime_off evidence
// from a successful final-artifact check with default protection enabled.
func ValidateP08SecurityEnvironment(p P08SecurityEnvironment) error {
	validState := func(v string) bool { return v == "on" || v == "off" || v == "unknown" }
	if p.Machine == "" || p.OSBuild == "" || (p.Arch != "amd64" && p.Arch != "arm64") || (p.Privilege != "ordinary" && p.Privilege != "elevated") || p.DefenderEngine == "" || p.DefenderDefinitions == "" || !validState(p.RealtimeBefore) || !validState(p.RealtimeAfter) || p.SmartScreen == "" || p.SmartAppControl == "" || !p07Hash(p.ArtifactSHA256) || !P08Status(p.Result) || len(p.Limitations) > 64 {
		return errors.New("P08 security environment observation incomplete")
	}
	return nil
}
func P08DefaultProtectionPassed(p P08SecurityEnvironment, artifact string) bool {
	return ValidateP08SecurityEnvironment(p) == nil && p.ArtifactSHA256 == artifact && p.RealtimeBefore == "on" && p.RealtimeAfter == "on" && p.SmartScreen != "unknown" && p.SmartScreen != "pending" && p.SmartAppControl != "unknown" && p.SmartAppControl != "pending" && p.Result == "pass"
}
func ValidateP08CI(p P08CI, commit, artifact string) error {
	bad := errors.New("P08 hosted CI observation incomplete")
	if p.Job == "" || p.Commit != commit || p.ArtifactSHA256 != artifact || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(p.Commit) || !P08Status(p.Status) || !p07Hash(p.ArtifactSHA256) {
		return bad
	}
	if (p.Status == "pending" || p.Status == "unsupported") && p.RunID == "" && p.URL == "" {
		return nil
	}
	u, e := url.Parse(p.URL)
	if p.RunID == "" || e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return bad
	}
	return nil
}

// p08ReadPrivateEvidence uses the production protected-file opener without its
// 64 KiB protected-file size limit, then applies a separate development-proof bound.
func p08ReadPrivateEvidence(path string, max int) ([]byte, error) {
	f, e := controller.OpenPrivateInput(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	before, e := f.Stat()
	if e != nil || before.Size() > int64(max) {
		return nil, errors.New("P08 evidence exceeds bound")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	after, e2 := f.Stat()
	current, e3 := os.Lstat(path)
	if e != nil || e2 != nil || e3 != nil || len(b) > max || !os.SameFile(before, after) || !os.SameFile(after, current) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || current.Mode()&os.ModeSymlink != 0 || controller.CheckDirectory(filepath.Dir(path)) != nil {
		return nil, errors.New("P08 evidence changed or unavailable")
	}
	return b, nil
}
func p08SafeEvidencePath(base, name string) bool {
	current := base
	for _, part := range strings.Split(name, "/") {
		current = filepath.Join(current, part)
		info, e := os.Lstat(current)
		if e != nil || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

func ValidateP08SigningSidecar(p P08SigningSidecar, wave, harness, environment, artifactID, finalSHA string, identity P08SigningIdentity) error {
	if p.Schema != 1 || p.ArtifactID == "" || len(p.ArtifactID) > 128 || p.ArtifactID != artifactID || !p07Hash(finalSHA) || p.Signing.FinalSHA256 != finalSHA || p.Identity != identity || p.Signing.Platform != identity.Platform || p.Signing.Provider != identity.Provider || p.Signing.IdentityClass != identity.Class || p.Signing.PublicSubject != identity.Subject || p.Signing.CertificateID != identity.CertificateID {
		return errors.New("P08 signing sidecar artifact/policy identity invalid")
	}
	return errors.Join(ValidateP08Binding(p.Binding, wave, harness, environment), ValidateP08Signing(p.Signing), ValidateP08SigningIdentity(identity))
}
