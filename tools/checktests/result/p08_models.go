package result

import (
	"errors"
	"reflect"
	"regexp"
	"time"
)

// P08Candidate is the immutable build envelope. Build inputs come from the
// accepted build commit, while Binding separately identifies the tested harness.
type P08Candidate struct {
	Schema              int               `json:"schema_version"`
	Version             string            `json:"version"`
	Toolchain           string            `json:"toolchain"`
	Publisher           string            `json:"publisher"`
	Binding             P08Binding        `json:"binding"`
	ManifestSHA256      string            `json:"manifest_sha256"`
	DocumentationSHA256 string            `json:"documentation_build_sha256"`
	Artifacts           []P08Artifact     `json:"artifacts"`
	Images              map[string]string `json:"image_digests"`
}

// P08Acceptance records an actual invocation and its precise immutable inputs.
// Result fields are observations; the consumer must still validate raw events.
type P08Acceptance struct {
	Schema          int        `json:"schema_version"`
	Binding         P08Binding `json:"binding"`
	CaseID          string     `json:"case_id"`
	Command         []string   `json:"command"`
	Started         string     `json:"started"`
	Finished        string     `json:"finished"`
	OS              string     `json:"os"`
	OSVersion       string     `json:"os_version"`
	Arch            string     `json:"arch"`
	Machine         string     `json:"machine_alias"`
	ArtifactSHA256  string     `json:"artifact_sha256"`
	BootstrapSHA256 string     `json:"bootstrap_sha256"`
	ManifestSHA256  string     `json:"manifest_sha256"`
	Result          string     `json:"result"`
	Limitations     []string   `json:"limitations"`
}

// P08SigningIdentity contains public policy only; never a certificate private key
// or provider credential. It is distinct from the download manifest publisher.
type P08SigningIdentity struct {
	Schema        int    `json:"schema_version"`
	Platform      string `json:"platform"`
	Provider      string `json:"provider"`
	Class         string `json:"test_or_production"`
	Subject       string `json:"public_subject"`
	CertificateID string `json:"public_certificate_thumbprint"`
	PolicyVersion string `json:"policy_version"`
}

type P08ReleaseRun struct {
	Schema             int               `json:"schema_version"`
	SourceCommit       string            `json:"source_commit"`
	Toolchain          string            `json:"toolchain"`
	Stage              string            `json:"stage"`
	ArtifactRefs       map[string]string `json:"artifact_refs"`
	EvidenceRefs       map[string]string `json:"evidence_refs"`
	SigningApprovalRef string            `json:"signing_approval_ref"`
	FailureCode        string            `json:"failure_code"`
}

// P08ReleaseDecision is a report, never authorization to publish. Readiness and
// public approval must be supplied from independently verified evidence/consent.
type P08ReleaseDecision struct {
	Schema      int      `json:"schema_version"`
	CandidateID string   `json:"candidate_id"`
	Level       string   `json:"level"`
	Limitations []string `json:"limitations"`
}

func ValidateP08Candidate(p P08Candidate, commit, toolchain, wave, harness, environment string, inputs map[string]string) error {
	bad := errors.New("P08 immutable candidate envelope invalid")
	if p.Schema != 1 || !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}$`).MatchString(p.Version) || !regexp.MustCompile(`^go[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(p.Toolchain) || p.Toolchain != toolchain || p.Binding.Commit != commit || !reflect.DeepEqual(p.Binding.BuildInputs, inputs) || ValidateP08Binding(p.Binding, wave, harness, environment) != nil || (p.Publisher != "test" && p.Publisher != "production") || !p07Hash(p.ManifestSHA256) || !p07Hash(p.DocumentationSHA256) || len(p.Artifacts) == 0 || len(p.Artifacts) > 32 || len(p.Images) == 0 || len(p.Images) > 8 {
		return bad
	}
	seen := map[string]bool{}
	for _, a := range p.Artifacts {
		if a.ID == "" || len(a.ID) > 128 || seen[a.ID] || !p08Platform(a.OS, a.Arch) || a.Bytes <= 0 || a.BinaryBytes <= 0 || a.Publisher != p.Publisher || a.ManifestSHA256 != p.ManifestSHA256 {
			return bad
		}
		seen[a.ID] = true
		for _, hash := range []string{a.SHA256, a.BinarySHA256, a.BootstrapSHA256, a.ManifestSHA256, a.ManifestSignatureSHA256, a.SBOMSHA256, a.ProvenanceSHA256} {
			if !p07Hash(hash) {
				return bad
			}
		}
	}
	for platform, digest := range p.Images {
		if platform != "linux/amd64" && platform != "linux/arm64" {
			return bad
		}
		if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(digest) {
			return bad
		}
	}
	return nil
}
func ValidateP08Acceptance(p P08Acceptance, wave, harness, environment, artifact, bootstrap, manifest, caseID string, command []string) error {
	bad := errors.New("P08 actual acceptance invocation envelope invalid")
	start, e := time.Parse(time.RFC3339Nano, p.Started)
	end, e2 := time.Parse(time.RFC3339Nano, p.Finished)
	if p.Schema != 1 || ValidateP08Binding(p.Binding, wave, harness, environment) != nil || p.CaseID == "" || p.CaseID != caseID || !reflect.DeepEqual(p.Command, command) || len(p.CaseID) > 256 || len(p.Command) == 0 || len(p.Command) > 128 || e != nil || e2 != nil || !end.After(start) || !p08Platform(p.OS, p.Arch) || p.OSVersion == "" || p.Machine == "" || len(p.Machine) > 128 || !p07Hash(artifact) || p.ArtifactSHA256 != artifact || !p07Hash(bootstrap) || p.BootstrapSHA256 != bootstrap || !p07Hash(manifest) || p.ManifestSHA256 != manifest || !P08Status(p.Result) || len(p.Limitations) > 64 {
		return bad
	}
	for _, arg := range p.Command {
		if arg == "" || len(arg) > 4096 {
			return bad
		}
	}
	return nil
}
func ValidateP08SigningIdentity(p P08SigningIdentity) error {
	if p.Schema != 1 || (p.Platform != "windows" && p.Platform != "darwin") || p.Provider == "" || len(p.Provider) > 128 || (p.Class != "test" && p.Class != "production") || p.Subject == "" || len(p.Subject) > 1024 || p.CertificateID == "" || len(p.CertificateID) > 256 || p.PolicyVersion == "" || len(p.PolicyVersion) > 128 {
		return errors.New("P08 public signing identity/policy invalid")
	}
	return nil
}
func ValidateP08ReleaseRun(p P08ReleaseRun, commit, toolchain string, readyVerified bool) error {
	bad := errors.New("P08 release run incomplete or falsely ready")
	if p.Schema != 1 || p.SourceCommit != commit || p.Toolchain != toolchain || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(p.SourceCommit) || !regexp.MustCompile(`^go[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(p.Toolchain) || len(p.ArtifactRefs) == 0 || len(p.ArtifactRefs) > 32 || len(p.EvidenceRefs) == 0 || len(p.EvidenceRefs) > 256 || !regexp.MustCompile(`^[A-Z0-9_]{0,64}$`).MatchString(p.FailureCode) {
		return bad
	}
	switch p.Stage {
	case "built", "signature_verified", "packaged", "manifest_verified", "native_verified", "private_candidate":
	case "public_ready":
		if !readyVerified || p.FailureCode != "" || !p07Hash(p.SigningApprovalRef) {
			return bad
		}
	default:
		return bad
	}
	if p.SigningApprovalRef != "" && !p07Hash(p.SigningApprovalRef) {
		return bad
	}
	for _, refs := range []map[string]string{p.ArtifactRefs, p.EvidenceRefs} {
		for name, hash := range refs {
			if !p08Relative(name) || !p07Hash(hash) {
				return bad
			}
		}
	}
	return nil
}
func ValidateP08ReleaseDecision(p P08ReleaseDecision, candidateID string, readyVerified, publicApproved bool) error {
	if p.Schema != 1 || p.CandidateID == "" || p.CandidateID != candidateID || len(p.CandidateID) > 128 || len(p.Limitations) > 64 {
		return errors.New("P08 release decision envelope invalid")
	}
	switch p.Level {
	case "private_candidate":
		return nil
	case "public_ready":
		if readyVerified {
			return nil
		}
	case "approved_public":
		if readyVerified && publicApproved {
			return nil
		}
	}
	return errors.New("P08 readiness/public approval unverified; report cannot authorize publication")
}
