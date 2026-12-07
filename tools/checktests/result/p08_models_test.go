package result

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func p08ModelFixtures() (P08Candidate, P08Acceptance, P08SigningSidecar, P08ReleaseRun, P08ReleaseDecision, P08Support) {
	hash := strings.Repeat("a", 64)
	binding := P08Binding{"synthetic-candidate", strings.Repeat("b", 40), true, map[string]string{"go.mod": hash, "go.sum": hash, "cmd/syt/main.go": hash}, hash, hash, "wave", strings.Repeat("c", 32)}
	artifact := P08Artifact{ID: "syt-darwin-arm64", OS: "darwin", Arch: "arm64", SHA256: hash, Bytes: 1, BinarySHA256: hash, BinaryBytes: 1, BootstrapSHA256: hash, ManifestSHA256: hash, ManifestSignatureSHA256: hash, SBOMSHA256: hash, ProvenanceSHA256: hash, Publisher: "test"}
	candidate := P08Candidate{1, "0.1.0-test", "go1.26.11", "test", binding, hash, hash, []P08Artifact{artifact}, map[string]string{"linux/amd64": "sha256:" + hash}}
	start := time.Now().UTC()
	acceptance := P08Acceptance{1, binding, "TestP08NativeMatrix/macos", []string{"synthetic-syt", "--help"}, start.Format(time.RFC3339Nano), start.Add(time.Second).Format(time.RFC3339Nano), "darwin", "synthetic-os", "arm64", "local", hash, hash, hash, "pass", []string{"schema fixture only"}}
	identity := P08SigningIdentity{1, "darwin", "synthetic", "test", "synthetic-subject", "synthetic-thumbprint", "fixture-policy-v1"}
	signing := P08Signing{Platform: "darwin", Provider: "synthetic", IdentityClass: "test", PublicSubject: "synthetic-subject", CertificateID: "synthetic-thumbprint", InputSHA256: hash, FinalSHA256: hash, DigestAlgorithm: "sha256", Timestamp: "verified", TimestampEvidenceSHA256: hash, Chain: "verified", Status: "pass", Tool: "fixture-verifier-v1", Exit: 0, Started: acceptance.Started, Finished: acceptance.Finished}
	sidecar := P08SigningSidecar{1, binding, artifact.ID, signing, identity}
	run := P08ReleaseRun{1, binding.Commit, "go1.26.11", "private_candidate", map[string]string{artifact.ID: hash}, map[string]string{"build.json": hash}, "", ""}
	decision := P08ReleaseDecision{1, binding.CandidateID, "private_candidate", []string{"synthetic schema, no native or public approval"}}
	support := P08Support{"darwin", "arm64", "pass", "pending", "pending", "pending", "pending", "pending", "pending", "pending", "pending"}
	return candidate, acceptance, sidecar, run, decision, support
}

func p08Clone[T any](value T) T {
	var out T
	raw, _ := json.Marshal(value)
	if json.Unmarshal(raw, &out) != nil {
		panic("test fixture clone")
	}
	return out
}

func TestP08NativeModels(t *testing.T) {
	candidate, acceptance, sidecar, run, decision, support := p08ModelFixtures()
	hash := candidate.ManifestSHA256
	validateCandidate := func(p P08Candidate) error {
		return ValidateP08Candidate(p, candidate.Binding.Commit, candidate.Toolchain, "wave", hash, hash, candidate.Binding.BuildInputs)
	}
	validateAcceptance := func(p P08Acceptance) error {
		return ValidateP08Acceptance(p, "wave", hash, hash, hash, hash, hash, acceptance.CaseID, acceptance.Command)
	}
	validateSidecar := func(p P08SigningSidecar) error {
		return ValidateP08SigningSidecar(p, "wave", hash, hash, sidecar.ArtifactID, hash, sidecar.Identity)
	}
	t.Run("closed-envelopes", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			value    any
			validate func(any) error
		}{
			{"candidate", candidate, func(v any) error { return validateCandidate(v.(P08Candidate)) }},
			{"acceptance", acceptance, func(v any) error { return validateAcceptance(v.(P08Acceptance)) }},
			{"signing-identity", sidecar.Identity, func(v any) error { return ValidateP08SigningIdentity(v.(P08SigningIdentity)) }},
			{"signing-sidecar", sidecar, func(v any) error { return validateSidecar(v.(P08SigningSidecar)) }},
			{"release-run", run, func(v any) error {
				return ValidateP08ReleaseRun(v.(P08ReleaseRun), run.SourceCommit, run.Toolchain, false)
			}},
			{"release-decision", decision, func(v any) error {
				return ValidateP08ReleaseDecision(v.(P08ReleaseDecision), decision.CandidateID, false, false)
			}},
			{"support", support, func(v any) error { return ValidateP08Support(v.(P08Support)) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw, _ := json.Marshal(tc.value)
				out := reflect.New(reflect.TypeOf(tc.value))
				if DecodeP08Evidence(raw, out.Interface()) != nil || tc.validate(out.Elem().Interface()) != nil {
					t.Fatal("valid closed fixture rejected")
				}
				for _, kind := range []string{"missing", "unknown", "duplicate", "trailing"} {
					var fields map[string]any
					json.Unmarshal(raw, &fields)
					key := "schema_version"
					if tc.name == "support" {
						key = "terminal_profile"
					}
					bad := append([]byte(nil), raw...)
					switch kind {
					case "missing":
						delete(fields, key)
						bad, _ = json.Marshal(fields)
					case "unknown":
						fields["undeclared"] = true
						bad, _ = json.Marshal(fields)
					case "duplicate":
						keyRaw, _ := json.Marshal(key)
						valueRaw, _ := json.Marshal(fields[key])
						bad = append(bad[:len(bad)-1], append(append(append([]byte(","), keyRaw...), ':'), append(valueRaw, '}')...)...)
					case "trailing":
						bad = append(bad, []byte("{}")...)
					}
					if DecodeP08Evidence(bad, reflect.New(reflect.TypeOf(tc.value)).Interface()) == nil {
						t.Fatal("nonclosed fixture accepted", kind)
					}
				}
			})
		}
	})
	t.Run("candidate-inputs", func(t *testing.T) {
		for _, kind := range []string{"version", "toolchain", "docs", "source", "inputs", "signature", "image", "publisher"} {
			q := p08Clone(candidate)
			switch kind {
			case "version":
				q.Version = ""
			case "toolchain":
				q.Toolchain = "go1.26.8"
			case "docs":
				q.DocumentationSHA256 = "old"
			case "source":
				q.Binding.Commit = strings.Repeat("d", 40)
			case "inputs":
				q.Binding.BuildInputs["go.mod"] = strings.Repeat("d", 64)
			case "signature":
				q.Artifacts[0].ManifestSignatureSHA256 = ""
			case "image":
				q.Images["linux/amd64"] = "mutable:latest"
			case "publisher":
				q.Artifacts[0].Publisher = "production"
			}
			if validateCandidate(q) == nil {
				t.Fatal("incomplete/mismatched candidate accepted", kind)
			}
		}
	})
	t.Run("actual-invocation", func(t *testing.T) {
		for _, kind := range []string{"case", "wrong-case", "wrong-argv", "argv", "started", "finished", "artifact", "script", "manifest", "result"} {
			q := p08Clone(acceptance)
			switch kind {
			case "case":
				q.CaseID = ""
			case "wrong-case":
				q.CaseID = "TestP08DifferentCase"
			case "wrong-argv":
				q.Command = []string{"different-program", "--different"}
			case "argv":
				q.Command = nil
			case "started":
				q.Started = "fabricated"
			case "finished":
				q.Finished = q.Started
			case "artifact":
				q.ArtifactSHA256 = strings.Repeat("e", 64)
			case "script":
				q.BootstrapSHA256 = strings.Repeat("e", 64)
			case "manifest":
				q.ManifestSHA256 = strings.Repeat("e", 64)
			case "result":
				q.Result = "skipped"
			}
			if validateAcceptance(q) == nil {
				t.Fatal("invalid invocation accepted", kind)
			}
		}
	})
	t.Run("signing-policy", func(t *testing.T) {
		for _, kind := range []string{"policy", "subject", "artifact", "final", "class", "schema", "timestamp-evidence"} {
			q := p08Clone(sidecar)
			switch kind {
			case "policy":
				q.Identity.PolicyVersion = ""
			case "subject":
				q.Signing.PublicSubject = "other-signer"
			case "artifact":
				q.ArtifactID = "other-asset"
			case "final":
				q.Signing.FinalSHA256 = strings.Repeat("e", 64)
			case "class":
				q.Identity.Class = "production"
			case "schema":
				q.Identity.Schema = 2
			case "timestamp-evidence":
				q.Signing.TimestampEvidenceSHA256 = ""
			}
			if validateSidecar(q) == nil {
				t.Fatal("unbound signing identity accepted", kind)
			}
		}
	})
	t.Run("release-run", func(t *testing.T) {
		for _, kind := range []string{"stage", "source", "artifacts", "evidence", "approval", "false-ready", "failed-ready"} {
			q := p08Clone(run)
			switch kind {
			case "stage":
				q.Stage = "published-without-consent"
			case "source":
				q.SourceCommit = "dirty"
			case "artifacts":
				q.ArtifactRefs = nil
			case "evidence":
				q.EvidenceRefs["../outside"] = "not-a-hash"
			case "approval":
				q.SigningApprovalRef = "self-asserted"
			case "false-ready":
				q.Stage = "public_ready"
				q.SigningApprovalRef = hash
			case "failed-ready":
				q.Stage = "public_ready"
				q.SigningApprovalRef = hash
				q.FailureCode = "SIGNING_UNKNOWN"
			}
			if ValidateP08ReleaseRun(q, run.SourceCommit, run.Toolchain, kind == "failed-ready") == nil {
				t.Fatal("invalid/false-green release run accepted", kind)
			}
		}
	})
	t.Run("decision-does-not-authorize", func(t *testing.T) {
		q := decision
		q.Level = "public_ready"
		if ValidateP08ReleaseDecision(q, decision.CandidateID, false, false) == nil {
			t.Fatal("pending gates became ready")
		}
		q.Level = "approved_public"
		if ValidateP08ReleaseDecision(q, decision.CandidateID, true, false) == nil {
			t.Fatal("private-only authorization became public")
		}
		if ValidateP08ReleaseDecision(q, decision.CandidateID, false, true) == nil {
			t.Fatal("approval bypassed missing hard gates")
		}
		if ValidateP08ReleaseDecision(q, decision.CandidateID, true, true) != nil {
			t.Fatal("synthetic verified decision schema rejected")
		}
	})
	t.Run("support-explicit-not-inferred", func(t *testing.T) {
		for _, key := range []string{"terminal_profile", "e2e"} {
			raw, _ := json.Marshal(support)
			var fields map[string]any
			json.Unmarshal(raw, &fields)
			delete(fields, key)
			raw, _ = json.Marshal(fields)
			var decoded P08Support
			if DecodeP08Evidence(raw, &decoded) == nil {
				t.Fatal("missing explicit support field accepted", key)
			}
		}

		for _, kind := range []string{"missing-profile", "unknown-profile", "missing-e2e", "unknown-e2e", "false-green-e2e", "false-green-profile"} {
			q := support
			switch kind {
			case "missing-profile":
				q.TerminalProfile = ""
			case "unknown-profile":
				q.TerminalProfile = "assumed"
			case "missing-e2e":
				q.E2E = ""
			case "unknown-e2e":
				q.E2E = "skipped"
			case "false-green-e2e":
				q.E2E = "pass"
			case "false-green-profile":
				q.TerminalProfile = "pass"
			}
			if ValidateP08Support(q) == nil {
				t.Fatal("support inferred/false-green", kind)
			}
		}
	})
}

func TestP08ObservationBindings(t *testing.T) {
	candidate, _, _, run, decision, _ := p08ModelFixtures()
	hash := candidate.ManifestSHA256
	native := P08NativeObservation{Machine: "local", OS: "darwin", OSVersion: "synthetic-os", Arch: "arm64", Go: "go1.26.11", Shell: "synthetic-shell", ArtifactSHA256: hash, Cases: map[string]string{"exec": "pass"}, Limitations: []string{}}
	for _, kind := range []string{"artifact", "os", "arch", "go"} {
		q := native
		switch kind {
		case "artifact":
			q.ArtifactSHA256 = strings.Repeat("d", 64)
		case "os":
			q.OS = "windows"
		case "arch":
			q.Arch = "amd64"
		case "go":
			q.Go = "go1.26.8"
		}
		if ValidateP08Native(q, hash, "darwin", "arm64", "go1.26.11") == nil {
			t.Fatal("wrong native environment/asset accepted", kind)
		}
	}
	ci := P08CI{"windows", candidate.Binding.Commit, "1", "https://github.com/owner/repo/actions/runs/1", "pass", hash}
	for _, kind := range []string{"commit", "artifact"} {
		q := ci
		if kind == "commit" {
			q.Commit = strings.Repeat("d", 40)
		} else {
			q.ArtifactSHA256 = strings.Repeat("d", 64)
		}
		if ValidateP08CI(q, candidate.Binding.Commit, hash) == nil {
			t.Fatal("stale CI accepted", kind)
		}
	}
	for _, kind := range []string{"commit", "toolchain"} {
		q := run
		if kind == "commit" {
			q.SourceCommit = strings.Repeat("d", 40)
		} else {
			q.Toolchain = "go1.26.8"
		}
		if ValidateP08ReleaseRun(q, run.SourceCommit, run.Toolchain, false) == nil {
			t.Fatal("stale release run accepted", kind)
		}
	}
	decision.CandidateID = "different-candidate"
	if ValidateP08ReleaseDecision(decision, candidate.Binding.CandidateID, true, true) == nil {
		t.Fatal("readiness/approval transferred across candidates")
	}
	security := P08SecurityEnvironment{Machine: "windows-vm", OSBuild: "synthetic-os", Arch: "amd64", Privilege: "elevated", DefenderEngine: "fixture-engine", DefenderDefinitions: "fixture-definitions", RealtimeBefore: "on", RealtimeAfter: "on", SmartScreen: "known-policy", SmartAppControl: "not-applicable", ArtifactSHA256: strings.Repeat("d", 64), Result: "pass", Limitations: []string{}}
	if P08DefaultProtectionPassed(security, hash) {
		t.Fatal("default protection report transferred across assets")
	}
}
