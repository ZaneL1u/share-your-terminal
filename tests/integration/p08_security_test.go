package integration

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	"github.com/ZaneL1u/share-your-terminal/tests/integration/p08security"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP08SecurityDispatch(t *testing.T) {
	root := p07Root(t)
	for _, path := range []string{"", filepath.Join(t.TempDir(), "absent.json")} {
		if _, _, e := p08security.Load(context.Background(), path, root, "absent-contract"); e == nil {
			t.Fatal("missing security handoff accepted")
		}
	}
}

// TestP08ReleaseGuards certifies only the six local security observations. It
// consumes actual command events and immutable candidate bytes, not status flags.
func TestP08ReleaseGuards(t *testing.T) {
	if os.Getenv("SYT_P08_SELECTED_STAGE") != "security" {
		t.Log("security not selected; dispatch rejection tested separately")
		return
	}
	root := p07Root(t)
	path := os.Getenv("SYT_P08_HANDOFF_SECURITY")
	p, r, e := p08security.Load(t.Context(), path, root, os.Getenv("SA_VERIFY_WAVE_ID"))
	if e != nil {
		t.Fatal(e)
	}
	t.Run("privacy", func(t *testing.T) {
		if p.PublicReady || len(p.Limitations) < 3 {
			t.Fatal("local PASS became readiness")
		}
		for _, c := range p.CIPending {
			if c.Status != "pending" || c.RunID != "" {
				t.Fatal("deferred CI became pass")
			}
		}
	})
	t.Run("docker", func(t *testing.T) {
		if r.Build.Fixture || r.Candidate.Binding.CandidateID != p.Binding.CandidateID {
			t.Fatal("Docker selected a different candidate")
		}
		if e := candidate.VerifyRecord(t.Context(), p.CandidateDirectory, r, false); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("fuzz-race", func(t *testing.T) {
		if len(p.Commands) != 5 || p.Commands[2].Exit != 0 || p.Commands[3].Exit != 0 || p.Commands[4].Exit != 0 {
			t.Fatal("actual fuzz/race/vulnerability commands incomplete")
		}
	})
	t.Run("supply-chain", func(t *testing.T) {
		if e := candidate.VerifyRecord(t.Context(), p.CandidateDirectory, r, false); e != nil {
			t.Fatal(e)
		}
		bad := r
		bad.Build = r.Build
		bad.Build.Toolchain = "go0.0.0"
		if candidate.VerifyRecord(t.Context(), p.CandidateDirectory, bad, false) == nil {
			t.Fatal("stale toolchain accepted")
		}
		bad = r
		bad.Files = map[string]candidate.FileMeasurement{}
		for n, v := range r.Files {
			bad.Files[n] = v
		}
		m := bad.Files["licenses.json"]
		m.SHA256 = strings.Repeat("0", 64)
		bad.Files["licenses.json"] = m
		if candidate.VerifyRecord(t.Context(), p.CandidateDirectory, bad, false) == nil {
			t.Fatal("tampered license/SBOM inventory accepted")
		}
		if candidate.VerifyRecord(t.Context(), p.CandidateDirectory, r, true) == nil {
			t.Fatal("private test publisher became production")
		}
	})
	t.Run("defender-off-not-default-pass", func(t *testing.T) {
		hash := r.Files["share-your-terminal-windows-amd64.exe"].SHA256
		good := model.P08SecurityEnvironment{Machine: "synthetic-guard-only", OSBuild: "Windows synthetic fixture", Arch: "amd64", Privilege: "ordinary", DefenderEngine: "fixture", DefenderDefinitions: "fixture", RealtimeBefore: "on", RealtimeAfter: "on", SmartScreen: "on", SmartAppControl: "on", ArtifactSHA256: hash, Result: "pass", Limitations: []string{}}
		if !model.P08DefaultProtectionPassed(good, hash) {
			t.Fatal("positive protection contract")
		}
		for _, field := range []string{"before", "after", "policy", "artifact", "pending"} {
			bad := good
			switch field {
			case "before":
				bad.RealtimeBefore = "off"
			case "after":
				bad.RealtimeAfter = "off"
			case "policy":
				bad.SmartScreen = "unknown"
			case "artifact":
				bad.ArtifactSHA256 = strings.Repeat("0", 64)
			case "pending":
				bad.Result = "pending"
			}
			if model.P08DefaultProtectionPassed(bad, hash) {
				t.Fatal("invalid default protection accepted", field)
			}
		}
	})
	t.Run("fork-without-signing-permission", func(t *testing.T) { p08SigningWorkflow(t, root) })
}
func p08SigningWorkflow(t *testing.T, root string) {
	t.Helper()
	b, e := os.ReadFile(filepath.Join(root, ".github/workflows/signing.yml"))
	if e != nil {
		t.Fatal(e)
	}
	s := string(b)
	for _, require := range []string{"workflow_dispatch:", "permissions:\n  contents: read", "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && github.repository == 'ZaneL1u/share-your-terminal'", "environment: release-signing", "persist-credentials: false", "required_reviewers", "protected_branches == true", "cancel-in-progress: false", "No release upload"} {
		if !strings.Contains(s, require) {
			t.Fatal("protected signing workflow guard absent")
		}
	}
	for _, reject := range []string{"pull_request_target:", "pull_request:", "contents: write", "id-token: write", "secrets: inherit", "curl |", "gh release create", "docker push"} {
		if strings.Contains(s, reject) {
			t.Fatal("fork or publication signing boundary exposed")
		}
	}
	if strings.Count(s, "if: github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && github.repository == 'ZaneL1u/share-your-terminal'") != 2 {
		t.Fatal("both authorize and signer jobs need independent trusted-origin guard")
	}
}
