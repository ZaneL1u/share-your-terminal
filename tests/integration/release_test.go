package integration

import (
	"bytes"
	"context"
	"debug/pe"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

func TestP08CandidateDispatch(t *testing.T) {
	root, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = candidate.LoadSelectedHandoff(context.Background(), "", root, "missing-input-contract"); e == nil {
		t.Fatal("selected candidate accepted absent explicit handoff")
	}
	if _, _, _, e = candidate.LoadSelectedHandoff(context.Background(), filepath.Join(t.TempDir(), "missing.json"), root, "missing-input-contract"); e == nil {
		t.Fatal("missing explicit handoff accepted")
	}
}

// TestP08CandidateIntegrity consumes only a host-selected protected handoff. Its
// fake-system negative cases are deliberately separate from actual OS/native
// verification; fixture mode never claims final product or production readiness.
func TestP08CandidateIntegrity(t *testing.T) {
	if os.Getenv("SYT_P08_SELECTED_STAGE") != "candidate" {
		t.Log("candidate acceptance not selected; default dispatch contracts run separately")
		return
	}
	root, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	r, dir, mode, e := candidate.LoadSelectedHandoff(ctx, os.Getenv("SYT_P08_HANDOFF_CANDIDATE"), root, os.Getenv("SA_VERIFY_WAVE_ID"))
	if e != nil {
		t.Fatal(e)
	}
	t.Log("explicit selection mode", mode, "candidate", r.Candidate.Binding.CandidateID, "build commit", r.Build.Source.Commit)
	binding := r.Candidate.Binding
	// Use actual PE bytes from this selected candidate as fake-system input. No
	// byte of the frozen candidate is edited by any adversarial test.
	finalPEName := ""
	for _, a := range r.Artifacts {
		if a.ID == "windows-amd64" {
			finalPEName = a.Binary
		}
	}
	if finalPEName == "" {
		t.Fatal("selected final Windows artifact absent")
	}
	peBytes, e := candidate.ReadFile(filepath.Join(dir, finalPEName), 1<<30)
	if e != nil {
		t.Fatal(e)
	}
	fixtureKey := []byte("owned isolated fake-system key; never product trust")
	good := candidate.FixtureProof(binding, "windows-amd64", "windows", peBytes, fixtureKey)
	if e = candidate.ValidateFixtureProof(good, binding, "windows-amd64", peBytes, fixtureKey); e != nil {
		t.Fatal("positive fake-system signing verification failed", e)
	}
	t.Run("manifest-assets", func(t *testing.T) {
		if e := candidate.VerifyRecord(ctx, dir, r, false); e != nil {
			t.Fatal(e)
		}
		if len(r.Candidate.Artifacts) != 6 || len(r.Candidate.Images) != 2 || len(r.Build.BinaryFiles) != 8 {
			t.Fatal("required target inventory incomplete")
		}
		matrix := map[string]bool{}
		for _, a := range r.Candidate.Artifacts {
			matrix[a.OS+"/"+a.Arch] = true
			if a.Bytes <= 0 || a.BinaryBytes <= 0 {
				t.Fatal("unmeasured artifact")
			}
		}
		for _, osName := range []string{"darwin", "windows", "linux"} {
			for _, arch := range []string{"amd64", "arm64"} {
				if !matrix[osName+"/"+arch] {
					t.Fatal("missing target")
				}
			}
		}
		for _, name := range []string{"documentation.tar.gz", "sbom.json", "licenses.json", "provenance.json", "syt-server-linux-amd64.oci.tar", "syt-server-linux-arm64.oci.tar"} {
			if r.Files[name].Bytes <= 0 {
				t.Fatal("missing actual measured release output", name)
			}
		}
	})
	t.Run("build-inputs", func(t *testing.T) {
		source, e := candidate.Reconstruct(ctx, r.Build.SourceDir, binding.Commit)
		if e != nil {
			t.Fatal(e)
		}
		for name, hash := range source.Inputs {
			if binding.BuildInputs[name] != hash {
				t.Fatal("actual accepted Git object not in build inputs")
			}
		}
		bad := r
		bad.Candidate.Binding = binding
		bad.Candidate.Binding.BuildInputs = map[string]string{}
		for k, v := range binding.BuildInputs {
			bad.Candidate.Binding.BuildInputs[k] = v
		}
		delete(bad.Candidate.Binding.BuildInputs, "go.mod")
		if candidate.VerifyRecord(ctx, dir, bad, false) == nil {
			t.Fatal("incomplete build closure accepted")
		}
	})
	t.Run("wrong-signer", func(t *testing.T) {
		wrong := good
		wrong.Sidecar.Identity.Subject = "unrelated signer"
		if candidate.ValidateFixtureProof(wrong, binding, "windows-amd64", peBytes, fixtureKey) == nil {
			t.Fatal("wrong signer accepted")
		}
		if candidate.ValidateFixtureProof(good, binding, "windows-amd64", peBytes, []byte("different fake-system authentication key")) == nil {
			t.Fatal("forged fake-system authenticator accepted")
		}
	})
	t.Run("tampered-pe", func(t *testing.T) {
		parsed, e := pe.NewFile(bytes.NewReader(peBytes))
		if e != nil {
			t.Fatal(e)
		}
		defer parsed.Close()
		if parsed.Section(".rsrc") == nil {
			t.Fatal("actual Windows version resource absent")
		}
		tampered := append([]byte(nil), peBytes...)
		tampered[0] = 'X'
		if candidate.ValidateFixtureProof(good, binding, "windows-amd64", tampered, fixtureKey) == nil {
			t.Fatal("tampered PE accepted")
		}
	})
	t.Run("missing-timestamp", func(t *testing.T) {
		missing := good
		missing.Sidecar.Signing.Timestamp = "unknown"
		if candidate.ValidateFixtureProof(missing, binding, "windows-amd64", peBytes, fixtureKey) == nil {
			t.Fatal("missing timestamp accepted")
		}
	})
	t.Run("post-sign-mutation", func(t *testing.T) {
		mutated := append([]byte(nil), peBytes...)
		mutated[len(mutated)-1] ^= 1
		if candidate.ValidateFixtureProof(good, binding, "windows-amd64", mutated, fixtureKey) == nil {
			t.Fatal("post-sign mutation accepted")
		}
	})
	t.Run("unsigned-production", func(t *testing.T) {
		unsigned := r
		unsigned.Artifacts = append([]candidate.ArtifactRecord(nil), r.Artifacts...)
		for i := range unsigned.Artifacts {
			unsigned.Artifacts[i].SigningProof = ""
		}
		if candidate.VerifyRecord(ctx, dir, unsigned, true) == nil {
			t.Fatal("unsigned production candidate accepted")
		}
	})
	t.Run("test-identity-production", func(t *testing.T) {
		if candidate.ValidateProof(good, binding, "windows-amd64", peBytes, good.Sidecar.Identity, true) == nil {
			t.Fatal("isolated test identity became production")
		}
		if r.Build.Fixture {
			if candidate.VerifyRecord(ctx, dir, r, true) == nil {
				t.Fatal("fixture became production")
			}
		}
	})
	t.Run("unknown-sign-request", func(t *testing.T) {
		owned := t.TempDir()
		ledger := filepath.Join(owned, "request.json")
		id := "synthetic-request-00000001"
		hash := candidate.Digest(peBytes)
		if e := candidate.BeginRequest(ledger, id, hash); e != nil {
			t.Fatal(e)
		}
		if candidate.BeginRequest(ledger, id, hash) == nil {
			t.Fatal("unknown remote operation blindly resubmitted")
		}
		query := &candidateQueryRecorder{}
		result, e := candidate.QueryRequest(ctx, ledger, "/isolated/provider", query)
		if e != nil || string(result) != "unknown" || query.calls != 1 || strings.Join(query.args, " ") != "query --request-id "+id+" --input-sha256 "+hash {
			t.Fatal("unknown request did not use exact query-by-id", e)
		}
	})
	t.Run("stale-final-digest", func(t *testing.T) {
		stale := r
		stale.Files = map[string]candidate.FileMeasurement{}
		for k, v := range r.Files {
			stale.Files[k] = v
		}
		m := stale.Files[finalPEName]
		m.SHA256 = strings.Repeat("0", 64)
		stale.Files[finalPEName] = m
		if candidate.VerifyRecord(ctx, dir, stale, false) == nil {
			t.Fatal("stale final file measurement accepted")
		}
	})
}

type candidateQueryRecorder struct {
	calls int
	args  []string
}

func (q *candidateQueryRecorder) Run(_ context.Context, _ string, args, _ []string) ([]byte, error) {
	q.calls++
	q.args = append([]string(nil), args...)
	return []byte("unknown"), nil
}

// Compile-time dependency guards keep this stage on accepted public evidence
// models instead of a second, divergent candidate schema.
var _ model.P08Candidate
