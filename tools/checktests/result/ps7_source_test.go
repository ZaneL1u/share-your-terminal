package result

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func gitPS7(t *testing.T, root string, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = root
	c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_AUTHOR_NAME=Synthetic", "GIT_AUTHOR_EMAIL=synthetic@example.invalid", "GIT_COMMITTER_NAME=Synthetic", "GIT_COMMITTER_EMAIL=synthetic@example.invalid", "GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z")
	b, e := c.CombinedOutput()
	if e != nil {
		t.Fatalf("git %v: %s", args, b)
	}
	return strings.TrimSpace(string(b))
}
func gitPS7Fixture(t *testing.T) (string, PS7Proof) {
	t.Helper()
	root := t.TempDir()
	gitPS7(t, root, "init", "-q")
	gitPS7(t, root, "config", "core.filemode", "true")
	for _, p := range []string{"tests/integration/nativep02/ps7.go", "tests/integration/ps7_shell_test.go", "payload.txt"} {
		full := filepath.Join(root, p)
		if e := os.MkdirAll(filepath.Dir(full), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(full, []byte("synthetic source\n"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	gitPS7(t, root, "add", ".")
	gitPS7(t, root, "commit", "-qm", "producer")
	s, e := PS7Freeze(root)
	if e != nil {
		t.Fatal(e)
	}
	p, _ := validPS7Fixture()
	p.Commit = s.Commit
	p.Source = s
	p.SourceBeforeSHA256 = PS7SourceDigest(s)
	p.SourceAfterSHA256 = p.SourceBeforeSHA256
	for _, f := range s.Files {
		if f.Path == "tests/integration/nativep02/ps7.go" {
			p.DispatcherSourceSHA256 = f.SHA256
		}
		if f.Path == "tests/integration/ps7_shell_test.go" {
			p.ScriptSHA256 = f.SHA256
		}
	}
	return root, p
}
func TestPS7ImmutableSourceConsumption(t *testing.T) {
	for _, equivalent := range []bool{false, true} {
		t.Run(map[bool]string{false: "same-commit", true: "cross-commit"}[equivalent], func(t *testing.T) {
			root, p := gitPS7Fixture(t)
			before, _ := json.Marshal(p)
			if equivalent {
				gitPS7(t, root, "commit", "--allow-empty", "-qm", "consumer")
			}
			current, e := PS7Freeze(root)
			if e != nil {
				t.Fatal(e)
			}
			strict, e := ValidatePS7Consumption(root, p, current, false)
			if equivalent && e == nil || !equivalent && e != nil {
				t.Fatalf("strict acceptance %v", e)
			}
			if strict.Mode != "strict" || strict.ProducerCommit != p.Commit || strict.ConsumerCommit != current.Commit {
				t.Fatal("incorrect strict identities")
			}
			out, e := ValidatePS7Consumption(root, p, current, true)
			if e != nil {
				t.Fatal(e)
			}
			if out.Mode != "equivalent-source" || out.ProducerCommit != p.Commit || out.ConsumerCommit != current.Commit || out.ProducerTree != out.ConsumerTree || out.Files != 3 || out.ProducerSourceSHA256 != p.SourceBeforeSHA256 || out.ConsumerSourceSHA256 != PS7SourceDigest(current) {
				t.Fatal("incorrect equivalence evidence")
			}
			after, _ := json.Marshal(p)
			if !bytes.Equal(before, after) {
				t.Fatal("producer proof mutated")
			}
		})
	}
}
func TestPS7ImmutableSourceRejections(t *testing.T) {
	mutations := map[string]func(*testing.T, string, *PS7Proof){
		"modified": func(t *testing.T, r string, p *PS7Proof) {
			os.WriteFile(filepath.Join(r, "payload.txt"), []byte("changed"), 0600)
		},
		"deleted": func(t *testing.T, r string, p *PS7Proof) { os.Remove(filepath.Join(r, "payload.txt")) },
		"untracked": func(t *testing.T, r string, p *PS7Proof) {
			os.WriteFile(filepath.Join(r, "untracked.txt"), []byte("added"), 0600)
		},
		"added": func(t *testing.T, r string, p *PS7Proof) {
			os.WriteFile(filepath.Join(r, "added.txt"), []byte("added"), 0600)
			gitPS7(t, r, "add", "added.txt")
		},
		"committed-add": func(t *testing.T, r string, p *PS7Proof) {
			os.WriteFile(filepath.Join(r, "added.txt"), []byte("added"), 0600)
			gitPS7(t, r, "add", ".")
			gitPS7(t, r, "commit", "-qm", "added")
		},
		"committed-delete": func(t *testing.T, r string, p *PS7Proof) {
			gitPS7(t, r, "rm", "payload.txt")
			gitPS7(t, r, "commit", "-qm", "deleted")
		},
		"committed-tree-change": func(t *testing.T, r string, p *PS7Proof) {
			os.WriteFile(filepath.Join(r, "payload.txt"), []byte("changed"), 0600)
			gitPS7(t, r, "add", ".")
			gitPS7(t, r, "commit", "-qm", "different tree")
		},
		"committed-mode-change": func(t *testing.T, r string, p *PS7Proof) {
			gitPS7(t, r, "update-index", "--chmod=+x", "payload.txt")
			os.Chmod(filepath.Join(r, "payload.txt"), 0700)
			gitPS7(t, r, "commit", "-qm", "different mode")
		},
		"unknown-producer": func(t *testing.T, r string, p *PS7Proof) { p.Commit = strings.Repeat("f", 40) },
		"wrong-producer": func(t *testing.T, r string, p *PS7Proof) {
			gitPS7(t, r, "commit", "--allow-empty", "-qm", "unrelated identity")
			p.Commit = gitPS7(t, r, "rev-parse", "HEAD")
		},
		"tree-as-producer":     func(t *testing.T, r string, p *PS7Proof) { p.Commit = gitPS7(t, r, "rev-parse", "HEAD^{tree}") },
		"abbreviated-producer": func(t *testing.T, r string, p *PS7Proof) { p.Commit = p.Commit[:7] },
		"source-commit":        func(t *testing.T, r string, p *PS7Proof) { p.Source.Commit = strings.Repeat("f", 40) },
		"inventory-missing":    func(t *testing.T, r string, p *PS7Proof) { p.Source.Files = p.Source.Files[1:] },
		"inventory-order": func(t *testing.T, r string, p *PS7Proof) {
			p.Source.Files[0], p.Source.Files[1] = p.Source.Files[1], p.Source.Files[0]
		},
		"file-digest":   func(t *testing.T, r string, p *PS7Proof) { p.Source.Files[0].SHA256 = strings.Repeat("f", 64) },
		"before-digest": func(t *testing.T, r string, p *PS7Proof) { p.SourceBeforeSHA256 = strings.Repeat("f", 64) },
		"after-digest":  func(t *testing.T, r string, p *PS7Proof) { p.SourceAfterSHA256 = strings.Repeat("f", 64) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			root, p := gitPS7Fixture(t)
			mutate(t, root, &p)
			s, e := PS7Freeze(root)
			if e != nil {
				if name != "deleted" {
					t.Fatal(e)
				}
				t.Log("live freeze rejects missing tracked source")
				return
			}
			before, _ := json.Marshal(p)
			if _, e = ValidatePS7Consumption(root, p, s, true); e == nil {
				t.Fatal("invalid source accepted")
			}
			after, _ := json.Marshal(p)
			if !bytes.Equal(before, after) {
				t.Fatal("proof mutated")
			}
		})
	}
}
func TestPS7ProofEveryFieldRequired(t *testing.T) {
	p, _ := validPS7Fixture()
	b, _ := json.Marshal(p)
	var fields map[string]json.RawMessage
	json.Unmarshal(b, &fields)
	for key := range fields {
		t.Run(key, func(t *testing.T) {
			var copy map[string]json.RawMessage
			json.Unmarshal(b, &copy)
			delete(copy, key)
			raw, _ := json.Marshal(copy)
			if _, e := DecodePS7Proof(raw); e == nil {
				t.Fatal("missing field accepted")
			}
		})
	}
	for _, field := range []string{"source", "public_binaries"} {
		t.Run(field+"-nested", func(t *testing.T) {
			raw := bytes.Replace(b, []byte(`"path":"syt"`), []byte(`"missing":"syt"`), 1)
			if field == "source" {
				raw = bytes.Replace(b, []byte(`"schema_version":1,"commit"`), []byte(`"commit"`), 1)
			}
			if _, e := DecodePS7Proof(raw); e == nil {
				t.Fatal("missing nested field accepted")
			}
		})
	}
}

func TestPS7LiveModeWithoutGitFilemode(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	} // Full immutable mode rejection runs on every OS above.
	root, p := gitPS7Fixture(t)
	gitPS7(t, root, "config", "core.filemode", "false")
	if e := os.Chmod(filepath.Join(root, "payload.txt"), 0700); e != nil {
		t.Fatal(e)
	}
	if gitPS7(t, root, "status", "--porcelain") != "" {
		t.Fatal("fixture did not isolate ignored mode")
	}
	s, e := PS7Freeze(root)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = ValidatePS7Consumption(root, p, s, true); e == nil {
		t.Fatal("live execute mode accepted despite different mode")
	}
}

func TestPS7NestedSourceRejected(t *testing.T) {
	root, p := gitPS7Fixture(t)
	nested := filepath.Join(root, "tests", "integration")
	current, e := PS7Freeze(root)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = PS7Freeze(nested); e == nil {
		t.Fatal("nested source inventory accepted")
	}
	for _, allow := range []bool{false, true} {
		if _, e = ValidatePS7Consumption(nested, p, current, allow); e == nil {
			t.Fatal("nested source operand accepted")
		}
	}
	// The immutable object helper always inventories the complete tree even when
	// called from a nested directory. Its file list stays repository-relative.
	object, tree, e := ps7ObjectSource(nested, p.Commit)
	if e != nil || tree == "" || !samePS7Files(object.Files, current.Files) {
		t.Fatalf("full-tree inventory lost sibling files: %+v %v", object, e)
	}
}
