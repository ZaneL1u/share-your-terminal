package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

func ps7TestGit(t *testing.T, root string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_AUTHOR_NAME=Synthetic", "GIT_AUTHOR_EMAIL=synthetic@example.invalid", "GIT_COMMITTER_NAME=Synthetic", "GIT_COMMITTER_EMAIL=synthetic@example.invalid", "GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z")
	b, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("git: %s", b)
	}
	return strings.TrimSpace(string(b))
}
func ps7TestRepository(t *testing.T) (string, string, checkresult.PS7Proof) {
	t.Helper()
	r := t.TempDir()
	ps7TestGit(t, r, "init", "-q")
	files := map[string]string{"go.mod": "module synthetic.invalid/ps7\n\ngo 1.26.10\n", "cmd/syt/main.go": "package main\nfunc main() {}\n", "cmd/syt-server/main.go": "package main\nfunc main() {}\n", "tests/integration/ps7_shell_test.go": "synthetic script", "tests/integration/nativep02/ps7.go": "synthetic dispatcher"}
	for p, b := range files {
		full := filepath.Join(r, p)
		if e := os.MkdirAll(filepath.Dir(full), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(full, []byte(b), 0600); e != nil {
			t.Fatal(e)
		}
	}
	ps7TestGit(t, r, "add", ".")
	ps7TestGit(t, r, "commit", "-qm", "producer")
	source, e := checkresult.PS7Freeze(r)
	if e != nil {
		t.Fatal(e)
	}
	h := strings.Repeat("a", 64)
	inv, _ := json.Marshal(checkresult.PS7TestArguments())
	p := checkresult.PS7Proof{SchemaVersion: 1, Phase: "P03-PS7", OS: "windows", Arch: "amd64", OSVersion: "synthetic", Go: "go version go1.26.10 windows/amd64", Commit: source.Commit, Source: source, SourceBeforeSHA256: checkresult.PS7SourceDigest(source), SourceAfterSHA256: checkresult.PS7SourceDigest(source), InvocationSHA256: checkresult.PS7Digest(inv), EnvironmentSHA256: h, DispatcherSHA256: h, ParentVersion: "7.6.6", ChildVersions: []string{"5.1.26100.1", "5.1.26100.1"}, Privilege: "non-elevated", Cleanup: true, Applicable: true, Passed: true, Cases: map[string][]string{checkresult.PS7Package: checkresult.PS7RequiredCases()}}
	for _, f := range source.Files {
		if f.Path == "tests/integration/ps7_shell_test.go" {
			p.ScriptSHA256 = f.SHA256
		}
		if f.Path == "tests/integration/nativep02/ps7.go" {
			p.DispatcherSourceSHA256 = f.SHA256
		}
	}
	p.PublicBinaries, e = ps7ExpectedBinaries(r)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "synthetic-proof.json")
	raw, _ := json.Marshal(p)
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	return r, path, p
}
func TestPS7ConsumerExactBuildBoundary(t *testing.T) {
	r, path, p := ps7TestRepository(t)
	raw, _ := os.ReadFile(path)
	out, e := consumePS7Evidence(r, path, false, ps7ExpectedBinaries)
	if e != nil || out.ProducerCommit != p.Commit || out.ConsumerCommit != p.Commit || out.Mode != "strict" {
		t.Fatalf("strict actual build: %+v %v", out, e)
	}
	ps7TestGit(t, r, "commit", "--allow-empty", "-qm", "consumer")
	if _, e = consumePS7Evidence(r, path, false, ps7ExpectedBinaries); e == nil {
		t.Fatal("strict cross-commit accepted")
	}
	out, e = consumePS7Evidence(r, path, true, ps7ExpectedBinaries)
	if e != nil || out.ProducerCommit != p.Commit || out.ConsumerCommit == p.Commit || out.Mode != "equivalent-source" {
		t.Fatalf("equivalent actual build: %+v %v", out, e)
	}
	for _, name := range []string{"binary-mismatch", "tracked-mutation", "untracked-mutation", "proof-mutation"} {
		t.Run(name, func(t *testing.T) {
			builder := func(root string) ([]checkresult.PS7File, error) {
				b := append([]checkresult.PS7File(nil), p.PublicBinaries...)
				switch name {
				case "binary-mismatch":
					b[1].SHA256 = strings.Repeat("f", 64)
				case "tracked-mutation":
					os.WriteFile(filepath.Join(root, "cmd/syt/main.go"), []byte("changed"), 0600)
				case "untracked-mutation":
					os.WriteFile(filepath.Join(root, "extra.txt"), []byte("changed"), 0600)
				case "proof-mutation":
					os.WriteFile(path, append(raw, ' '), 0600)
				}
				return b, nil
			}
			if _, e := consumePS7Evidence(r, path, true, builder); e == nil {
				t.Fatal("mutation accepted")
			}
			ps7TestGit(t, r, "restore", ".")
			os.Remove(filepath.Join(r, "extra.txt"))
			os.WriteFile(path, raw, 0600)
		})
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(raw, after) {
		t.Fatal("original proof bytes changed")
	}
}
func TestPS7PublicCLIEquivalentFlag(t *testing.T) {
	r, path, p := ps7TestRepository(t)
	raw, _ := os.ReadFile(path)
	tool := filepath.Join(t.TempDir(), "checktests")
	if os.PathSeparator == '\\' {
		tool += ".exe"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-o", tool, ".")
	if b, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build CLI: %s", b)
	}
	ps7TestGit(t, r, "commit", "--allow-empty", "-qm", "consumer")
	consumer := ps7TestGit(t, r, "rev-parse", "HEAD")
	for _, allow := range []bool{false, true} {
		args := []string{"-phase", "P03-PS7", "-source", r, "-evidence-file", path, "-json"}
		if allow {
			args = append(args, "-allow-equivalent-source")
		}
		cmd := exec.CommandContext(ctx, tool, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		e := cmd.Run()
		if allow && e != nil || !allow && e == nil {
			t.Fatalf("CLI acceptance allow=%v: %v %s", allow, e, stderr.String())
		}
		var report struct {
			Passed      bool                       `json:"passed"`
			Consumption checkresult.PS7Consumption `json:"consumption"`
		}
		if e = json.Unmarshal(stdout.Bytes(), &report); e != nil {
			t.Fatal(e)
		}
		if report.Passed != allow || report.Consumption.ProducerCommit != p.Commit || report.Consumption.ConsumerCommit != consumer {
			t.Fatalf("false CLI report: %s", stdout.String())
		}
	}
	nested := exec.CommandContext(ctx, tool, "-phase", "P03-PS7", "-source", filepath.Join(r, "cmd", "syt"), "-evidence-file", path, "-allow-equivalent-source", "-json")
	if e := nested.Run(); e == nil {
		t.Fatal("public CLI accepted nested source")
	}
	cmd := exec.CommandContext(ctx, tool, "-phase", "P01", "-allow-equivalent-source")
	if e := cmd.Run(); e == nil {
		t.Fatal("flag outside proof mode accepted")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(raw, after) {
		t.Fatal("CLI modified producer proof")
	}
}

func TestPS7ExplicitSourceDirectory(t *testing.T) {
	root, path, proof := ps7TestRepository(t)
	previous, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	defer os.Chdir(previous)
	outside, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if os.Chdir(outside) != nil {
		t.Fatal("external caller")
	}
	builder := func(source string) ([]checkresult.PS7File, error) {
		cwd, e := os.Getwd()
		current, currentErr := os.Stat(cwd)
		expected, sourceErr := os.Stat(source)
		// Windows preserves path spelling independently of directory identity.
		// Stat both live directories and compare the native IDs, not drive/case text.
		if e != nil || currentErr != nil || sourceErr != nil || !os.SameFile(current, expected) {
			t.Fatal("consumer did not bind explicit source")
		}
		return proof.PublicBinaries, nil
	}
	if _, e := consumePS7Evidence(root, path, false, builder); e != nil {
		t.Fatal("external consumer", e)
	}
	cwd, e := os.Getwd()
	actual, actualErr := os.Stat(cwd)
	expected, expectedErr := os.Stat(outside)
	if e != nil || actualErr != nil || expectedErr != nil || !os.SameFile(actual, expected) {
		t.Fatal("consumer changed caller cwd")
	}
	if _, e := consumePS7Evidence(filepath.Join(outside, "missing"), path, false, builder); e == nil {
		t.Fatal("missing source accepted")
	}
	cwd, e = os.Getwd()
	actual, actualErr = os.Stat(cwd)
	if e != nil || actualErr != nil || !os.SameFile(actual, expected) {
		t.Fatal("failed consumer changed caller cwd")
	}
	// Prove that native identity comparison still rejects a different directory
	// and missing paths, rather than merely accepting every canonical spelling.
	other, e := os.Stat(root)
	if e != nil || os.SameFile(actual, other) {
		t.Fatal("distinct source and caller directory identities")
	}
	if _, e = os.Stat(filepath.Join(outside, "missing")); e == nil {
		t.Fatal("missing directory fixture unexpectedly exists")
	}
}
