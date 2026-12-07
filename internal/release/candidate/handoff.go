package candidate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

// PreparationContext is a protected coordinator-owned explicit selection. A
// fixture is only developer candidate-stage verification, never final delivery.
type PreparationContext struct {
	OwnerToken              string `json:"owner_token"`
	ExpectedPriorSlotSHA256 string `json:"expected_prior_slot_sha256"`
	Schema                  int    `json:"schema_version"`
	Mode                    string `json:"mode"`
	CandidateDirectory      string `json:"candidate_directory"`
	ExpectedBuildCommit     string `json:"expected_build_commit"`
	HandoffPath             string `json:"handoff_path"`
}
type selectedCandidate struct {
	Schema       int    `json:"schema_version"`
	Mode         string `json:"mode"`
	Directory    string `json:"directory"`
	RecordSHA256 string `json:"record_sha256"`
}

// HarnessDigest reproduces the accepted harness's independently sorted source
// snapshot, including nonignored new source and actual executable modes.
func HarnessDigest(ctx context.Context, root string) (string, error) {
	raw, e := command(ctx, root, ToolEnvironment(), "git", "ls-files", "-c", "-o", "--exclude-standard", "-z")
	if e != nil {
		return "", e
	}
	paths := map[string]bool{}
	for _, p := range strings.Split(string(raw), "\x00") {
		if p != "" && !strings.HasPrefix(p, ".git/") {
			paths[p] = true
		}
	}
	type entry struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Mode   uint32 `json:"mode"`
	}
	files := []entry{}
	for _, path := range keys(paths) {
		if !safeRelative(path) || strings.Contains(path, "..") {
			return "", rejected
		}
		b, e := ReadFile(filepath.Join(root, path), 16<<20)
		if e != nil {
			return "", e
		}
		i, e := os.Lstat(filepath.Join(root, path))
		if e != nil {
			return "", e
		}
		files = append(files, entry{path, Digest(b), uint32(i.Mode().Perm())})
	}
	raw, e = json.Marshal(files)
	return Digest(raw), e
}

// EnvironmentDigest matches the accepted explicit-input contract exactly.
func EnvironmentDigest() string {
	raw, _ := json.Marshal(struct{ OS, Arch, Go string }{runtime.GOOS, runtime.GOARCH, runtime.Version()})
	return Digest(raw)
}

// PrepareHandoff is an idempotent SDK verification_prepare hook. Each call owns
// a fresh child of SA_VERIFY_OUTPUT_DIR. It never changes the parent permissions,
// rebuilds a real candidate, mutates frozen assets or relabels their build source.
// The explicit handoff slot is the only replaceable file; its evidence points to
// this exact wave's immutable child and is replaced atomically, never discovered.
func PrepareHandoff(ctx context.Context, contextPath, cwd, output, wave string) (string, error) {
	if !filepath.IsAbs(contextPath) || !filepath.IsAbs(output) || wave == "" {
		return "", rejected
	}
	raw, e := ReadPrivateEvidence(contextPath, 128<<10)
	if e != nil {
		return "", e
	}
	var cfg PreparationContext
	if model.DecodeP08Evidence(raw, &cfg) != nil || cfg.Schema != 1 || !filepath.IsAbs(cfg.HandoffPath) || controller.CheckDirectory(filepath.Dir(cfg.HandoffPath)) != nil {
		return "", rejected
	}
	if filepath.Clean(cfg.HandoffPath) != cfg.HandoffPath || filepath.Base(cfg.HandoffPath) == "candidate.json" || filepath.Base(cfg.HandoffPath) == "build-record.json" {
		return "", rejected
	}
	if cfg.Mode == "accepted-product" {
		if !filepath.IsAbs(cfg.CandidateDirectory) || filepath.Clean(cfg.CandidateDirectory) != cfg.CandidateDirectory || len(cfg.ExpectedBuildCommit) != 40 || cfg.HandoffPath == cfg.CandidateDirectory || strings.HasPrefix(cfg.HandoffPath, cfg.CandidateDirectory+string(filepath.Separator)) {
			return "", rejected
		}
	}
	if cfg.Mode != "isolated-fixture" && cfg.Mode != "accepted-product" {
		return "", errors.New("explicit fixture or accepted-product context required")
	}
	unlock, e := lockSlot(cfg)
	if e != nil {
		return "", e
	}
	defer unlock()
	harness, e := HarnessDigest(ctx, cwd)
	if e != nil {
		return "", e
	}
	environment := EnvironmentDigest()
	if raw, e := ReadFile(cfg.HandoffPath, 128<<10); e == nil {
		var old model.P08Handoff
		if model.DecodeP08Evidence(raw, &old) == nil && old.Binding.Wave == wave && old.Binding.HarnessSHA256 == harness && old.Binding.EnvironmentSHA256 == environment {
			r, dir, mode, e := LoadSelectedHandoff(ctx, cfg.HandoffPath, cwd, wave)
			if e == nil && selectedMatches(cfg, dir, mode) && (cfg.Mode != "accepted-product" || r.Build.Source.Commit == cfg.ExpectedBuildCommit) {
				return cfg.HandoffPath, nil
			}
		}
	}
	owned, e := privateTemp(output, "p08-candidate-")
	if e != nil {
		return "", e
	}
	if e = controller.CheckDirectory(owned); e != nil {
		return "", e
	}
	directory := cfg.CandidateDirectory
	if cfg.Mode == "isolated-fixture" {
		if cfg.CandidateDirectory != "" || cfg.ExpectedBuildCommit != "" {
			return "", rejected
		}
		directory, e = CreateFixture(ctx, cwd, owned, wave, harness, environment)
		if e != nil {
			return "", e
		}
	}
	r, e := Load(ctx, directory, false)
	if e != nil {
		return "", e
	}
	if cfg.Mode == "accepted-product" && (r.Build.Fixture || r.Build.Source.Commit != cfg.ExpectedBuildCommit) {
		return "", rejected
	}
	if cfg.Mode == "isolated-fixture" && !r.Build.Fixture {
		return "", rejected
	}
	// The candidate binding is never edited. A later harness can only consume
	// byte-identical build inputs under an explicit, independently recorded review.
	// Current contract requires matching harness/wave; a new final native handoff
	// must be produced by that stage owner, rather than relabeling this candidate.
	bind := r.Candidate.Binding
	bind.HarnessSHA256 = harness
	bind.EnvironmentSHA256 = environment

	bind.Wave = wave
	bind.Nonce = randomID()
	selected := selectedCandidate{1, cfg.Mode, directory, ""}
	recordRaw, e := ReadFile(filepath.Join(directory, "candidate.json"), 2<<20)
	if e != nil {
		return "", e
	}
	selected.RecordSHA256 = Digest(recordRaw)
	proofDir, e := privateTemp(filepath.Dir(cfg.HandoffPath), "p08-handoff-")
	if e != nil {
		return "", e
	}
	proofName := filepath.Base(proofDir) + "/selected.json"
	proofBytes, _ := encode(selected)
	if e = writeNew(filepath.Join(proofDir, "selected.json"), proofBytes); e != nil {
		return "", e
	}

	h := model.P08Handoff{Schema: 1, Stage: "candidate", Binding: bind, Artifacts: r.Candidate.Artifacts, EvidenceFiles: map[string]string{proofName: Digest(proofBytes)}}
	hbytes, e := encode(h)
	if e != nil || len(hbytes) > 128<<10 {
		return "", rejected
	}
	if e = writeNew(filepath.Join(filepath.Dir(cfg.HandoffPath), "handoff-"+filepath.Base(proofDir)+".json"), hbytes); e != nil {
		return "", e
	}
	if e = replaceSlot(cfg, hbytes); e != nil {
		return "", e
	}

	if _, e = model.LoadP08Handoff(cfg.HandoffPath, "candidate", wave, harness, environment); e != nil {
		return "", e
	}
	return cfg.HandoffPath, nil
}

// LoadSelectedHandoff checks real bytes in the explicit coordinator selection,
// then compares source, harness, wave, artifact and complete build-input identity.
func LoadSelectedHandoff(ctx context.Context, path, cwd, wave string) (Record, string, string, error) {
	var zero Record
	harness, e := HarnessDigest(ctx, cwd)
	if e != nil {
		return zero, "", "", e
	}
	h, e := model.LoadP08Handoff(path, "candidate", wave, harness, EnvironmentDigest())
	if e != nil {
		return zero, "", "", e
	}
	if len(h.EvidenceFiles) != 1 {
		return zero, "", "", rejected
	}
	var selected selectedCandidate
	for name := range h.EvidenceFiles {
		raw, e := ReadFile(filepath.Join(filepath.Dir(path), name), 128<<10)
		if e != nil || model.DecodeP08Evidence(raw, &selected) != nil {
			return zero, "", "", rejected
		}
	}
	if selected.Schema != 1 || !filepath.IsAbs(selected.Directory) || (selected.Mode != "isolated-fixture" && selected.Mode != "accepted-product") {
		return zero, "", "", rejected
	}
	raw, e := ReadFile(filepath.Join(selected.Directory, "candidate.json"), 2<<20)
	if e != nil || Digest(raw) != selected.RecordSHA256 {
		return zero, "", "", rejected
	}
	r, e := Load(ctx, selected.Directory, false)
	if e != nil {
		return zero, "", "", e
	}
	b := r.Candidate.Binding
	if (selected.Mode == "isolated-fixture") != r.Build.Fixture || b.Commit != h.Binding.Commit || b.CandidateID != h.Binding.CandidateID || !mapsEqual(b.BuildInputs, h.Binding.BuildInputs) || !artifactsEqual(r.Candidate.Artifacts, h.Artifacts) {
		return zero, "", "", rejected
	}
	return r, selected.Directory, selected.Mode, nil
}
func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
func artifactsEqual(a, b []model.P08Artifact) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// CreateFixture compiles only a tiny, explicitly marked, clean synthetic Git
// repository. Synthetic keys stay in memory. No product checkout is committed,
// changed or mislabeled, and production Freeze/Load reject this fixture.
func CreateFixture(ctx context.Context, templatesRoot, parent, wave, harness, environment string) (string, error) {
	source := filepath.Join(parent, "synthetic-source")
	if e := controller.PrivateDirectory(source); e != nil {
		return "", e
	}
	for _, dir := range []string{"cmd/syt", "cmd/syt-server", "scripts/bootstrap", "docs/testing"} {
		if e := os.MkdirAll(filepath.Join(source, dir), 0700); e != nil {
			return "", e
		}
	}
	files := map[string][]byte{"go.mod": []byte("module fixture.example/syt\n\ngo 1.26.11\n"), "LICENSE": []byte("MIT License\nCopyright synthetic fixture authors\n"), "SYNTHETIC-RELEASE-FIXTURE": []byte("isolated synthetic release fixture; never production\n"), "cmd/syt/main.go": []byte("package main\nimport \"fmt\"\nfunc main(){fmt.Println(\"isolated synthetic release fixture\")}\n"), "cmd/syt-server/main.go": []byte("package main\nfunc main(){}\n")}
	files["docs/testing/fixture-report.md"] = []byte("Original fixture evidence report.\n")
	files["docs/guide.md"] = []byte("Original fixture user guide.\n")
	for _, name := range []string{"bootstrap.sh", "bootstrap.ps1"} {
		b, e := ReadFile(filepath.Join(templatesRoot, "scripts/bootstrap", name), 65536)
		if e != nil {
			return "", e
		}
		files["scripts/bootstrap/"+name] = b
	}
	for name, b := range files {
		if e := writeNew(filepath.Join(source, name), b); e != nil {
			return "", e
		}
	}
	env := append(ToolEnvironment(), "GIT_AUTHOR_NAME=Synthetic Fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid", "GIT_COMMITTER_NAME=Synthetic Fixture", "GIT_COMMITTER_EMAIL=fixture@example.invalid", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	for _, args := range [][]string{{"init", "--quiet"}, {"add", "--all"}, {"-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "isolated synthetic fixture"}} {
		if _, e := command(ctx, source, env, "git", args...); e != nil {
			return "", e
		}
	}
	commitRaw, e := command(ctx, source, env, "git", "rev-parse", "HEAD")
	if e != nil {
		return "", e
	}
	commit := strings.TrimSpace(string(commitRaw))
	docs := filepath.Join(parent, "synthetic-docs")
	if e = controller.PrivateDirectory(docs); e != nil {
		return "", e
	}
	if e = writeNew(filepath.Join(docs, "index.html"), []byte("<!doctype html><title>Isolated synthetic fixture</title>")); e != nil {
		return "", e
	}
	roots, e := fixtureCA()
	if e != nil {
		return "", e
	}
	ca := filepath.Join(parent, "synthetic-ca.pem")
	if e = writeNew(ca, roots); e != nil {
		return "", e
	}
	directory := filepath.Join(parent, "candidate")
	if _, e = Prepare(ctx, BuildConfig{Wave: wave, Harness: harness, Environment: environment, SourceDir: source, Commit: commit, Version: "0.0.0-fixture", Output: directory, DocumentationDir: docs, CARoots: ca, Fixture: true}); e != nil {
		return "", e
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		return "", e
	}
	policy := release.PublisherPolicy{Publisher: "test-isolated-fixture", Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	if _, e = Freeze(ctx, FreezeConfig{Directory: directory, Policy: policy, PrivateKey: key, Wave: wave, Harness: harness, Environment: environment, BaseURL: "https://release.example.invalid/isolated"}); e != nil {
		return "", e
	}
	return directory, nil
}
func fixtureCA() ([]byte, error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, e
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "isolated synthetic fixture CA"}, NotBefore: time.Unix(0, 0), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		return nil, e
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
