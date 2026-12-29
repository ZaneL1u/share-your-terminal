// Package p08security produces and consumes bounded, source-bound local security
// evidence. Its PASS covers local cases only and never authorizes publication.
package p08security

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

var ErrInvalid = errors.New("P08 security evidence rejected")

type Command struct {
	Argv     []string `json:"argv"`
	Started  string   `json:"started"`
	Finished string   `json:"finished"`
	Exit     int      `json:"exit_status"`
	Stdout   string   `json:"stdout_file"`
	Stderr   string   `json:"stderr_file"`
	OutSHA   string   `json:"stdout_sha256"`
	ErrSHA   string   `json:"stderr_sha256"`
}
type Proof struct {
	BrowserRuntimeContext string           `json:"browser_runtime_context"`
	BrowserRuntimeSHA     string           `json:"browser_runtime_sha256"`
	Schema                int              `json:"schema_version"`
	CandidateDirectory    string           `json:"candidate_directory"`
	RecordSHA             string           `json:"candidate_record_sha256"`
	Binding               model.P08Binding `json:"binding"`
	Commands              []Command        `json:"commands"`
	CIPending             []model.P08CI    `json:"hosted_ci"`
	Limitations           []string         `json:"limitations"`
	PublicReady           bool             `json:"public_ready"`
}

func Commands() [][]string {
	return [][]string{
		{"go", "test", "-json", "-p=1", "-count=1", "-race", "-timeout=10m", "./tests/integration", "-run", "^TestP08SecurityRuntime$"},
		{"go", "test", "-json", "-p=1", "-count=1", "-race", "-timeout=10m", "./tests/integration", "-run", "^TestP08FullProduct$"},
		{"go", "test", "-p=1", "-count=1", "-race", "-timeout=10m", "./tests/fuzz"},
		{"go", "test", "./tests/fuzz", "-run", "^$", "-fuzz", "^FuzzP08Evidence$", "-fuzztime=30s", "-parallel=2"},
		{"go", "run", "golang.org/x/vuln/cmd/govulncheck@v1.8.0", "./..."},
	}
}
func CIJobs() []string {
	return []string{"linux", "macos-intel", "windows-full", "windows-direct", "windows-ps7-shell", "cross-vulnerability"}
}

// LoadBrowserSpace reads the coordinator-approved, protected browser binding.
// Space zero belongs to the user; only positive bounded agent-space IDs qualify.
func LoadBrowserSpace(state string) (int, error) {
	if !filepath.IsAbs(state) || filepath.Clean(state) != state {
		return 0, ErrInvalid
	}
	raw, e := candidate.ReadPrivateEvidence(filepath.Join(state, "task-space.json"), 4096)
	var space struct {
		ID int `json:"space_id"`
	}
	if e != nil || model.DecodeP08Evidence(raw, &space) != nil || space.ID <= 0 || space.ID > 1<<31-1 {
		return 0, ErrInvalid
	}
	return space.ID, nil
}

// ValidateBrowserSpace rejects an observation from any other browser space.
func ValidateBrowserSpace(state string, observed int) error {
	approved, e := LoadBrowserSpace(state)
	if e != nil || observed != approved {
		return ErrInvalid
	}
	return nil
}

func Load(ctx context.Context, path, root, wave string) (Proof, candidate.Record, error) {
	var p Proof
	var zero candidate.Record
	harness, e := candidate.HarnessDigest(ctx, root)
	if e != nil {
		return p, zero, e
	}
	h, e := model.LoadP08Handoff(path, "security", wave, harness, candidate.EnvironmentDigest())
	if e != nil {
		return p, zero, e
	}
	base := filepath.Dir(path)
	prefix := ""
	for n := range h.EvidenceFiles {
		if filepath.Base(n) == "proof.json" {
			if prefix != "" {
				return p, zero, ErrInvalid
			}
			prefix = filepath.Dir(n)
		}
	}
	if prefix == "." {
		prefix = ""
	}
	if prefix != "" {
		base = filepath.Join(base, prefix)
	}
	refs := map[string]string{}
	for n, v := range h.EvidenceFiles {
		if filepath.Dir(n) != map[bool]string{true: ".", false: prefix}[prefix == ""] {
			return p, zero, ErrInvalid
		}
		refs[filepath.Base(n)] = v
	}
	h.EvidenceFiles = refs
	raw, e := candidate.ReadPrivateEvidence(filepath.Join(base, "proof.json"), 16<<20)
	if e != nil || model.DecodeP08Evidence(raw, &p) != nil || h.EvidenceFiles["proof.json"] != candidate.Digest(raw) {
		return p, zero, ErrInvalid
	}
	if p.Schema != 1 || !reflect.DeepEqual(p.Binding, h.Binding) || !filepath.IsAbs(p.CandidateDirectory) || p.PublicReady || len(h.EvidenceFiles) != 19 || len(p.Commands) != len(Commands()) || len(p.CIPending) != 6 || len(p.Limitations) < 3 {
		return p, zero, ErrInvalid
	}
	record, e := candidate.ReadFile(filepath.Join(p.CandidateDirectory, "candidate.json"), 2<<20)
	if e != nil || candidate.Digest(record) != p.RecordSHA {
		return p, zero, ErrInvalid
	}
	r, e := candidate.Load(ctx, p.CandidateDirectory, false)
	if e != nil {
		return p, zero, e
	}
	b := r.Candidate.Binding
	if r.Build.Fixture || b.CandidateID != h.Binding.CandidateID || b.Commit != h.Binding.Commit || !reflect.DeepEqual(b.BuildInputs, h.Binding.BuildInputs) || !reflect.DeepEqual(r.Candidate.Artifacts, h.Artifacts) {
		return p, zero, ErrInvalid
	}
	raw, e = candidate.ReadPrivateEvidence(filepath.Join(base, "docker.json"), 16<<20)
	var docker DockerReport
	if e != nil || model.DecodeP08Evidence(raw, &docker) != nil || h.EvidenceFiles["docker.json"] != candidate.Digest(raw) || docker.CandidateID != h.Binding.CandidateID || !docker.Cleaned || !docker.FilesUnchanged || docker.Arch != "linux/arm64" || docker.CompressedBytes <= 0 || docker.CompressedBytes > 40<<20 || len(docker.Cases) != len(DockerCases()) {
		return p, zero, ErrInvalid
	}
	for _, n := range DockerCases() {
		if !docker.Cases[n] {
			return p, zero, ErrInvalid
		}
	}
	if docker.ArchiveSHA != r.Files["share-your-terminal-server-linux-arm64.oci.tar"].SHA256 || docker.ClientSHA != r.Files["share-your-terminal-darwin-arm64"].SHA256 || docker.BootstrapSHA != r.Files["darwin-arm64.bootstrap.sh"].SHA256 || docker.ManifestSHA != r.Files["darwin-arm64.manifest"].SHA256 {
		return p, zero, ErrInvalid
	}
	if !validEvidenceNames(h.EvidenceFiles) {
		return p, zero, ErrInvalid
	}
	browserProof, e := candidate.ReadPrivateEvidence(filepath.Join(base, "browser.json"), 128<<10)
	if e != nil {
		return p, zero, e
	}
	var bp struct {
		Schema      int    `json:"schema_version"`
		Space       int    `json:"space_id"`
		CandidateID string `json:"candidate_id"`
		Nonce       string `json:"nonce"`
		Origin      string `json:"origin"`
		DOM         bool   `json:"dom"`
		Storage     bool   `json:"storage"`
		API         bool   `json:"api"`
		Console     bool   `json:"console"`
		Rows        int    `json:"live_rows"`
	}
	if model.DecodeP08Evidence(browserProof, &bp) != nil || bp.Schema != 1 || bp.CandidateID != h.Binding.CandidateID || len(bp.Nonce) < 16 || bp.Origin != "https://127.0.0.1:62836" || !bp.DOM || !bp.Storage || !bp.API || !bp.Console || bp.Rows != 1 {
		return p, zero, ErrInvalid
	}
	browserOut, _ := candidate.ReadPrivateEvidence(filepath.Join(base, "browser.stdout"), 16<<20)
	browserErr, _ := candidate.ReadPrivateEvidence(filepath.Join(base, "browser.stderr"), 16<<20)
	marker := "P08_SECURITY_BROWSER " + string(bytes.TrimSpace(browserProof))
	if !bytes.Contains(browserOut, []byte(marker)) && !bytes.Contains(browserErr, []byte(marker)) {
		return p, zero, ErrInvalid
	}
	browserRaw, e := candidate.ReadPrivateEvidence(p.BrowserRuntimeContext, 128<<10)
	if e != nil || candidate.Digest(browserRaw) != p.BrowserRuntimeSHA {
		return p, zero, ErrInvalid
	}
	var browser map[string]string
	if model.DecodeP08Evidence(browserRaw, &browser) != nil || len(browser) != 3 || browser["SYT_P07_BROWSER_RESUME"] != "1" || browser["SYT_P07_BROWSER_SCREENSHOTS"] != "0" || ValidateBrowserSpace(browser["SYT_P07_BROWSER_STATE_DIR"], bp.Space) != nil {
		return p, zero, ErrInvalid
	}
	cert, e := candidate.ReadPrivateEvidence(filepath.Join(browser["SYT_P07_BROWSER_STATE_DIR"], "identity/tls.pem"), 64<<10)
	if e != nil || candidate.Digest(cert) != docker.BrowserCertificateSHA {
		return p, zero, ErrInvalid
	}
	environmentCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	cmd := exec.CommandContext(environmentCtx, "docker", "version", "--format", "{{.Server.Version}}/{{.Server.Os}}/{{.Server.Arch}}")
	cmd.Env = candidate.ToolEnvironment()
	version, e := cmd.Output()
	cancel()
	if e != nil || strings.TrimSpace(string(version)) != docker.DockerVersion || !strings.HasSuffix(docker.DockerVersion, "/linux/arm64") {
		return p, zero, ErrInvalid
	}
	for i, c := range p.Commands {
		start, e := time.Parse(time.RFC3339Nano, c.Started)
		end, e2 := time.Parse(time.RFC3339Nano, c.Finished)
		if e != nil || e2 != nil || !end.After(start) || end.Sub(start) > 11*time.Minute || c.Exit != 0 || !reflect.DeepEqual(c.Argv, Commands()[i]) {
			return p, zero, ErrInvalid
		}
		for name, hash := range map[string]string{c.Stdout: c.OutSHA, c.Stderr: c.ErrSHA} {
			if filepath.Base(name) != name || h.EvidenceFiles[name] != hash {
				return p, zero, ErrInvalid
			}
			raw, e := candidate.ReadPrivateEvidence(filepath.Join(base, name), 16<<20)
			if e != nil || candidate.Digest(raw) != hash {
				return p, zero, ErrInvalid
			}
		}
		out, _ := candidate.ReadPrivateEvidence(filepath.Join(base, c.Stdout), 16<<20)
		if i == 0 {
			if ValidateRuntimeEvents(out) != nil {
				return p, zero, ErrInvalid
			}
		}
		if i == 1 {
			if _, e := model.ValidateP08EventsForPackage(bytes.NewReader(out), "harness", model.IntegrationPackage); e != nil {
				return p, zero, e
			}
		}
	}
	for i, c := range p.CIPending {
		if c.Job != CIJobs()[i] || c.Status != "pending" || c.Commit != h.Binding.Commit || c.RunID != "" || c.URL != "" || c.ArtifactSHA256 != "" {
			return p, zero, ErrInvalid
		}
	}
	return p, r, nil
}
func ValidateRuntimeEvents(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	runs, passes := map[string]int{}, map[string]int{}
	pkgPass, pkgStart := 0, 0
	expected := RuntimeNames()
	allowed := map[string]bool{}
	for _, name := range expected {
		allowed[name] = true
	}
	for dec.More() {
		var e struct{ Action, Package, Test string }
		if dec.Decode(&e) != nil {
			return ErrInvalid
		}
		if e.Package != model.IntegrationPackage || (e.Test != "" && !allowed[e.Test]) {
			return ErrInvalid
		}
		switch e.Action {
		case "start":
			if e.Test != "" {
				return ErrInvalid
			}
			pkgStart++
		case "output":
		case "skip", "fail":
			return ErrInvalid
		case "run":
			if e.Test != "" {
				runs[e.Test]++
			}
		case "pass":
			if e.Test == "" {
				pkgPass++
			} else {
				passes[e.Test]++
			}
		default:
			return ErrInvalid
		}
	}
	if pkgStart != 1 || pkgPass != 1 || len(runs) != len(expected) || len(passes) != len(expected) {
		return ErrInvalid
	}
	for _, n := range expected {
		if runs[n] != 1 || passes[n] != 1 {
			return ErrInvalid
		}
	}
	return nil
}
func RuntimeNames() []string {
	expected := []string{"TestP08SecurityRuntime", "TestP08SecurityRuntime/frozen-docker", "TestP08SecurityRuntime/transport-diagnostics"}
	for _, child := range []string{"before_connect", "active_exact_transport_bytes", "loss_final_stable", "next_generation_unavailable", "reconnect_new_signed_admission", "saturated_observation_real_data", "stop_finalized_outcome_and_join", "writer_fault_published_before_stop", "cancel_before_registration_publication"} {
		expected = append(expected, "TestP08SecurityRuntime/transport-diagnostics/"+child)
	}
	return expected
}
func Write(path string, v any) error {
	raw, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(raw)
	return errors.Join(e, f.Close())
}
func PrivateDir(parent, prefix string) (string, error) {
	d, e := os.MkdirTemp(parent, prefix)
	if e == nil {
		e = controller.CheckDirectory(d)
	}
	return d, e
}

// validEvidenceNames closes the raw-evidence surface independently of hashes.
func validEvidenceNames(names map[string]string) bool {
	expectedFiles := map[string]bool{"proof.json": true, "docker.json": true, "browser.json": true, "browser.stdout": true, "browser.stderr": true}
	for i := 0; i < 5; i++ {
		for _, stream := range []string{"stdout", "stderr"} {
			expectedFiles[fmt.Sprintf("command-%02d.%s", i, stream)] = true
		}
	}
	for i := 0; i < 2; i++ {
		for _, stream := range []string{"stdout", "stderr"} {
			expectedFiles[fmt.Sprintf("docker-stdio-%d.%s", i, stream)] = true
		}
	}
	if len(names) != len(expectedFiles) {
		return false
	}
	for n := range names {
		if !expectedFiles[n] {
			return false
		}
	}
	return true
}
