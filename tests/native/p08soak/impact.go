package p08soak

import (
	"bytes"
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
)

// SourceEntry records all source files, their modes, and their exact bytes. It
// reproduces the shared full HarnessDigest without changing that contract.
type SourceEntry struct {
	Path string `json:"path"`
	SHA  string `json:"sha256"`
	Mode uint32 `json:"mode"`
}
type Change struct {
	Path    string `json:"path"`
	Kind    string `json:"kind"`
	OldSHA  string `json:"old_sha256"`
	NewSHA  string `json:"new_sha256"`
	OldMode uint32 `json:"old_mode"`
	NewMode uint32 `json:"new_mode"`
}
type Impact struct {
	Tracking           []TrackingAcceptance `json:"tracking_acceptances"`
	Schema             int                  `json:"schema_version"`
	OriginalInputSHA   string               `json:"original_input_sha256"`
	OriginalProofSHA   string               `json:"original_proof_sha256"`
	OriginalRawSHA     string               `json:"original_raw_sha256"`
	OriginalHarnessSHA string               `json:"original_harness_sha256"`
	CurrentHarnessSHA  string               `json:"current_harness_sha256"`
	CandidateID        string               `json:"candidate_id"`
	RecordSHA          string               `json:"candidate_record_sha256"`
	EnvironmentSHA     string               `json:"environment_sha256"`
	Changes            []Change             `json:"changes"`
	FreshChecks        []FreshCheck         `json:"fresh_check_evidence"`
}

func Snapshot(ctx context.Context, root string) ([]SourceEntry, []byte, error) {
	cmd := exec.CommandContext(ctx, "git", "ls-files", "-c", "-o", "--exclude-standard", "-z")
	cmd.Dir = root
	cmd.Env = candidate.ToolEnvironment()
	raw, e := cmd.Output()
	if e != nil || len(raw) > 4<<20 {
		return nil, nil, ErrInvalid
	}
	names := map[string]bool{}
	for _, n := range strings.Split(string(raw), "\x00") {
		if n != "" && !strings.HasPrefix(n, ".git/") {
			names[n] = true
		}
	}
	paths := []string{}
	for n := range names {
		paths = append(paths, n)
	}
	sort.Strings(paths)
	entries := []SourceEntry{}
	for _, name := range paths {
		if filepath.IsAbs(name) || filepath.ToSlash(filepath.Clean(name)) != name || strings.Contains(name, "..") {
			return nil, nil, ErrInvalid
		}
		path := filepath.Join(root, name)
		b, e := candidate.ReadFile(path, 16<<20)
		if e != nil {
			return nil, nil, e
		}
		i, e := os.Lstat(path)
		if e != nil {
			return nil, nil, e
		}
		entries = append(entries, SourceEntry{name, candidate.Digest(b), uint32(i.Mode().Perm())})
	}
	b, e := json.Marshal(entries)
	return entries, b, e
}
func Differences(old, current []SourceEntry) []Change {
	a, b := map[string]SourceEntry{}, map[string]SourceEntry{}
	paths := map[string]bool{}
	for _, e := range old {
		a[e.Path] = e
		paths[e.Path] = true
	}
	for _, e := range current {
		b[e.Path] = e
		paths[e.Path] = true
	}
	names := []string{}
	for n := range paths {
		names = append(names, n)
	}
	sort.Strings(names)
	out := []Change{}
	for _, n := range names {
		x, xok := a[n]
		y, yok := b[n]
		if xok && yok && x == y {
			continue
		}
		kind := "modify"
		if !xok {
			kind = "add"
		}
		if !yok {
			kind = "delete"
		}
		out = append(out, Change{n, kind, x.SHA, y.SHA, x.Mode, y.Mode})
	}
	return out
}

// SafeNewAuditTest permits only test functions and their imports. Package init,
// vars, helpers, TestMain, extra dependencies and non-test top-level code fail.
func SafeNewAuditTest(raw []byte) bool {
	f, e := parser.ParseFile(token.NewFileSet(), "review_test.go", raw, 0)
	if e != nil || f.Name.Name != "integration" {
		return false
	}
	allowedImports := map[string]bool{"context": true, "bytes": true, "encoding/json": true, "fmt": true, "os": true, "path/filepath": true, "reflect": true, "strings": true, "testing": true, "time": true, "github.com/ZaneL1u/share-your-terminal/internal/release/candidate": true, "github.com/ZaneL1u/share-your-terminal/tests/native/p08soak": true, "github.com/ZaneL1u/share-your-terminal/tools/checktests/result": true}
	tests := 0
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok != token.IMPORT {
				return false
			}
			for _, spec := range d.Specs {
				im, ok := spec.(*ast.ImportSpec)
				if !ok || im.Name != nil && im.Name.Name == "_" {
					return false
				}
				name, e := strconv.Unquote(im.Path.Value)
				if e != nil || !allowedImports[name] {
					return false
				}
			}
		case *ast.FuncDecl:
			if d.Recv != nil || d.Name.Name == "TestMain" || !strings.HasPrefix(d.Name.Name, "TestP08") || d.Type.Results != nil || len(d.Type.Params.List) != 1 {
				return false
			}
			p := d.Type.Params.List[0]
			star, ok := p.Type.(*ast.StarExpr)
			if !ok {
				return false
			}
			sel, ok := star.X.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "T" {
				return false
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || id.Name != "testing" {
				return false
			}
			tests++
		default:
			return false
		}
	}
	return tests > 0
}
func ValidateChanges(changes []Change, root string) error {
	for _, c := range changes {
		if c.Path == TrackingFile && c.Kind == "modify" && c.OldMode == 0644 && c.NewMode == 0644 {
			continue
		}
		if strings.HasPrefix(c.Path, "docs/testing/") || strings.HasPrefix(c.Path, "docs/release/") || strings.HasPrefix(c.Path, "docs/security/") || c.Path == "README.md" {
			ext := filepath.Ext(c.Path)
			if ext != ".md" && ext != ".txt" && ext != ".json" {
				return ErrInvalid
			}
			if c.Kind != "delete" && c.NewMode != 0644 || c.Kind != "add" && c.OldMode != 0644 {
				return ErrInvalid
			}
			continue
		}
		if (c.Path == "tests/integration/p08_audit_test.go" || c.Path == "tests/integration/p08_delivery_test.go") && c.Kind == "add" && c.OldSHA == "" && c.OldMode == 0 && c.NewMode == 0644 {
			b, e := candidate.ReadFile(filepath.Join(root, c.Path), 1<<20)
			if e != nil || !SafeNewAuditTest(b) {
				return ErrInvalid
			}
			continue
		}
		return ErrInvalid
	}
	return nil
}
func ValidateTransition(ctx context.Context, in Input, inputPath, root, impactPath string) error {
	original, raw, e := Snapshot(ctx, in.OriginalRoot)
	if e != nil || candidate.Digest(raw) != in.HarnessSHA {
		return ErrInvalid
	}
	archived, e := candidate.ReadPrivateEvidence(filepath.Join(in.Output, "source-snapshot.json"), 16<<20)
	if e != nil || !bytes.Equal(archived, raw) {
		return ErrInvalid
	}
	current, currentRaw, e := Snapshot(ctx, root)
	if e != nil {
		return e
	}
	diff := Differences(original, current)
	if len(diff) == 0 {
		if impactPath != "" {
			return ErrInvalid
		}
		return nil
	}
	if impactPath == "" {
		return ErrInvalid
	}
	var p Impact
	if _, e = Read(impactPath, &p); e != nil {
		return e
	}
	inputHash, e := HashFile(inputPath)
	if e != nil {
		return e
	}
	proofHash, e := HashFile(filepath.Join(in.Output, "proof.json"))
	if e != nil {
		return e
	}
	rawHash, e := HashFile(filepath.Join(in.Output, "original.stdout"))
	if e != nil {
		return e
	}
	if p.Schema != 1 || p.OriginalInputSHA != inputHash || p.OriginalProofSHA != proofHash || p.OriginalRawSHA != rawHash || p.OriginalHarnessSHA != in.HarnessSHA || p.CurrentHarnessSHA != candidate.Digest(currentRaw) || p.CandidateID != in.CandidateID || p.RecordSHA != in.RecordSHA || p.EnvironmentSHA != in.EnvironmentSHA || !reflect.DeepEqual(diff, p.Changes) || len(p.FreshChecks) != 2 {
		return ErrInvalid
	}
	if validateTracking(ctx, p, in.OriginalRoot, root, diff) != nil {
		return ErrInvalid
	}
	if ValidateChanges(diff, root) != nil {
		return ErrInvalid
	}
	if ValidateFreshChecks(ctx, p.FreshChecks, root, p.CurrentHarnessSHA, in.EnvironmentSHA) != nil {
		return ErrInvalid
	}
	return nil
}
