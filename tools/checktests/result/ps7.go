package result

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

const PS7Root = "TestP03PS7ParentShell"
const PS7Package = "github.com/ZaneL1u/share-your-terminal/tests/integration"

type PS7File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type PS7Source struct {
	SchemaVersion int       `json:"schema_version"`
	Commit        string    `json:"commit"`
	Files         []PS7File `json:"files"`
}
type PS7Proof struct {
	SchemaVersion          int                 `json:"schema_version"`
	Phase                  string              `json:"phase"`
	OS                     string              `json:"os"`
	Arch                   string              `json:"arch"`
	OSVersion              string              `json:"os_version"`
	Go                     string              `json:"go"`
	Commit                 string              `json:"commit"`
	Source                 PS7Source           `json:"source"`
	SourceBeforeSHA256     string              `json:"source_before_sha256"`
	SourceAfterSHA256      string              `json:"source_after_sha256"`
	PublicBinaries         []PS7File           `json:"public_binaries"`
	InvocationSHA256       string              `json:"invocation_sha256"`
	EnvironmentSHA256      string              `json:"environment_sha256"`
	DispatcherSHA256       string              `json:"dispatcher_sha256"`
	DispatcherSourceSHA256 string              `json:"dispatcher_source_sha256"`
	ScriptSHA256           string              `json:"script_sha256"`
	ParentVersion          string              `json:"parent_version"`
	ChildVersions          []string            `json:"child_versions"`
	Privilege              string              `json:"privilege"`
	Cleanup                bool                `json:"cleanup"`
	Applicable             bool                `json:"applicable"`
	Passed                 bool                `json:"passed"`
	Cases                  map[string][]string `json:"cases"`
}

func PS7Digest(b []byte) string          { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func PS7SourceDigest(s PS7Source) string { b, _ := json.Marshal(s); return PS7Digest(b) }

// PS7Modes lists the helper connection modes the PS7 proof covers. P09 left
// only the native ssh -J route (the WSS helper path and `syt connect` were
// removed), and each mode logs exactly one PS5 child version.
var PS7Modes = []string{"native"}

func PS7RequiredCases() []string {
	names := []string{PS7Root, PS7Root + "/parent-version", PS7Root + "/cleanup"}
	for _, mode := range PS7Modes {
		names = append(names, PS7Root+"/"+mode)
		for _, name := range []string{"exec-modules-version", "exec-concurrent-binary", "exec-subsequent-uint32", "command-application-stdin", "conpty-modules-utf8-resize-exit", "conpty-cancel-join"} {
			names = append(names, PS7Root+"/"+mode+"/"+name)
		}
	}
	sort.Strings(names)
	return names
}
func PS7Freeze(root string) (PS7Source, error) {
	s := PS7Source{SchemaVersion: 1}
	if e := ps7RequireRoot(root); e != nil {
		return s, e
	}
	cmd := exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = root
	b, e := cmd.Output()
	if e != nil {
		return s, e
	}
	s.Commit = strings.TrimSpace(string(b))
	cmd = exec.Command("git", "ls-files", "--full-name", "-z", "--cached", "--others", "--exclude-standard")
	cmd.Dir = root
	b, e = cmd.Output()
	if e != nil {
		return s, e
	}
	seen := map[string]bool{}
	for _, p := range strings.Split(string(b), "\x00") {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		raw, e := ps7ReadSource(root, p)
		if e != nil {
			return s, e
		}
		s.Files = append(s.Files, PS7File{p, PS7Digest(raw)})
	}
	sort.Slice(s.Files, func(i, j int) bool { return s.Files[i].Path < s.Files[j].Path })
	return s, nil
}
func ps7ReadSource(root, p string) ([]byte, error) {
	if p == "" || p == "." || strings.ContainsAny(p, "\\:") || strings.HasPrefix(p, "/") || filepath.ToSlash(filepath.Clean(p)) != p || p == ".." || strings.HasPrefix(p, "../") || p == ".git" || strings.HasPrefix(p, ".git/") {
		return nil, errors.New("invalid PS7 source path")
	}
	current := root
	for _, part := range strings.Split(p, "/") {
		current = filepath.Join(current, part)
		i, e := os.Lstat(current)
		if e != nil || i.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("PS7 source unavailable")
		}
	}
	i, e := os.Stat(current)
	if e != nil || !i.Mode().IsRegular() || i.Size() > 16<<20 {
		return nil, errors.New("PS7 source unavailable")
	}
	return os.ReadFile(current)
}
func DecodePS7Proof(raw []byte) (PS7Proof, error) {
	var p PS7Proof
	if len(raw) > 4<<20 || CheckJSON(raw) != nil {
		return p, errors.New("invalid PS7 proof JSON")
	}
	var fields any
	if json.Unmarshal(raw, &fields) != nil || !ps7CompleteFields(fields, reflect.TypeOf(p)) {
		return p, errors.New("incomplete PS7 proof fields")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil {
		return p, errors.New("invalid PS7 proof fields")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return p, errors.New("trailing PS7 proof")
	}
	return p, nil
}
func ValidatePS7Proof(p PS7Proof, current PS7Source) error {
	bad := func() error {
		return errors.New("P03-PS7 current Windows product-shell proof unavailable, incomplete or stale")
	}
	hash := regexp.MustCompile(`^[a-f0-9]{64}$`)
	if p.SchemaVersion != 1 || p.Phase != "P03-PS7" || p.OS != "windows" || p.Arch != "amd64" || p.OSVersion == "" || p.Go != "go version "+toolchain.Name()+" windows/amd64" || !p.Applicable || !p.Passed || !p.Cleanup || (p.Privilege != "non-elevated" && p.Privilege != "elevated") || p.Commit != current.Commit || p.Source.Commit != current.Commit || p.Source.SchemaVersion != 1 || len(current.Files) == 0 {
		return bad()
	}
	if PS7SourceDigest(p.Source) != PS7SourceDigest(current) || p.SourceBeforeSHA256 != PS7SourceDigest(current) || p.SourceAfterSHA256 != p.SourceBeforeSHA256 {
		return bad()
	}
	for _, h := range []string{p.SourceBeforeSHA256, p.InvocationSHA256, p.EnvironmentSHA256, p.DispatcherSHA256, p.DispatcherSourceSHA256, p.ScriptSHA256} {
		if !hash.MatchString(h) {
			return bad()
		}
	}
	expectedInvocation, _ := json.Marshal(PS7TestArguments())
	if p.InvocationSHA256 != PS7Digest(expectedInvocation) {
		return bad()
	}
	version := regexp.MustCompile(`^7\.[0-9]+\.[0-9]+(?:\.[0-9]+)?$`)
	if !version.MatchString(p.ParentVersion) || len(p.ChildVersions) != len(PS7Modes) {
		return bad()
	}
	for _, v := range p.ChildVersions {
		if !regexp.MustCompile(`^5\.1\.[0-9]+\.[0-9]+$`).MatchString(v) {
			return bad()
		}
	}
	if len(p.PublicBinaries) != 2 {
		return bad()
	}
	for i, name := range []string{"syt", "syt-server"} {
		if p.PublicBinaries[i].Path != name || !hash.MatchString(p.PublicBinaries[i].SHA256) {
			return bad()
		}
	}
	expected := PS7RequiredCases()
	observed := p.Cases[PS7Package]
	if len(p.Cases) != 1 || len(observed) != len(expected) {
		return bad()
	}
	for i, v := range expected {
		if observed[i] != v {
			return bad()
		}
	}
	sourceHashes := map[string]string{}
	for _, f := range current.Files {
		sourceHashes[f.Path] = f.SHA256
	}
	if p.ScriptSHA256 != sourceHashes["tests/integration/ps7_shell_test.go"] || p.DispatcherSourceSHA256 != sourceHashes["tests/integration/nativep02/ps7.go"] {
		return bad()
	}
	return nil
}

func ComparePS7Binaries(observed, expected []PS7File) error {
	if len(observed) != 2 || len(expected) != 2 {
		return errors.New("P03-PS7 public binary provenance invalid")
	}
	for i := range expected {
		if observed[i] != expected[i] {
			return errors.New("P03-PS7 public binary differs from exact source build")
		}
	}
	return nil
}

// PS7TestArguments is the closed actual Go invocation for the supplemental root.
func PS7TestArguments() []string {
	return []string{"test", "-json", "-p=1", "-count=1", "-race", "-timeout=10m", "./tests/integration", "-run", "^TestP03PS7ParentShell$"}
}

// Every field is required even when its valid value is false or an empty list.
// Unknown and duplicate fields are rejected separately by the strict decoder.
func ps7CompleteFields(v any, t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]any)
		if !ok || len(m) != t.NumField() {
			return false
		}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			child, ok := m[f.Tag.Get("json")]
			if !ok || !ps7CompleteFields(child, f.Type) {
				return false
			}
		}
	case reflect.Slice:
		a, ok := v.([]any)
		if !ok {
			return false
		}
		for _, child := range a {
			if !ps7CompleteFields(child, t.Elem()) {
				return false
			}
		}
	case reflect.Map:
		m, ok := v.(map[string]any)
		if !ok {
			return false
		}
		for _, child := range m {
			if !ps7CompleteFields(child, t.Elem()) {
				return false
			}
		}
	default:
		return v != nil
	}
	return true
}
