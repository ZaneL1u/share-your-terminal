// Package candidate constructs immutable release candidates on the developer host.
// It is not linked into either distributed program.
package candidate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

var rejected = errors.New("candidate trust rejected")

// Digest hashes exact bytes, including signatures and archive metadata.
func Digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// ReadFile refuses symlinks and bounds candidate metadata inputs.
func ReadFile(path string, max int64) ([]byte, error) {
	i, e := os.Lstat(path)
	if e != nil || !i.Mode().IsRegular() || i.Size() > max {
		return nil, rejected
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	j, e := f.Stat()
	if e != nil || !os.SameFile(i, j) {
		return nil, rejected
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	k, e2 := os.Lstat(path)
	if e != nil || e2 != nil || int64(len(b)) > max || !os.SameFile(j, k) || j.Size() != k.Size() || !j.ModTime().Equal(k.ModTime()) {
		return nil, rejected
	}
	return b, nil
}

// Source records independently reconstructed clean Git inputs and executable modes.
// Inputs includes the complete product/build/documentation closure from Git.
// Evidence-only changes retain the original objects and separate harness binding.
type Source struct {
	Commit string            `json:"commit"`
	Inputs map[string]string `json:"inputs"`
	Modes  map[string]uint32 `json:"modes"`
}

func command(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	c.Env = env
	c.WaitDelay = 5e9
	var out boundedBuffer
	c.Stdout = &out
	c.Stderr = &out
	e := c.Run()
	if e != nil || out.exceeded {
		return nil, fmt.Errorf("release tool failed: %s", out.String())
	}
	return out.Bytes(), nil
}

type boundedBuffer struct {
	bytes.Buffer
	exceeded bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.Len()+n > 16<<20 {
		b.exceeded = true
		return n, nil
	}
	return b.Buffer.Write(p)
}

// ToolEnvironment strips ambient product config, injected compiler flags and secrets.
// LOCALAPPDATA and USERPROFILE let the Go command locate its default build and
// module caches on Windows; they are unset on macOS and Linux.
func ToolEnvironment() []string {
	var out []string
	allowed := map[string]bool{}
	for _, k := range []string{"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TMP", "TEMP", "SystemRoot", "SYSTEMROOT", "WINDIR", "LOCALAPPDATA", "USERPROFILE", "GOPATH", "GOCACHE", "GOMODCACHE", "GOPROXY", "GOSUMDB", "GOTOOLCHAIN", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "LANG", "TZ"} {
		allowed[k] = true
	}
	for _, v := range os.Environ() {
		k, _, _ := strings.Cut(v, "=")
		if allowed[k] || strings.HasPrefix(k, "LC_") {
			out = append(out, v)
		}
	}
	return append(out, "GOENV=off", "GOFLAGS=", "GOWORK=off", "CGO_ENABLED=0", "GOEXPERIMENT=", "GOAMD64=v1", "GOARM64=v8.0")
}

// Snapshot requires the actual HEAD and working bytes to agree with an explicit
// accepted commit. Untracked nonignored files and dirty submodules fail closed.
func Snapshot(ctx context.Context, root, commit string) (Source, error) {
	return sourceSnapshot(ctx, root, commit, true)
}

// Reconstruct reads accepted Git objects and compares current production inputs.
// Later test-only commits may change HEAD, never the original candidate label.
func Reconstruct(ctx context.Context, root, commit string) (Source, error) {
	return sourceSnapshot(ctx, root, commit, false)
}
func sourceSnapshot(ctx context.Context, root, commit string, strict bool) (Source, error) {
	s := Source{Inputs: map[string]string{}, Modes: map[string]uint32{}}
	if len(commit) != 40 {
		return s, rejected
	}
	if _, e := hex.DecodeString(commit); e != nil {
		return s, rejected
	}
	env := ToolEnvironment()
	b, e := command(ctx, root, env, "git", "rev-parse", "HEAD")
	if e != nil || (strict && strings.TrimSpace(string(b)) != commit) {
		return s, rejected
	}
	b, e = command(ctx, root, env, "git", "status", "--porcelain=v1", "--untracked-files=all")
	if e != nil || (strict && len(b) != 0) {
		return s, errors.New("candidate requires exact clean accepted commit")
	}
	tree, e := command(ctx, root, env, "git", "ls-tree", "-rz", "--full-tree", commit)
	if e != nil {
		return s, e
	}
	for _, entry := range strings.Split(string(tree), "\x00") {
		if entry == "" {
			continue
		}
		meta, path, ok := strings.Cut(entry, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 || fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") || !safeRelative(path) {
			return s, rejected
		}
		if !productionInput(path) {
			continue
		}
		raw, e := command(ctx, root, env, "git", "cat-file", "blob", fields[2])
		if e != nil {
			return s, e
		}
		if !strict && evidenceOnlyDoc(path) {
			s.Inputs[path] = Digest(raw)
			if fields[0] == "100755" {
				s.Modes[path] = 0755
			} else {
				s.Modes[path] = 0644
			}
			continue
		}
		actual, e := ReadFile(filepath.Join(root, filepath.FromSlash(path)), 16<<20)
		if e != nil || !bytes.Equal(actual, raw) {
			return s, rejected
		}
		info, e := os.Lstat(filepath.Join(root, filepath.FromSlash(path)))
		if e != nil {
			return s, e
		}
		mode := uint32(info.Mode().Perm())
		if (fields[0] == "100755") != (mode&0111 != 0) {
			return s, rejected
		}
		s.Inputs[path] = Digest(raw)
		if fields[0] == "100755" {
			s.Modes[path] = 0755
		} else {
			s.Modes[path] = 0644
		}
	}
	if len(s.Inputs) < 3 || len(s.Inputs) > 10000 {
		return s, rejected
	}
	if !strict {
		listed, e := command(ctx, root, env, "git", "ls-files", "-c", "-o", "--exclude-standard", "-z")
		if e != nil {
			return s, e
		}
		current := map[string]bool{}
		for _, p := range strings.Split(string(listed), "\x00") {
			if productionInput(p) && !evidenceOnlyDoc(p) {
				current[p] = true
			}
		}
		expected := map[string]bool{}
		for p := range s.Inputs {
			if !evidenceOnlyDoc(p) {
				expected[p] = true
			}
		}
		if len(current) != len(expected) {
			return s, rejected
		}
		for p := range current {
			if _, ok := s.Inputs[p]; !ok {
				return s, rejected
			}
		}
	}
	s.Commit = commit
	return s, nil
}
func safeRelative(s string) bool {
	return s != "" && !filepath.IsAbs(s) && filepath.ToSlash(filepath.Clean(s)) == s && s != ".." && !strings.HasPrefix(s, "../") && !strings.Contains(s, "\\")
}
func equalSource(a, b Source) bool {
	return a.Commit == b.Commit && reflect.DeepEqual(a.Inputs, b.Inputs) && reflect.DeepEqual(a.Modes, b.Modes)
}
func keys[V any](m map[string]V) []string {
	v := make([]string, 0, len(m))
	for k := range m {
		v = append(v, k)
	}
	sort.Strings(v)
	return v
}
func encode(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
func writeNew(path string, b []byte) error {
	if len(b) > 16<<20 {
		return rejected
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if e = controller.ProtectNewFile(f); e != nil {
		return errors.Join(e, f.Close())
	}
	_, e = f.Write(b)
	return errors.Join(e, f.Sync(), f.Close())
}
func writeJSON(path string, v any) error {
	b, e := encode(v)
	if e != nil {
		return e
	}
	return writeNew(path, b)
}

// productionInput enumerates the conservative complete local build closure:
// Go sources/embed assets, release/bootstrap tooling, dependency locks and all
// shipped documentation. Tests/spec tracking and checker source are harness.
func productionInput(p string) bool {
	if strings.HasSuffix(p, "_test.go") {
		return false
	}
	for _, prefix := range []string{"cmd/", "internal/", "scripts/bootstrap/", "scripts/release/", "docs/", "deploy/", ".github/workflows/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	switch p {
	case ".gitignore", ".gitattributes", "go.mod", "go.sum", "Dockerfile", "LICENSE", "README.md", "SECURITY.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "package.json", "package-lock.json", "SYNTHETIC-RELEASE-FIXTURE":
		return true
	}
	return false
}

// ReadPrivateEvidence uses the unchanged production private-file opener with a
// separate evidence size bound, rather than the 64KiB credential-bundle limit.
func ReadPrivateEvidence(path string, max int64) ([]byte, error) {
	f, e := controller.OpenPrivateInput(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	before, e := f.Stat()
	if e != nil || before.Size() > max {
		return nil, rejected
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	after, e2 := f.Stat()
	current, e3 := os.Lstat(path)
	if e != nil || e2 != nil || e3 != nil || int64(len(b)) > max || !os.SameFile(before, after) || !os.SameFile(after, current) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, rejected
	}
	return b, nil
}

// evidenceOnlyDoc is an explicit report classification, not a new shipped-doc
// input. Original commit objects/full docs archive remain fixed and hashed.
// Current report bytes belong to the independently captured harness snapshot.
func evidenceOnlyDoc(p string) bool {
	return strings.HasPrefix(p, "docs/testing/") || strings.HasPrefix(p, "docs/security/acceptance/") || strings.HasPrefix(p, "docs/release/acceptance/") || p == "docs/release/status.md"
}

func privateTemp(parent, prefix string) (string, error) {
	path := filepath.Join(parent, prefix+randomID())
	if e := controller.PrivateDirectory(path); e != nil {
		return "", e
	}
	return path, nil
}
