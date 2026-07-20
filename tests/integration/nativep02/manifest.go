package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

var errEvidence = errors.New("native evidence validation failed")

type sourceFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type manifest struct {
	Phase         string       `json:"phase,omitempty"`
	SchemaVersion int          `json:"schema_version"`
	Commit        string       `json:"commit"`
	Dirty         bool         `json:"dirty_source"`
	Files         []sourceFile `json:"files"`
}

func digest(b []byte) string    { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func excluded(path string) bool { return excludedPhase(path, "P02") }
func excludedPhase(path, phase string) bool {
	if phase == "P04" || phase == "P05" || phase == "P06" {
		return false
	}
	if phase == "P03" {
		return path == "docs/testing/p03-execution.md" || path == "docs/testing/p03-native-macos.json" || path == "docs/testing/p03-native-windows.json" || path == "docs/testing/p03-native-linux.json"
	}
	return path == "docs/testing/p02-identity-relay.md" || path == "docs/testing/p02-native-macos.json" || path == "docs/testing/p02-native-windows.json"
}
func safeRelative(path string) bool {
	// Windows IsAbs deliberately excludes rooted paths without a volume. The
	// manifest uses portable slash-separated relative names, so reject them too.
	return path != "" && path != "." && !strings.HasPrefix(path, "/") && !filepath.IsAbs(path) && !strings.ContainsAny(path, "\\:") && filepath.ToSlash(filepath.Clean(path)) == path && path != ".." && !strings.HasPrefix(path, "../") && path != ".git" && !strings.HasPrefix(path, ".git/")
}
func regularFile(root, path string) ([]byte, error) {
	if !safeRelative(path) {
		return nil, errEvidence
	}
	cur := root
	for _, part := range strings.Split(path, "/") {
		cur = filepath.Join(cur, part)
		info, e := os.Lstat(cur)
		if e != nil || info.Mode()&os.ModeSymlink != 0 || !noReparse(cur) {
			return nil, errEvidence
		}
	}
	info, e := os.Stat(cur)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 16<<20 {
		return nil, errEvidence
	}
	return os.ReadFile(cur)
}
func freeze(root string) (manifest, error) { return freezePhase(root, "P02") }
func freezePhase(root, phase string) (manifest, error) {
	m := manifest{SchemaVersion: 1}
	if phase == "P03" || phase == "P04" || phase == "P05" || phase == "P06" {
		m.Phase = phase
	} else if phase != "P02" {
		return m, errEvidence
	}
	git := func(args ...string) ([]byte, error) {
		c := exec.Command("git", args...)
		c.Dir = root
		return c.Output()
	}
	commit, e := git("rev-parse", "HEAD")
	if e != nil {
		return m, errEvidence
	}
	m.Commit = strings.TrimSpace(string(commit))
	status, e := git("status", "--porcelain")
	if e != nil {
		return m, errEvidence
	}
	m.Dirty = len(status) > 0
	files, e := git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if e != nil {
		return m, errEvidence
	}
	seen := map[string]bool{}
	for _, p := range strings.Split(string(files), "\x00") {
		if p == "" || excludedPhase(p, manifestPhase(m)) || seen[p] {
			continue
		}
		seen[p] = true
		b, e := regularFile(root, p)
		if e != nil {
			return m, e
		}
		m.Files = append(m.Files, sourceFile{p, digest(b)})
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	return m, verify(root, m)
}
func verify(root string, m manifest) error {
	if m.SchemaVersion != 1 || len(m.Commit) != 40 || len(m.Files) == 0 {
		return errEvidence
	}
	if _, e := hex.DecodeString(m.Commit); e != nil {
		return errEvidence
	}
	previous := ""
	for _, f := range m.Files {
		if f.Path <= previous || excludedPhase(f.Path, manifestPhase(m)) || len(f.SHA256) != 64 {
			return errEvidence
		}
		b, e := regularFile(root, f.Path)
		if e != nil || digest(b) != f.SHA256 {
			return errEvidence
		}
		previous = f.Path
	}
	return nil
}
func manifestBytes(m manifest) []byte { b, _ := json.Marshal(m); return b }
func stage(root, dest string, m manifest) error {
	if verify(root, m) != nil {
		return errEvidence
	}
	for _, f := range m.Files {
		b, e := regularFile(root, f.Path)
		if e != nil {
			return e
		}
		p := filepath.Join(dest, filepath.FromSlash(f.Path))
		if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			return e
		}
		mode := os.FileMode(0600)
		if manifestPhase(m) == "P05" || manifestPhase(m) == "P06" {
			i, e := os.Stat(filepath.Join(root, filepath.FromSlash(f.Path)))
			if e != nil {
				return errEvidence
			}
			if i.Mode().Perm()&0111 != 0 {
				mode = 0700
			}
		}
		if e = os.WriteFile(p, b, mode); e != nil {
			return e
		}
	}
	return verify(dest, m)
}
func rejectExtraSource(root string, m manifest) error {
	allowed := map[string]bool{}
	for _, f := range m.Files {
		allowed[f.Path] = true
	}
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return errEvidence
		}
		if d.IsDir() {
			return nil
		}
		rel, e := filepath.Rel(root, path)
		if e != nil {
			return errEvidence
		}
		rel = filepath.ToSlash(rel)
		if !allowed[rel] && !excludedPhase(rel, manifestPhase(m)) {
			return errEvidence
		}
		return nil
	})
}

func manifestPhase(m manifest) string {
	if m.Phase == "" {
		return "P02"
	}
	return m.Phase
}
