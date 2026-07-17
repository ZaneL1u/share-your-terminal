// Command checkrepo validates source formatting, the committed admin build and local documentation links.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/format"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

func main() {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Repository contract, admin web build freshness, Go formatting, and local documentation links passed.")
}

func check() error {
	required := []string{"go.mod", "README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md", "docs/engineering/standards.md", "docs/engineering/configuration.md", "docs/engineering/docker-release.md", "docs/engineering/verification.md"}
	for _, path := range required {
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("required project artifact %s: %w", path, err)
		}
	}
	// The walk below skips dist directories, so the committed admin build is
	// checked explicitly against its manifest.
	if err := checkAdminAssets(); err != nil {
		return err
	}
	link := regexp.MustCompile(`\[[^\]]*\]\(([^)]+)\)`)
	return filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "vendor" || d.Name() == "dist" || d.Name() == "bin" || d.Name() == "data") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		ext := filepath.Ext(path)
		if ext != ".go" && ext != ".md" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if ext == ".go" {
			formatted, err := format.Source(data)
			if err != nil {
				return fmt.Errorf("parse %s: %w", path, err)
			}
			if !bytes.Equal(data, formatted) {
				return fmt.Errorf("run gofmt on %s", path)
			}
			return nil
		}
		// Check file targets only. Anchor spelling and fenced example prose need human review.
		for _, m := range link.FindAllSubmatch(data, -1) {
			raw := strings.Trim(string(m[1]), "<>")
			if strings.Contains(raw, " ") || strings.HasPrefix(raw, "#") {
				continue
			}
			u, err := url.Parse(raw)
			if err != nil || u.Scheme != "" || u.Host != "" {
				continue
			}
			if u.Path == "" {
				continue
			}
			target, err := url.PathUnescape(u.Path)
			if err != nil {
				return fmt.Errorf("link in %s: %w", path, err)
			}
			if filepath.IsAbs(target) {
				return fmt.Errorf("use a repository-relative document link in %s", path)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(path), target)); err != nil {
				return fmt.Errorf("broken local link in %s to %s: %w", path, raw, err)
			}
		}
		return nil
	})
}

const (
	adminSourceDir    = "web/admin"
	adminDistDir      = "internal/admin/assets/dist"
	adminManifestName = "build-manifest.json"
	adminStale        = "admin web assets are stale; run npm run admin:build"
)

// adminManifest mirrors web/admin/tooling/build-manifest.ts exactly; unknown
// fields are refused so a format change cannot silently skip a check.
type adminManifest struct {
	Schema int `json:"schema_version"`
	Source struct {
		Algorithm string         `json:"algorithm"`
		Rule      string         `json:"rule"`
		Digest    string         `json:"digest"`
		Files     []adminFileSum `json:"files"`
	} `json:"source"`
	Artifacts []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	} `json:"artifacts"`
}

type adminFileSum struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

var adminPathPattern = regexp.MustCompile(`^[\x21-\x7e]+$`)

// checkAdminAssets recomputes the admin frontend source digest without Node
// and compares it, and every committed build file, with build-manifest.json.
// A source edit without npm run admin:build therefore fails make verify.
func checkAdminAssets() error {
	raw, err := os.ReadFile(filepath.Join(filepath.FromSlash(adminDistDir), adminManifestName))
	if err != nil {
		return fmt.Errorf("%s: read %s/%s: %w", adminStale, adminDistDir, adminManifestName, err)
	}
	var manifest adminManifest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return fmt.Errorf("decode %s/%s: %w", adminDistDir, adminManifestName, err)
	}
	if manifest.Schema != 1 || manifest.Source.Algorithm != "sha256" {
		return fmt.Errorf("%s/%s: unsupported schema %d or algorithm %q", adminDistDir, adminManifestName, manifest.Schema, manifest.Source.Algorithm)
	}
	files, digest, err := adminSourceDigest()
	if err != nil {
		return err
	}
	if digest != manifest.Source.Digest {
		return fmt.Errorf("%s (%s)", adminStale, adminSourceDifference(manifest.Source.Files, files))
	}
	built, err := adminWalk(adminDistDir, false)
	if err != nil {
		return err
	}
	listed := map[string]bool{}
	for _, a := range manifest.Artifacts {
		if listed[a.Path] {
			return fmt.Errorf("%s (duplicate artifact %s in manifest)", adminStale, a.Path)
		}
		listed[a.Path] = true
		data, err := os.ReadFile(filepath.Join(filepath.FromSlash(adminDistDir), filepath.FromSlash(a.Path)))
		if err != nil {
			return fmt.Errorf("%s (artifact %s missing)", adminStale, a.Path)
		}
		if adminSum(data) != a.SHA256 || int64(len(data)) != a.Size {
			return fmt.Errorf("%s (artifact %s differs from manifest)", adminStale, a.Path)
		}
	}
	for _, name := range built {
		if name != adminManifestName && !listed[name] {
			return fmt.Errorf("%s (unlisted build file %s)", adminStale, name)
		}
	}
	if len(built) != len(listed)+1 {
		return fmt.Errorf("%s (build output and manifest artifact lists differ)", adminStale)
	}
	return nil
}

// adminSourceDigest reproduces sourceDigest from build-manifest.ts: the root
// package.json and package-lock.json plus every regular file below web/admin
// (skipping dot names and node_modules directories), in ascending byte order
// of repository-relative path, digested as sha256sum-style lines.
func adminSourceDigest() ([]adminFileSum, string, error) {
	walked, err := adminWalk(adminSourceDir, true)
	if err != nil {
		return nil, "", err
	}
	paths := []string{"package.json", "package-lock.json"}
	for _, name := range walked {
		paths = append(paths, adminSourceDir+"/"+name)
	}
	sort.Strings(paths)
	files := make([]adminFileSum, 0, len(paths))
	var lines bytes.Buffer
	for _, name := range paths {
		data, err := os.ReadFile(filepath.FromSlash(name))
		if err != nil {
			return nil, "", fmt.Errorf("admin web source %s: %w", name, err)
		}
		sum := adminSum(data)
		files = append(files, adminFileSum{Path: name, SHA256: sum})
		fmt.Fprintf(&lines, "%s  %s\n", sum, name)
	}
	return files, adminSum(lines.Bytes()), nil
}

// adminWalk lists regular files below dir as slash-separated relative paths.
// Like the Node tooling it refuses symbolic links, special files and paths
// that are not printable ASCII; skipHidden drops dot names and node_modules.
func adminWalk(dir string, skipHidden bool) ([]string, error) {
	root := filepath.FromSlash(dir)
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			if !d.IsDir() {
				return fmt.Errorf("admin web %s is not a directory", dir)
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if skipHidden && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			return fmt.Errorf("admin web %s/%s: symbolic link not allowed", dir, rel)
		case d.IsDir():
			if skipHidden && d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		case !d.Type().IsRegular():
			return fmt.Errorf("admin web %s/%s: unsupported file type", dir, rel)
		case !adminPathPattern.MatchString(rel):
			return fmt.Errorf("admin web %s: path must be printable ASCII without spaces: %q", dir, rel)
		}
		out = append(out, rel)
		return nil
	})
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s: %w", adminStale, err)
		}
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

// adminSourceDifference names the first source change for the stale message.
func adminSourceDifference(recorded, current []adminFileSum) string {
	was := map[string]string{}
	for _, f := range recorded {
		was[f.Path] = f.SHA256
	}
	now := map[string]bool{}
	for _, f := range current {
		now[f.Path] = true
		sum, ok := was[f.Path]
		if !ok {
			return "new source " + f.Path
		}
		if sum != f.SHA256 {
			return "changed source " + f.Path
		}
	}
	for _, f := range recorded {
		if !now[f.Path] {
			return "removed source " + f.Path
		}
	}
	return "source digest differs from manifest"
}

func adminSum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
