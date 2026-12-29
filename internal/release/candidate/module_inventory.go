package candidate

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Graph metadata never serializes cache paths: graph-only nodes remain identical
// whether or not a developer happened to download their source archives.
type inventoryModule struct {
	Path          string `json:"path"`
	BinaryVersion string `json:"binary_version,omitempty"`
	Version       string `json:"version"`
	Sum           string `json:"sum"`
	Main          bool   `json:"main"`
	Distributed   bool   `json:"distributed"`
	Dir           string `json:"-"`
	Replace       any    `json:"-"`
}

func preparedInventoryPaths(dir string) map[string]string {
	paths := map[string]string{}
	for _, osName := range []string{"darwin", "windows", "linux"} {
		for _, arch := range []string{"amd64", "arm64"} {
			id := osName + "-" + arch
			name := "share-your-terminal-" + id
			if osName == "windows" {
				name += ".exe"
			}
			paths[id] = filepath.Join(dir, name)
		}
	}
	for _, arch := range []string{"amd64", "arm64"} {
		paths["server-linux-"+arch] = filepath.Join(dir, "share-your-terminal-server-linux-"+arch)
	}
	return paths
}

// Only final Windows/macOS client imports participate in signing. A server or
// unknown key cannot substitute an unconsumed input for a distributed binary.
func signingInventoryPaths(dir string, signing map[string]SigningImport) (map[string]string, error) {
	paths := preparedInventoryPaths(dir)
	for id, signed := range signing {
		if _, ok := paths[id]; !ok || strings.HasPrefix(id, "linux-") || strings.HasPrefix(id, "server-") {
			return nil, rejected
		}
		paths[id] = signed.Binary
	}
	return paths, nil
}

func moduleInventory(ctx context.Context, source, commit string, binaries map[string]string) ([]byte, []byte, error) {
	modules, licenses, e := goModuleInventory(ctx, source, commit, binaries)
	if e != nil {
		return nil, nil, e
	}
	goLicense, e := toolchainLicense(ctx, source)
	if e != nil {
		return nil, nil, e
	}
	licenses["go@"+runtime.Version()+"/LICENSE"] = map[string]string{"sha256": Digest(goLicense), "text": string(goLicense)}
	docs, e := InspectDocumentation(source, filepath.Join(source, "node_modules"))
	if e != nil {
		return nil, nil, e
	}
	sbom, e := encode(map[string]any{"schema_version": 1, "format": "syt-go-and-documentation-sbom-v1", "modules": modules, "documentation": docs, "toolchain": map[string]string{"name": "Go runtime and standard library", "version": runtime.Version(), "license_sha256": Digest(goLicense)}})
	if e != nil {
		return nil, nil, e
	}
	licenseBytes, e := encode(map[string]any{"schema_version": 1, "product_license": "MIT", "license_files": licenses, "documentation_notice_texts": docs.NoticeTexts})
	if e != nil || len(sbom) > 16<<20 || len(licenseBytes) > 16<<20 {
		return nil, nil, rejected
	}
	return sbom, licenseBytes, nil
}

func goModuleInventory(ctx context.Context, source, commit string, binaries map[string]string) ([]inventoryModule, map[string]map[string]string, error) {
	if !canonicalDirectory(source) {
		return nil, nil, rejected
	}
	before, e := inventoryLocks(source)
	if e != nil {
		return nil, nil, e
	}
	if _, e = command(ctx, source, ToolEnvironment(), "go", "mod", "verify"); e != nil {
		return nil, nil, errors.New("dependency inventory integrity verification failed")
	}
	raw, e := command(ctx, source, ToolEnvironment(), "go", "list", "-m", "-mod=readonly", "-json", "all")
	if e != nil {
		return nil, nil, e
	}
	graph := map[string]inventoryModule{}
	d := json.NewDecoder(bytes.NewReader(raw))
	mainPath := ""
	for {
		var input struct {
			Path, Version, Sum, Dir string
			Main                    bool
			Replace                 any
		}
		e = d.Decode(&input)
		m := inventoryModule{Path: input.Path, Version: input.Version, Sum: input.Sum, Dir: input.Dir, Main: input.Main, Replace: input.Replace}
		if e == io.EOF {
			break
		}
		if e != nil || m.Path == "" || m.Replace != nil || len(graph) >= 256 {
			return nil, nil, rejected
		}
		if _, ok := graph[m.Path]; ok {
			return nil, nil, rejected
		}
		if m.Main {
			if mainPath != "" || m.Dir != source || m.Version != "" || m.Sum != "" {
				return nil, nil, rejected
			}
			mainPath = m.Path
		}
		graph[m.Path] = m
	}
	if mainPath == "" {
		return nil, nil, rejected
	}
	expected := preparedInventoryPaths("")
	if len(binaries) != len(expected) {
		return nil, nil, rejected
	}
	shipped := map[string]bool{mainPath: true}
	for _, id := range keys(expected) {
		path, ok := binaries[id]
		parts := strings.Split(strings.TrimPrefix(id, "server-"), "-")
		if !ok || !filepath.IsAbs(path) || len(parts) != 2 || verifyBinary(path, commit, parts[0], parts[1]) != nil {
			return nil, nil, errors.New("distributed binary identity missing or invalid")
		}
		info, e := buildinfo.ReadFile(path)
		if e != nil || info.Main.Path != mainPath || info.Main.Version == "" || info.Main.Sum != "" || info.Main.Replace != nil || len(info.Deps) > 256 {
			return nil, nil, rejected
		}
		main := graph[mainPath]
		if main.BinaryVersion != "" && main.BinaryVersion != info.Main.Version {
			return nil, nil, errors.New("distributed main module versions conflict")
		}
		main.BinaryVersion = info.Main.Version
		graph[mainPath] = main
		seen := map[string]bool{}
		for _, dep := range info.Deps {
			m, ok := graph[dep.Path]
			if dep.Replace != nil || !ok || m.Main || dep.Version == "" || dep.Version != m.Version || dep.Sum == "" || dep.Sum != m.Sum || seen[dep.Path] {
				return nil, nil, errors.New("distributed module does not match locked graph")
			}
			seen[dep.Path] = true
			shipped[dep.Path] = true
		}
	}
	cacheRaw, e := command(ctx, source, ToolEnvironment(), "go", "env", "GOMODCACHE")
	if e != nil {
		return nil, nil, e
	}
	cache := strings.TrimSpace(string(cacheRaw))
	if !canonicalDirectory(cache) {
		return nil, nil, rejected
	}
	sums, e := lockedModuleSums(source)
	if e != nil {
		return nil, nil, e
	}
	modules := []inventoryModule{}
	licenses := map[string]map[string]string{}
	total := 0
	for _, path := range keys(graph) {
		m := graph[path]
		m.Distributed = shipped[path]
		if !m.Main && !m.Distributed {
			m.Sum = sums[m.Path+" "+m.Version]
		}
		modules = append(modules, m)
		if !m.Distributed {
			continue
		}
		var name string
		var b []byte
		if m.Main {
			name = "LICENSE"
			b, e = ReadFile(filepath.Join(source, name), 1<<20)
		} else {
			if sums[m.Path+" "+m.Version] != m.Sum {
				return nil, nil, errors.New("distributed module checksum is not locked")
			}
			name, b, e = verifiedModuleLicense(cache, m)
		}
		if e != nil || len(b) == 0 {
			return nil, nil, errors.New("distributed module original license missing or invalid")
		}
		total += len(b)
		if total > 8<<20 {
			return nil, nil, rejected
		}
		licenses[m.Path+"/"+name] = map[string]string{"sha256": Digest(b), "text": string(b)}
	}
	after, e := inventoryLocks(source)
	if e != nil || before != after {
		return nil, nil, errors.New("dependency locks changed during inventory")
	}
	return modules, licenses, nil
}

func canonicalDirectory(path string) bool {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil || resolved != path {
		return false
	}
	st, e := os.Stat(path)
	return e == nil && st.IsDir()
}

func inventoryLocks(source string) ([2]string, error) {
	var hashes [2]string
	for i, name := range []string{"go.mod", "go.sum"} {
		b, e := ReadFile(filepath.Join(source, name), 4<<20)
		if os.IsNotExist(e) && name == "go.sum" {
			hashes[i] = "absent"
			continue
		}
		// ReadFile deliberately returns rejected for absent files; stat distinguishes
		// the legitimate dependency-free fixture without accepting other read errors.
		if e != nil {
			if _, se := os.Lstat(filepath.Join(source, name)); os.IsNotExist(se) && name == "go.sum" {
				hashes[i] = "absent"
				continue
			}
			return hashes, e
		}
		hashes[i] = Digest(b)
	}
	return hashes, nil
}

func lockedModuleSums(source string) (map[string]string, error) {
	sums := map[string]string{}
	b, e := ReadFile(filepath.Join(source, "go.sum"), 4<<20)
	if e != nil {
		if _, se := os.Lstat(filepath.Join(source, "go.sum")); os.IsNotExist(se) {
			return sums, nil
		}
		return nil, e
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 {
			return nil, rejected
		}
		key := f[0] + " " + f[1]
		if old, ok := sums[key]; ok && old != f[2] {
			return nil, rejected
		}
		sums[key] = f[2]
	}
	return sums, nil
}

// Go cache escaping is defined for ASCII capitals. Graph paths/versions must
// also be safe relative names before they are joined to an authorized cache.
func escapeModuleName(name string) (string, error) {
	if !safeRelative(name) || strings.ContainsAny(name, "!\r\n@") {
		return "", rejected
	}
	var b strings.Builder
	for _, r := range name {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + 'a' - 'A')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String(), nil
}

// Verify the original ZIP's Go h1 checksum directly against go.sum/build info,
// without trusting a mutable .ziphash sidecar. The Go Hash1 format is
// documented in GOROOT/src/cmd/vendor/golang.org/x/mod/sumdb/dirhash/hash.go:
// SHA256 of sorted "hex(SHA256(file))  zip-entry-name\n" lines, base64 with h1:. Every extracted file is compared
// with that ZIP, including the license. Never join an empty/relative module Dir.
func verifiedModuleLicense(cache string, m inventoryModule) (string, []byte, error) {
	path, e := escapeModuleName(m.Path)
	if e != nil {
		return "", nil, e
	}
	version, e := escapeModuleName(m.Version)
	if e != nil {
		return "", nil, e
	}
	expected := filepath.Join(cache, filepath.FromSlash(path+"@"+version))
	if m.Dir != expected || !canonicalDirectory(m.Dir) {
		return "", nil, rejected
	}
	zipPath := filepath.Join(cache, "cache", "download", filepath.FromSlash(path), "@v", version+".zip")
	zipParent := filepath.Dir(zipPath)
	if !canonicalDirectory(zipParent) {
		return "", nil, rejected
	}
	raw, e := ReadFile(zipPath, 128<<20)
	if e != nil {
		return "", nil, e
	}
	z, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if e != nil || len(z.File) > 50000 {
		return "", nil, rejected
	}
	files := map[string]*zip.File{}
	prefix := m.Path + "@" + m.Version + "/"
	var total uint64
	for _, f := range z.File {
		rel := strings.TrimPrefix(f.Name, prefix)
		if !strings.HasPrefix(f.Name, prefix) || !safeRelative(rel) || strings.ContainsAny(rel, "\r\n") || f.Mode()&os.ModeSymlink != 0 || f.UncompressedSize64 > 32<<20 {
			return "", nil, rejected
		}
		if _, ok := files[f.Name]; ok {
			return "", nil, rejected
		}
		total += f.UncompressedSize64
		if total > 256<<20 {
			return "", nil, rejected
		}
		files[f.Name] = f
	}
	h := sha256.New()
	originals := map[string][]byte{}
	for _, name := range keys(files) {
		f := files[name]
		r, e := f.Open()
		if e != nil {
			return "", nil, e
		}
		b, e := io.ReadAll(io.LimitReader(r, 32<<20+1))
		ce := r.Close()
		if e != nil || ce != nil || uint64(len(b)) != f.UncompressedSize64 {
			return "", nil, rejected
		}
		fmt.Fprintf(h, "%s  %s\n", Digest(b), name)
		rel := strings.TrimPrefix(name, prefix)
		extracted := filepath.Join(m.Dir, filepath.FromSlash(rel))
		if !canonicalDirectory(filepath.Dir(extracted)) {
			return "", nil, rejected
		}
		actual, e := ReadFile(extracted, 32<<20)
		if e != nil || !bytes.Equal(actual, b) {
			return "", nil, rejected
		}
		for _, license := range []string{"LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "LICENCE"} {
			if rel == license {
				originals[license] = b
			}
		}
	}
	if "h1:"+base64.StdEncoding.EncodeToString(h.Sum(nil)) != m.Sum {
		return "", nil, errors.New("original module archive checksum mismatch")
	}
	for _, name := range []string{"LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "LICENCE"} {
		if b, ok := originals[name]; ok && len(b) > 0 && len(b) <= 1<<20 {
			return name, b, nil
		}
	}
	return "", nil, rejected
}
