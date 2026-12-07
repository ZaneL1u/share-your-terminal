package candidate

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// This is an actual Go module/proxy fixture, never a product candidate. The Go
// tool independently supplies the expected h1 values and writes real build info.
func TestModuleInventoryLinkedClosureAndColdGraph(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	root := t.TempDir()
	// macOS temporary roots may contain /var aliases; authorize canonical paths.
	root, e := filepath.EvalSymlinks(root)
	if e != nil {
		t.Fatal(e)
	}
	source := filepath.Join(root, "source")
	cache := filepath.Join(root, "cache")
	proxy := filepath.Join(root, "proxy")
	for _, p := range []string{source, cache, proxy} {
		if e = os.MkdirAll(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	t.Cleanup(func() {
		filepath.WalkDir(cache, func(p string, d os.DirEntry, e error) error {
			if e == nil && d.IsDir() {
				_ = os.Chmod(p, 0700)
			}
			return nil
		})
	})
	t.Setenv("GOMODCACHE", cache)
	t.Setenv("GOPROXY", fileURL(proxy))
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("PATH", filepath.Join(runtime.GOROOT(), "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	put := func(path, text string) {
		t.Helper()
		if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(path, []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	usedLicense := "BSD fixture dependency original license\n"
	for _, module := range []string{"used", "unused"} {
		dir := filepath.Join(proxy, "fixture.example", module, "@v")
		mod := "module fixture.example/" + module + "\n\ngo 1.26.11\n"
		put(filepath.Join(dir, "v1.0.0.mod"), mod)
		put(filepath.Join(dir, "v1.0.0.info"), `{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}`)
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		license := usedLicense
		if module == "unused" {
			license = "UNUSED original license must never enter distribution inventory\n"
		}
		for _, name := range []string{"go.mod", "module.go", "LICENSE"} {
			content := mod
			if name == "module.go" {
				content = "package " + module + "\nfunc Value() string {return \"synthetic\"}\n"
			}
			if name == "LICENSE" {
				content = license
			}
			w, e := z.Create("fixture.example/" + module + "@v1.0.0/" + name)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = w.Write([]byte(content)); e != nil {
				t.Fatal(e)
			}
		}
		if e = z.Close(); e != nil {
			t.Fatal(e)
		}
		put(filepath.Join(dir, "v1.0.0.zip"), b.String())
	}
	put(filepath.Join(source, "go.mod"), "module fixture.example/main\n\ngo 1.26.11\n\nrequire (\nfixture.example/used v1.0.0\nfixture.example/unused v1.0.0\n)\n")
	put(filepath.Join(source, "LICENSE"), "MIT main project license MUST NOT fill third-party gaps\n")
	for _, name := range []string{"syt", "syt-server"} {
		put(filepath.Join(source, "cmd", name, "main.go"), "package main\nimport (\"fmt\";\"fixture.example/used\")\nfunc main(){fmt.Println(used.Value())}\n")
	}
	run := func(name string, args ...string) []byte {
		t.Helper()
		b, e := command(ctx, source, ToolEnvironment(), name, args...)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	run("go", "mod", "download", "all")
	// Retain go.mod checksums while removing the unshipped full-zip checksum.
	sumPath := filepath.Join(source, "go.sum")
	sumBytes, e := os.ReadFile(sumPath)
	if e != nil {
		t.Fatal(e)
	}
	var lines []string
	for _, line := range strings.Split(string(sumBytes), "\n") {
		if !strings.HasPrefix(line, "fixture.example/unused v1.0.0 h1:") {
			lines = append(lines, line)
		}
	}
	put(sumPath, strings.Join(lines, "\n"))
	unusedDir := filepath.Join(cache, "fixture.example", "unused@v1.0.0")
	if e = os.Chmod(unusedDir, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.RemoveAll(unusedDir); e != nil {
		t.Fatal(e)
	}
	for _, suffix := range []string{"zip", "ziphash"} {
		if e = os.Remove(filepath.Join(cache, "cache/download/fixture.example/unused/@v/v1.0.0."+suffix)); e != nil {
			t.Fatal(e)
		}
	}
	env := append(ToolEnvironment(), "GIT_AUTHOR_NAME=Fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid", "GIT_COMMITTER_NAME=Fixture", "GIT_COMMITTER_EMAIL=fixture@example.invalid", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	for _, args := range [][]string{{"init", "--quiet"}, {"add", "--all"}, {"-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "synthetic inventory fixture"}} {
		if _, e = command(ctx, source, env, "git", args...); e != nil {
			t.Fatal(e)
		}
	}
	commit := strings.TrimSpace(string(run("git", "rev-parse", "HEAD")))
	before, e := Snapshot(ctx, source, commit)
	if e != nil {
		t.Fatal(e)
	}
	out := filepath.Join(root, "binaries")
	if e = os.Mkdir(out, 0700); e != nil {
		t.Fatal(e)
	}
	paths := preparedInventoryPaths(out)
	for _, id := range keys(paths) {
		parts := strings.Split(strings.TrimPrefix(id, "server-"), "-")
		pkg := "./cmd/syt"
		if strings.HasPrefix(id, "server-") {
			pkg = "./cmd/syt-server"
		}
		path := paths[id]
		buildPath := path
		if parts[0] == "windows" {
			buildPath = path + ".raw"
		}
		if _, e = command(ctx, source, append(ToolEnvironment(), "GOOS="+parts[0], "GOARCH="+parts[1]), "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=true", "-ldflags=-s -w", "-o", buildPath, pkg); e != nil {
			t.Fatal(e)
		}
		if parts[0] == "windows" {
			if e = AddWindowsVersion(buildPath, path, parts[1], "0.0.0-fixture"); e != nil {
				t.Fatal(e)
			}
		}
	}
	graph, licenses, e := goModuleInventory(ctx, source, commit, paths)
	if e != nil {
		t.Fatal(e)
	}
	if len(graph) != 3 || len(licenses) != 2 || licenses["fixture.example/used/LICENSE"]["text"] != usedLicense || licenses["fixture.example/used/LICENSE"]["sha256"] != Digest([]byte(usedLicense)) {
		t.Fatalf("unexpected closure: %+v %+v", graph, licenses)
	}
	var used inventoryModule
	for _, m := range graph {
		if m.Path == "fixture.example/unused" && (m.Distributed || m.Dir != "") {
			t.Fatalf("cold unused node: %+v", m)
		}
		if m.Path == "fixture.example/used" {
			used = m
			if !m.Distributed {
				t.Fatal("linked module absent")
			}
		}
	}
	cold, _ := json.Marshal(graph)
	// Download unused source into an independent module so fixture locks stay fixed.
	warm := filepath.Join(root, "warm")
	put(filepath.Join(warm, "go.mod"), "module fixture.example/warm\n\ngo 1.26.11\n")
	if _, e = command(ctx, warm, ToolEnvironment(), "go", "mod", "download", "fixture.example/unused@v1.0.0"); e != nil {
		t.Fatal(e)
	}
	warmGraph, warmLicenses, e := goModuleInventory(ctx, source, commit, paths)
	if e != nil {
		t.Fatal(e)
	}
	warmed, _ := json.Marshal(warmGraph)
	warmBytes, _ := json.Marshal(warmLicenses)
	coldBytes, _ := json.Marshal(licenses)
	if !bytes.Equal(cold, warmed) || !bytes.Equal(warmBytes, coldBytes) {
		t.Fatal("cache warmth changed declared graph/distribution licenses")
	}
	t.Chdir(source) // A cwd MIT must never satisfy a third-party license.
	for _, dir := range []string{"", ".", source, filepath.Join(cache, "fixture.example/unused@v1.0.0")} {
		m := used
		m.Dir = dir
		if _, _, e = verifiedModuleLicense(cache, m); e == nil {
			t.Fatalf("unauthorized Dir accepted: %q", dir)
		}
	}
	symlinkDir := filepath.Join(root, "used-link")
	if e = os.Symlink(used.Dir, symlinkDir); e != nil {
		t.Fatal(e)
	}
	symlinkModule := used
	symlinkModule.Dir = symlinkDir
	if _, _, e = verifiedModuleLicense(cache, symlinkModule); e == nil {
		t.Fatal("symlink module directory accepted")
	}
	missingModule := used
	missingModule.Dir = filepath.Join(cache, "missing@v1.0.0")
	if _, _, e = verifiedModuleLicense(cache, missingModule); e == nil {
		t.Fatal("missing distributed directory accepted")
	}
	for _, change := range []string{"version", "sum"} {
		m := used
		if change == "version" {
			m.Version = "v9.0.0"
		} else {
			m.Sum = "h1:" + strings.Repeat("A", 44)
		}
		if _, _, e = verifiedModuleLicense(cache, m); e == nil {
			t.Fatal("wrong", change, "accepted")
		}
	}
	licensePath := filepath.Join(used.Dir, "LICENSE")
	if e = os.Chmod(used.Dir, 0700); e != nil {
		t.Fatal(e)
	}
	original, e := os.ReadFile(licensePath)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(licensePath, 0600); e != nil {
		t.Fatal(e)
	}
	put(licensePath, "MIT main project license MUST NOT fill third-party gaps\n")
	if _, _, e = verifiedModuleLicense(cache, used); e == nil {
		t.Fatal("tampered extracted license accepted")
	}
	if _, _, e = goModuleInventory(ctx, source, commit, paths); e == nil {
		t.Fatal("tampered module accepted")
	}
	if e = os.Remove(licensePath); e != nil {
		t.Fatal(e)
	}
	if _, _, e = verifiedModuleLicense(cache, used); e == nil {
		t.Fatal("main LICENSE masked missing dependency license")
	}
	put(licensePath, string(original))
	// A missing real distributed archive is an explicit failure, even with source
	// and build-info sums available. No fetching or cwd fallback is attempted.
	zipPath := filepath.Join(cache, "cache/download/fixture.example/used/@v/v1.0.0.zip")
	zipBytes, e := os.ReadFile(zipPath)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(zipPath); e != nil {
		t.Fatal(e)
	}
	if _, _, e = goModuleInventory(ctx, source, commit, paths); e == nil {
		t.Fatal("missing shipped original archive accepted")
	}
	put(zipPath, "not a module ZIP")
	if _, _, e = verifiedModuleLicense(cache, used); e == nil {
		t.Fatal("tampered original ZIP accepted")
	}
	put(zipPath, string(zipBytes))
	m := used
	m.Sum = "h1:" + strings.Repeat("B", 44)
	if _, _, e = verifiedModuleLicense(cache, m); e == nil {
		t.Fatal("wrong independent archive checksum accepted")
	}
	saved := paths["linux-amd64"]
	delete(paths, "linux-amd64")
	if _, _, e = goModuleInventory(ctx, source, commit, paths); e == nil {
		t.Fatal("missing final binary accepted")
	}
	paths["linux-amd64"] = saved
	final, e := os.ReadFile(saved)
	if e != nil {
		t.Fatal(e)
	}
	put(saved, "changed artifact")
	if _, _, e = goModuleInventory(ctx, source, commit, paths); e == nil {
		t.Fatal("mutated final artifact accepted")
	}
	put(saved, string(final))
	// Rewriting the locked graph version cannot reuse old final binary provenance.
	modPath := filepath.Join(source, "go.mod")
	mod, e := os.ReadFile(modPath)
	if e != nil {
		t.Fatal(e)
	}
	put(modPath, strings.Replace(string(mod), "fixture.example/used v1.0.0", "fixture.example/used v1.1.0", 1))
	if _, _, e = goModuleInventory(ctx, source, commit, paths); e == nil {
		t.Fatal("binary/graph version conflict accepted")
	}
	put(modPath, string(mod))
	lockedSum, e := os.ReadFile(sumPath)
	if e != nil {
		t.Fatal(e)
	}
	put(sumPath, strings.Replace(string(lockedSum), used.Sum, "h1:"+strings.Repeat("A", 43)+"=", 1))
	if _, _, e = goModuleInventory(ctx, source, commit, paths); e == nil {
		t.Fatal("wrong locked module digest accepted")
	}
	put(sumPath, string(lockedSum))
	after, e := Snapshot(ctx, source, commit)
	if e != nil || !equalSource(before, after) {
		t.Fatal("inventory/probes changed source or locks", e)
	}
}

func TestModuleInventoryFrozenRecordMutation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	parent := t.TempDir()
	if e := os.Chmod(parent, 0700); e != nil {
		t.Fatal(e)
	}
	root, e := filepath.Abs("../../..")
	if e != nil {
		t.Fatal(e)
	}
	dir, e := CreateFixture(ctx, root, parent, "module-final-bytes", strings.Repeat("a", 64), EnvironmentDigest())
	if e != nil {
		t.Fatal(e)
	}
	r, e := Load(ctx, dir, false)
	if e != nil {
		t.Fatal(e)
	}
	sbomPath := filepath.Join(dir, "sbom.json")
	original, e := os.ReadFile(sbomPath)
	if e != nil {
		t.Fatal(e)
	}
	changed := bytes.Replace(original, []byte(`"distributed": true`), []byte(`"distributed": false`), 1)
	if bytes.Equal(changed, original) {
		t.Fatal("expected explicit distributed graph metadata")
	}
	if e = os.WriteFile(sbomPath, changed, 0600); e != nil {
		t.Fatal(e)
	}
	if VerifyRecord(ctx, dir, r, false) == nil {
		t.Fatal("frozen inventory mutation accepted")
	}
	if e = os.WriteFile(sbomPath, original, 0600); e != nil {
		t.Fatal(e)
	}
	binary := filepath.Join(dir, r.Artifacts[0].Binary)
	b, e := os.ReadFile(binary)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(binary, append(b, []byte("post-freeze change")...), 0600); e != nil {
		t.Fatal(e)
	}
	if VerifyRecord(ctx, dir, r, false) == nil {
		t.Fatal("final artifact mutation accepted")
	}
}

func TestModuleInventorySigningSelection(t *testing.T) {
	dir := t.TempDir()
	for _, id := range []string{"server-linux-amd64", "server-linux-arm64", "linux-amd64", "linux-arm64", "unknown", "windows-x86"} {
		if _, e := signingInventoryPaths(dir, map[string]SigningImport{id: {Binary: filepath.Join(dir, "unused-import")}}); e == nil {
			t.Fatalf("unused signing key accepted: %s", id)
		}
	}
	expected := preparedInventoryPaths(dir)
	for _, id := range []string{"darwin-amd64", "darwin-arm64", "windows-amd64", "windows-arm64"} {
		signed := filepath.Join(dir, "signed-"+id)
		paths, e := signingInventoryPaths(dir, map[string]SigningImport{id: {Binary: signed}})
		if e != nil || len(paths) != 8 || paths[id] != signed {
			t.Fatalf("final signed client not selected: %s %v", id, e)
		}
		for other, path := range expected {
			if other != id && paths[other] != path {
				t.Fatal("signing selection changed another artifact")
			}
		}
	}
}

// fileURL renders an absolute local path as a file:// URL the Go command
// accepts on every OS: Windows drive paths need a leading slash (file:///C:/x).
func fileURL(path string) string {
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return "file://" + p
}
