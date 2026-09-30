package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDependencyTreesExcludedWithoutRelaxingProjectChecks(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	// Copy only the required project files; third-party dependencies are synthetic.
	files := []string{"go.mod", "README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md", "docs/engineering/standards.md", "docs/engineering/configuration.md", "docs/engineering/docker-release.md", "docs/engineering/verification.md"}
	// Documentation fixtures need no incidental links to unrelated repository files.
	fixture := map[string][]byte{}
	for _, p := range files {
		b, e := os.ReadFile(filepath.Join(root, p))
		if e != nil {
			t.Fatal(e)
		}
		if strings.HasSuffix(p, ".md") && !strings.HasSuffix(p, "spec.md") {
			b = []byte("Fixture artifact\n")
		}
		if strings.HasSuffix(p, "spec.md") {
			var rows []string
			for _, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(line, "- **FR-") {
					rows = append(rows, line)
				}
			}
			b = []byte(strings.Join(rows, "\n"))
		}
		fixture[p] = b
	}
	for p, b := range adminFixtureFiles(t, root) {
		fixture[p] = b
	}
	for _, tc := range []struct{ name, path, body, want string }{
		{"dependencies", "", "", ""},
		{"admin-stale", "web/admin/src/App.tsx", "export {}\n", adminStale},
		{"project-link", "docs/real.md", "[missing](absent.md)", "broken local link"},
		{"project-go", "project.go", "package main\nfunc x( ){ }\n", "run gofmt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			write := func(p string, b []byte) {
				t.Helper()
				if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(p, b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			for p, b := range fixture {
				write(p, b)
			}
			for _, base := range []string{"node_modules/incomplete", "docs/nested/node_modules/incomplete"} {
				write(base+"/README.md", []byte("[upstream test](./test/index.js)\n"))
				write(base+"/unformatted.go", []byte("this is not Go source\n"))
			}
			if tc.path != "" {
				write(tc.path, []byte(tc.body))
			}
			e := check()
			if tc.want == "" {
				if e != nil {
					t.Fatal(e)
				}
			} else if e == nil || !strings.Contains(e.Error(), tc.want) {
				t.Fatalf("wanted %q, got %v", tc.want, e)
			}
		})
	}
}

// adminFixtureFiles copies the checkout's committed admin build inputs and
// outputs, as named by its Node-written manifest, keyed by repository path.
func adminFixtureFiles(t *testing.T, root string) map[string][]byte {
	t.Helper()
	dist := filepath.Join(root, filepath.FromSlash(adminDistDir))
	raw, err := os.ReadFile(filepath.Join(dist, adminManifestName))
	if err != nil {
		t.Fatal(err)
	}
	var manifest adminManifest
	if err = json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{adminDistDir + "/" + adminManifestName: raw}
	for _, f := range manifest.Source.Files {
		files[f.Path] = nil
	}
	for _, a := range manifest.Artifacts {
		files[adminDistDir+"/"+a.Path] = nil
	}
	for p := range files {
		if files[p] != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		files[p] = b
	}
	return files
}

func writeFixture(t *testing.T, files map[string][]byte) {
	t.Helper()
	for p, b := range files {
		path := filepath.FromSlash(p)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestAdminAssetsMatchNodeManifest binds the Go digest to the manifest the
// Node build actually wrote for this checkout.
func TestAdminAssetsMatchNodeManifest(t *testing.T) {
	t.Chdir("../..")
	if err := checkAdminAssets(); err != nil {
		t.Fatal(err)
	}
}

// TestAdminSourceDigestIndependentInventory pins the digest format with an
// explicit sha256sum-style text, including full-path byte ordering ("a-b.ts"
// sorts before "a/b.ts" although directory listing order is the reverse) and
// the hidden/node_modules exclusions.
func TestAdminSourceDigestIndependentInventory(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFixture(t, map[string][]byte{
		"package.json":                          []byte("{}\n"),
		"package-lock.json":                     []byte("lock\n"),
		"web/admin/a/b.ts":                      []byte("nested\n"),
		"web/admin/a-b.ts":                      []byte("dash\n"),
		"web/admin/src/App.tsx":                 []byte("app\r\n\x00"),
		"web/admin/.env.local":                  []byte("excluded\n"),
		"web/admin/.cache/x.json":               []byte("excluded\n"),
		"web/admin/node_modules/pkg/index.js":   []byte("excluded\n"),
		"web/admin/src/node_modules/pkg/a.js":   []byte("excluded\n"),
		"web/unrelated.ts":                      []byte("excluded\n"),
		"internal/admin/assets/dist/index.html": []byte("excluded\n"),
	})
	line := func(path, content string) string {
		return fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(content)), path)
	}
	text := line("package-lock.json", "lock\n") + line("package.json", "{}\n") + line("web/admin/a-b.ts", "dash\n") + line("web/admin/a/b.ts", "nested\n") + line("web/admin/src/App.tsx", "app\r\n\x00")
	files, digest, err := adminSourceDigest()
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%x", sha256.Sum256([]byte(text))); digest != want {
		t.Fatalf("digest=%s independent expected=%s", digest, want)
	}
	if len(files) != 5 || files[2].Path != "web/admin/a-b.ts" || files[3].Path != "web/admin/a/b.ts" {
		t.Fatalf("inventory %v", files)
	}
}

func TestAdminAssetsStaleAndTampered(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	base := adminFixtureFiles(t, root)
	var app, js string
	for p := range base {
		if strings.HasPrefix(p, "web/admin/src/") && app == "" {
			app = p
		}
		if strings.HasPrefix(p, adminDistDir+"/assets/") && strings.HasSuffix(p, ".js") {
			js = p
		}
	}
	if app == "" || js == "" {
		t.Fatal("fixture lacks admin sources or bundle")
	}
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T)
		want   string
	}{
		{"fresh", func(*testing.T) {}, ""},
		{"ignored-hidden-and-dependencies", func(t *testing.T) {
			writeFixture(t, map[string][]byte{"web/admin/.vite/cache.json": []byte("{}"), "web/admin/node_modules/x/index.js": []byte("x"), "web/other.ts": []byte("x")})
		}, ""},
		{"changed-source", func(t *testing.T) {
			writeFixture(t, map[string][]byte{app: append(append([]byte{}, base[app]...), '\n')})
		}, adminStale + " (changed source " + app + ")"},
		{"new-source", func(t *testing.T) { writeFixture(t, map[string][]byte{"web/admin/src/new.ts": []byte("export {}\n")}) }, adminStale + " (new source web/admin/src/new.ts)"},
		{"removed-source", func(t *testing.T) {
			if err := os.Remove(filepath.FromSlash(app)); err != nil {
				t.Fatal(err)
			}
		}, adminStale + " (removed source " + app + ")"},
		{"changed-lockfile", func(t *testing.T) { writeFixture(t, map[string][]byte{"package-lock.json": []byte("{}\n")}) }, adminStale + " (changed source package-lock.json)"},
		{"tampered-bundle", func(t *testing.T) { writeFixture(t, map[string][]byte{js: []byte("tampered")}) }, "artifact assets/"},
		{"unlisted-build-file", func(t *testing.T) { writeFixture(t, map[string][]byte{adminDistDir + "/assets/extra.js": []byte("x")}) }, "unlisted build file assets/extra.js"},
		{"missing-manifest", func(t *testing.T) {
			if err := os.Remove(filepath.FromSlash(adminDistDir + "/" + adminManifestName)); err != nil {
				t.Fatal(err)
			}
		}, adminStale},
		{"symlink", func(t *testing.T) {
			if err := os.Symlink("App.tsx", filepath.FromSlash("web/admin/src/link.tsx")); err != nil {
				t.Skip("symbolic links unavailable:", err)
			}
		}, "symbolic link not allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			writeFixture(t, base)
			tc.mutate(t)
			err := checkAdminAssets()
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("wanted %q, got %v", tc.want, err)
			}
		})
	}
}
