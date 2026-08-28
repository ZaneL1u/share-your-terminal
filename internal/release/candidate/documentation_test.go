package candidate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDocumentationNoticesClosedInventory(t *testing.T) {
	source := t.TempDir()
	notice, e := ReadFile(filepath.Join("../../..", vitepressNoticePath), 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.MkdirAll(filepath.Join(source, "docs/release/licenses"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(source, vitepressNoticePath), notice, 0600); e != nil {
		t.Fatal(e)
	}
	packages := map[string]any{"": map[string]any{}, "node_modules/vitepress": map[string]any{"version": "2.0.0-alpha.20", "integrity": "synthetic", "license": "MIT"}, "node_modules/vue": map[string]any{"version": "3.5.44", "integrity": "synthetic", "license": "MIT"}, "node_modules/optional-fixture": map[string]any{"version": "1.0.0", "integrity": "synthetic", "license": "MIT", "optional": true}}
	raw, _ := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": packages})
	if e = os.WriteFile(filepath.Join(source, "package-lock.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	modules := filepath.Join(source, "node_modules")
	for _, name := range []string{"vitepress", "vue"} {
		dir := filepath.Join(modules, name)
		if e = os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
		version := "3.5.44"
		if name == "vitepress" {
			version = "2.0.0-alpha.20"
		}
		manifest, _ := json.Marshal(map[string]string{"name": name, "version": version})
		if e = os.WriteFile(filepath.Join(dir, "package.json"), manifest, 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("MIT License\nCopyright isolated fixture\n"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	inventory, e := InspectDocumentation(source, modules)
	if e != nil {
		t.Fatal(e)
	}
	if len(inventory.Dependencies) != 3 || inventory.BundledNoticeSHA256 != vitepressNoticeSHA256 || !strings.Contains(inventory.NoticeTexts["vitepress@2.0.0-alpha.20/bundled-third-party-notices"], "SIL OPEN FONT LICENSE") {
		t.Fatal("bundled font/code notices or explicit optional inventory missing")
	}
	if e = os.Remove(filepath.Join(modules, "vue/LICENSE")); e != nil {
		t.Fatal(e)
	}
	if _, e = InspectDocumentation(source, modules); e == nil {
		t.Fatal("missing actual npm notice accepted")
	}
}
func TestDocumentationInstalledInventory(t *testing.T) {
	modules := os.Getenv("SYT_RELEASE_DOC_MODULES_TEST")
	if modules == "" {
		t.Log("installed documentation closure audit not selected; isolated inventory contract runs by default")
		return
	}
	source, e := filepath.Abs("../../..")
	if e != nil {
		t.Fatal(e)
	}
	inventory, e := InspectDocumentation(source, modules)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(inventory)
	if e != nil {
		t.Fatal(e)
	}
	t.Log("explicit installed npm inventory", len(inventory.Dependencies), "components", len(inventory.NoticeTexts), "notices", len(raw), "serialized bytes; includes pinned VitePress bundled fonts/code")
}

func TestPinnedDocumentationNoticeMappings(t *testing.T) {
	for key, mapping := range pinnedDocumentationNotices {
		t.Run(key, func(t *testing.T) {
			at := strings.LastIndex(key, "@")
			name, version := key[:at], key[at+1:]
			locked := npmLocked{Version: version, Integrity: mapping.Integrity, License: mapping.License}
			check := func(source string, p npmLocked) error {
				inventory := DocumentationInventory{NoticeTexts: map[string]string{}}
				component := DocumentationDependency{Notices: map[string]string{}, NoticeSources: map[string]string{}}
				var total int64
				err := addPinnedNotices(source, name, p, &component, &inventory, &total)
				if err == nil && (len(component.Notices) != len(mapping.Notices) || len(component.NoticeSources) != len(mapping.Notices) || total == 0) {
					t.Fatal("incomplete upstream provenance")
				}
				return err
			}
			if err := check("../../..", locked); err != nil {
				t.Fatal(err)
			}
			changed := locked
			changed.Version += "-unreviewed"
			if check("../../..", changed) == nil {
				t.Fatal("unreviewed version accepted")
			}
			changed = locked
			changed.Integrity = "sha512-unreviewed"
			if check("../../..", changed) == nil {
				t.Fatal("unreviewed archive accepted")
			}
			changed = locked
			changed.License = "unreviewed"
			if check("../../..", changed) == nil {
				t.Fatal("wrong license accepted")
			}
			source := t.TempDir()
			dir := filepath.Join(source, "docs/release/licenses")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			for _, notice := range mapping.Notices {
				if err := os.WriteFile(filepath.Join(dir, notice.File), []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if check(source, locked) == nil {
				t.Fatal("tampered notice accepted")
			}
			if check(t.TempDir(), locked) == nil {
				t.Fatal("absent notice accepted")
			}
		})
	}
}
