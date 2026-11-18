package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func frozenFixture(t *testing.T) (string, checkresult.FrozenContext, []string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "source")
	if e := controller.PrivateDirectory(root); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module frozen\n"), 0600); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(filepath.Join(root, "go.mod"))
	if e != nil {
		t.Fatal(e)
	}
	c := checkresult.FrozenContext{Version: 1, Phase: "P02", Commit: "0123456789012345678901234567890123456789", Source: checkresult.PS7Digest([]byte("validated producer manifest")), Root: root, Files: []checkresult.FrozenFile{{Path: "go.mod", SHA256: checkresult.PS7Digest([]byte("module frozen\n")), Size: 14, Mode: uint32(info.Mode().Perm())}}}
	c.Inventory = checkresult.FrozenInventoryDigest(c.Files)
	dir := filepath.Join(t.TempDir(), "evidence")
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	raw, e := checkresult.EncodeFrozenContext(c)
	if e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(dir, "source.json")
	if e = controller.WritePrivateEvidence(file, raw); e != nil {
		t.Fatal(e)
	}
	return root, c, checkresult.FrozenEnvironment(file, raw, c)
}
func frozenSetEnv(t *testing.T, env []string) {
	t.Helper()
	for _, entry := range env {
		for i := range entry {
			if entry[i] == '=' {
				t.Setenv(entry[:i], entry[i+1:])
				break
			}
		}
	}
}
func TestP07FrozenSourceInventory(t *testing.T) {
	if os.Getenv("P07_FROZEN_HELPER") == "1" {
		_, present, e := checkresult.FrozenSourceFromEnvironment(os.Getenv("P07_FROZEN_ROOT"), os.Environ())
		if e != nil || !present {
			os.Exit(97)
		}
		if !filepath.IsAbs(os.Getenv("SA_VERIFY_OUTPUT_DIR")) {
			os.Exit(98)
		}
		fmt.Fprint(os.Stdout, "frozen stdout")
		fmt.Fprint(os.Stderr, "frozen stderr")
		os.Exit(23)
	}

	for _, key := range checkresult.FrozenEnvironmentKeys {
		old, exists := os.LookupEnv(key)
		mustFrozen(t, os.Unsetenv(key))
		t.Cleanup(func() {
			if exists {
				_ = os.Setenv(key, old)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}

	t.Run("archive-without-git", func(t *testing.T) {
		root, c, env := frozenFixture(t)
		frozenSetEnv(t, env)
		got, e := p07Sources(context.Background(), root)
		if e != nil {
			t.Fatal("manifest-only archive consumer rejected:", e)
		}
		if len(got) != 1 || got["go.mod"] != c.Files[0].SHA256 {
			t.Fatal("wrong explicit source")
		}
		expected := fmt.Sprintf("%x", sha256.Sum256([]byte("go.mod\x00"+fmt.Sprintf("%x", sha256.Sum256([]byte("module frozen\n")))+"\n")))
		if p07MapDigest(got) != expected {
			t.Fatal("independent content digest stream")
		}
	})

	t.Run("git-default", func(t *testing.T) {
		root := frozenGit(t)
		got, e := p07Sources(context.Background(), root)
		if e != nil || got["tracked"] != fmt.Sprintf("%x", sha256.Sum256([]byte("tracked"))) {
			t.Fatal("real Git default", e)
		}
	})
	t.Run("invalid-explicit-no-fallback", func(t *testing.T) {
		root := frozenGit(t)
		t.Setenv("SA_FROZEN_FILE", "invalid")
		if _, e := p07Sources(context.Background(), root); e == nil {
			t.Fatal("invalid explicit context fell back to valid Git")
		}
	})
	t.Run("closed-envelope", func(t *testing.T) {
		root, c, _ := frozenFixture(t)
		raw, _ := checkresult.EncodeFrozenContext(c)
		for _, kind := range []string{"missing", "duplicate", "unknown", "phase", "invalid-phase", "commit", "root", "source", "inventory", "version", "dirty", "malformed", "trailing", "empty", "oversized"} {
			t.Run(kind, func(t *testing.T) {
				b := append([]byte(nil), raw...)
				altered := c
				switch kind {
				case "missing":
					b = []byte(strings.Replace(string(b), `"v":1,`, "", 1))
				case "duplicate":
					b = []byte(strings.Replace(string(b), `"v":1`, `"v":1,"v":1`, 1))
				case "unknown":
					b = []byte(strings.Replace(string(b), `"v":1`, `"v":1,"unknown":1`, 1))
				case "phase":
					altered.Phase = "P03"
				case "invalid-phase":
					altered.Phase = "P07"
				case "commit":
					altered.Commit = strings.Repeat("b", 40)
				case "root":
					altered.Root = filepath.Dir(root)
				case "source":
					altered.Source = strings.Repeat("b", 64)
				case "inventory":
					altered.Inventory = strings.Repeat("b", 64)
				case "version":
					altered.Version = 2
				case "dirty":
					altered.Dirty = true
				case "malformed":
					b = []byte(`{"v":`)
				case "trailing":
					b = append(b, []byte(` {}`)...)
				case "empty":
					b = nil
				case "oversized":
					if _, e := checkresult.EncodeFrozenContext(checkresult.FrozenContext{Root: strings.Repeat("x", 128<<10)}); e == nil {
						t.Fatal("oversize encoded")
					}
					return
				}
				if kind == "phase" || kind == "invalid-phase" || kind == "commit" || kind == "root" || kind == "source" || kind == "inventory" || kind == "version" || kind == "dirty" {
					b, _ = json.Marshal(altered)
				}
				env := frozenWrite(t, c, b)
				frozenReject(t, root, env)
			})
		}
		for _, env := range [][]string{{"SA_FROZEN_FILE="}, {"sa_frozen_file=x"}, {"SA_FROZEN_FILE=x", "SA_FROZEN_FILE=y"}, {"SA_FROZEN_UNKNOWN=x"}} {
			frozenReject(t, root, env)
		}
	})
	t.Run("source-and-paths", func(t *testing.T) {
		for _, kind := range []string{"duplicate", "case-collision", "unsorted", "absolute", "rooted", "drive", "UNC", "backslash", "colon", "traversal", "git", "missing", "extra", "directory", "size", "hash", "mode", "overflow", "link", "ancestor"} {
			t.Run(kind, func(t *testing.T) {
				root, c, _ := frozenFixture(t)
				switch kind {
				case "duplicate":
					c.Files = append(c.Files, c.Files[0])
				case "case-collision":
					f := c.Files[0]
					f.Path = "GO.MOD"
					c.Files = append([]checkresult.FrozenFile{f}, c.Files...)
				case "unsorted":
					f := c.Files[0]
					f.Path = "a"
					c.Files = append(c.Files, f)
				case "absolute", "rooted":
					c.Files[0].Path = "/go.mod"
				case "drive":
					c.Files[0].Path = "C:/go.mod"
				case "UNC":
					c.Files[0].Path = "//server/share"
				case "backslash":
					c.Files[0].Path = `dir\go.mod`
				case "colon":
					c.Files[0].Path = "dir:go.mod"
				case "traversal":
					c.Files[0].Path = "../go.mod"
				case "git":
					c.Files[0].Path = ".git/config"
				case "missing":
					mustFrozen(t, os.Remove(filepath.Join(root, "go.mod")))
				case "extra":
					mustFrozen(t, os.WriteFile(filepath.Join(root, "extra"), []byte("do not read"), 0600))
				case "directory":
					mustFrozen(t, os.Remove(filepath.Join(root, "go.mod")))
					mustFrozen(t, os.Mkdir(filepath.Join(root, "go.mod"), 0700))
				case "size":
					c.Files[0].Size++
				case "hash":
					c.Files[0].SHA256 = strings.Repeat("b", 64)
				case "mode":
					c.Files[0].Mode ^= 0100
				case "overflow":
					c.Files[0].Size = 1<<63 - 1
				case "link":
					frozenLeafLink(t, root)
				case "ancestor":
					frozenAncestorLink(t, root, &c)
				}
				c.Inventory = checkresult.FrozenInventoryDigest(c.Files)
				raw, _ := checkresult.EncodeFrozenContext(c)
				frozenReject(t, root, frozenWrite(t, c, raw))
			})
		}
	})
	t.Run("immutable-source", func(t *testing.T) {
		for _, kind := range []string{"bytes", "file-identity", "parent-identity", "snapshot"} {
			t.Run(kind, func(t *testing.T) {
				root, c, env := frozenFixture(t)
				files, _, e := checkresult.FrozenSourceFromEnvironment(root, env)
				if e != nil {
					t.Fatal(e)
				}
				if kind == "snapshot" {
					files[0].Path = "mutated"
					again, _, e := checkresult.FrozenSourceFromEnvironment(root, env)
					if e != nil || again[0].Path != c.Files[0].Path {
						t.Fatal("mutable returned inventory")
					}
					return
				}
				if kind == "bytes" {
					mustFrozen(t, os.WriteFile(filepath.Join(root, "go.mod"), []byte("other bytes!!!\n"), 0600))
				} else if kind == "file-identity" {
					mustFrozen(t, os.Rename(filepath.Join(root, "go.mod"), filepath.Join(filepath.Dir(root), "old-file")))
					mustFrozen(t, os.WriteFile(filepath.Join(root, "go.mod"), []byte("module frozen\n"), 0600))
				} else {
					frozenReplaceParent(t, root)
				}
				frozenReject(t, root, env)
			})
		}
	})
	t.Run("private-handoff", func(t *testing.T) {
		for _, kind := range []string{"parent-identity", "file-identity"} {
			t.Run(kind, func(t *testing.T) {
				root, c, env := frozenFixture(t)
				if _, _, e := checkresult.FrozenSourceFromEnvironment(root, env); e != nil {
					t.Fatal(e)
				}
				file := strings.TrimPrefix(env[0], "SA_FROZEN_FILE=")
				if kind == "parent-identity" {
					parent := filepath.Dir(file)
					mustFrozen(t, os.Rename(parent, parent+"-old"))
					mustFrozen(t, controller.PrivateDirectory(parent))
					mustFrozen(t, os.Rename(filepath.Join(parent+"-old", filepath.Base(file)), file))
				} else {
					mustFrozen(t, os.Rename(file, file+"-old"))
					raw, _ := checkresult.EncodeFrozenContext(c)
					mustFrozen(t, controller.WritePrivateEvidence(file, raw))
				}
				frozenReject(t, root, env)
			})
		}

		for _, directory := range []bool{false, true} {
			t.Run(fmt.Sprint(directory), func(t *testing.T) {
				root, _, env := frozenFixture(t)
				file := strings.TrimPrefix(env[0], "SA_FROZEN_FILE=")
				frozenUnsafe(t, file, directory)
				frozenReject(t, root, env)
			})
		}
	})
	t.Run("output-and-cleanup", func(t *testing.T) {
		root, _, env := frozenFixture(t)
		frozenSetEnv(t, env)
		out := filepath.Join(t.TempDir(), "output")
		childEnv := p07Env("SA_VERIFY_OUTPUT_DIR=" + out)
		settings, present, e := checkresult.FrozenSettings(childEnv)
		if e != nil || !present || len(settings) != 8 {
			t.Fatal("approved handoff lost")
		}
		if _, _, e = checkresult.FrozenSourceFromEnvironment(root, childEnv); e != nil {
			t.Fatal(e)
		}
		child := exec.Command(os.Args[0], "-test.run=^TestP07FrozenSourceInventory$")
		child.Env = append(childEnv, "P07_FROZEN_HELPER=1", "P07_FROZEN_ROOT="+root)
		var stdout, stderr bytes.Buffer
		child.Stdout = &stdout
		child.Stderr = &stderr
		childErr := child.Run()
		var exit *exec.ExitError
		if !errors.As(childErr, &exit) || exit.ExitCode() != 23 || stdout.String() != "frozen stdout" || stderr.String() != "frozen stderr" {
			t.Fatal("exact child status/output changed")
		}
		if _, e = os.Stat(filepath.Join(root, "dist")); !os.IsNotExist(e) {
			t.Fatal("source output polluted")
		}
	})
}

func frozenGit(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, args := range [][]string{{"init", "-q"}, {"config", "user.email", "fixture@example.invalid"}, {"config", "user.name", "Fixture"}} {
		c := exec.Command("git", args...)
		c.Dir = root
		if c.Run() != nil {
			t.Fatal("real git fixture unavailable")
		}
	}
	if e := os.WriteFile(filepath.Join(root, "tracked"), []byte("tracked"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, args := range [][]string{{"add", "tracked"}, {"commit", "-qm", "fixture"}} {
		c := exec.Command("git", args...)
		c.Dir = root
		if c.Run() != nil {
			t.Fatal("real git commit unavailable")
		}
	}
	return root
}
func frozenWrite(t *testing.T, c checkresult.FrozenContext, raw []byte) []string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(dir, "context.json")
	if e := controller.WritePrivateEvidence(file, raw); e != nil {
		t.Fatal(e)
	}
	return checkresult.FrozenEnvironment(file, raw, c)
}
func frozenReject(t *testing.T, root string, env []string) {
	t.Helper()
	if _, present, e := checkresult.FrozenSourceFromEnvironment(root, env); !present || e == nil {
		t.Fatal("invalid explicit context accepted")
	}
}

func mustFrozen(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
