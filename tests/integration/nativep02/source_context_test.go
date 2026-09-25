package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func clearFrozen(t *testing.T) {
	t.Helper()
	for _, key := range checkresult.FrozenEnvironmentKeys {
		old, exists := os.LookupEnv(key)
		mustContext(t, os.Unsetenv(key))
		t.Cleanup(func() {
			if exists {
				_ = os.Setenv(key, old)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}
}
func mustContext(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func contextFixture(t *testing.T, phase string) (string, manifest) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "file")
	mustContext(t, os.WriteFile(path, []byte("synthetic"), 0600))
	m := manifest{SchemaVersion: 1, Commit: strings.Repeat("a", 40), Dirty: true, Files: []sourceFile{{"file", digest([]byte("synthetic"))}}}
	if phase != "P02" {
		m.Phase = phase
	}
	if phase == "P05" || phase == "P06" {
		mustContext(t, os.Chmod(path, 0700))
	}
	return root, m
}
func TestNativeFrozenSourceContext(t *testing.T) {
	// This branch executes only in the owned exact-selector test subprocess.
	// Consume its actual working directory, never the expected root argument.
	if mode := os.Getenv("SA_NATIVE_CONTEXT_CWD_TEST"); mode != "" {
		cwd, err := os.Getwd()
		if err != nil {
			os.Exit(2)
		}
		snapshot, explicit, err := checkresult.FrozenSourceFromEnvironment(cwd, os.Environ())
		expected := os.Getenv("SA_FROZEN_ROOT")
		ok := mode == "valid" && cwd == expected && explicit && err == nil && snapshot != nil
		if mode == "wrong-directory" {
			ok = cwd != expected && explicit && err != nil && snapshot == nil
		}
		if !ok {
			os.Exit(3)
		}
		fmt.Print("native-context-cwd-ok\n")
		os.Exit(0)
	}
	clearFrozen(t)
	t.Run("system-temp-direct-child", func(t *testing.T) {
		// Match the actual native stage, not t.TempDir's extra nesting. Protect
		// the source directory before writing any staged fixture bytes.
		root, e := privateTemp()
		mustContext(t, e)
		removeSource := ownedRemoval(root)
		t.Cleanup(func() { mustContext(t, removeSource()) })
		mustContext(t, controller.CheckDirectory(root))
		rel, e := filepath.Rel(root, os.TempDir())
		mustContext(t, e)
		if rel != ".." {
			t.Fatal("fixture must be a direct child of system temp")
		}
		path := filepath.Join(root, "file")
		content := []byte("synthetic direct-child stage")
		mustContext(t, os.WriteFile(path, content, 0600))
		rootInfo, e := nativeContextIdentity(root)
		mustContext(t, e)
		fileInfo, e := nativeContextIdentity(path)
		mustContext(t, e)
		m := manifest{SchemaVersion: 1, Commit: strings.Repeat("a", 40), Dirty: true, Files: []sourceFile{{"file", digest(content)}}}
		mustContext(t, verify(root, m))
		mustContext(t, rejectExtraSource(root, m))
		n, e := newNativeFrozenContext(root, m)
		mustContext(t, e)
		closed := false
		t.Cleanup(func() {
			if !closed {
				mustContext(t, n.close())
			}
		})
		mustContext(t, n.verify())
		mustContext(t, controller.CheckDirectory(n.dir))
		mustContext(t, controller.CheckDirectory(n.output))
		_, e = controller.ReadPrivateEvidence(n.file)
		mustContext(t, e)
		physicalRoot, e := filepath.EvalSymlinks(root)
		mustContext(t, e)
		for _, external := range []string{n.dir, n.file, n.output} {
			physical, e := filepath.EvalSymlinks(external)
			mustContext(t, e)
			rel, e := filepath.Rel(physicalRoot, physical)
			mustContext(t, e)
			if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				t.Fatal("context or output physically inside source")
			}
		}
		env, e := n.environment(environment())
		mustContext(t, e)
		snapshot, explicit, e := checkresult.FrozenSourceFromEnvironment(root, env)
		mustContext(t, e)
		if !explicit || snapshot == nil {
			t.Fatal("direct-child context not consumed")
		}
		mustContext(t, os.WriteFile(filepath.Join(n.output, "child-output"), []byte("synthetic output"), 0600))
		for _, owned := range []struct {
			path string
			info os.FileInfo
		}{{n.dir, n.dirInfo}, {n.file, n.fileInfo}, {n.output, n.outputInfo}} {
			info, e := nativeContextIdentity(owned.path)
			mustContext(t, e)
			if !os.SameFile(owned.info, info) {
				t.Fatal("owned context identity changed")
			}
		}
		mustContext(t, n.verify())
		mustContext(t, n.close())
		closed = true
		for _, removed := range []string{n.dir, n.file, n.output} {
			if _, e := os.Lstat(removed); !os.IsNotExist(e) {
				t.Fatal("owned context object retained")
			}
		}
		for _, unchanged := range []struct {
			path string
			info os.FileInfo
		}{{root, rootInfo}, {path, fileInfo}} {
			info, e := nativeContextIdentity(unchanged.path)
			mustContext(t, e)
			if !os.SameFile(unchanged.info, info) || info.Mode() != unchanged.info.Mode() || info.Size() != unchanged.info.Size() {
				t.Fatal("staged source identity or mode changed")
			}
		}
		mustContext(t, verify(root, m))
		mustContext(t, rejectExtraSource(root, m))
		entries, e := os.ReadDir(root)
		mustContext(t, e)
		if len(entries) != 1 || entries[0].Name() != "file" {
			t.Fatal("context or output written into source")
		}
	})
	t.Run("actual-child-working-directory", func(t *testing.T) {
		// Use the native direct-child staging path so Unix logical/physical
		// temp aliases exercise the same boundary as the real dispatcher.
		root, e := privateTemp()
		mustContext(t, e)
		removeSource := ownedRemoval(root)
		t.Cleanup(func() { mustContext(t, removeSource()) })
		content := []byte("synthetic cwd fixture")
		mustContext(t, os.WriteFile(filepath.Join(root, "file"), content, 0600))
		m := manifest{SchemaVersion: 1, Commit: strings.Repeat("a", 40), Dirty: true, Files: []sourceFile{{"file", digest(content)}}}
		n, e := newNativeFrozenContext(root, m)
		mustContext(t, e)
		defer func() { mustContext(t, n.close()) }()
		other := t.TempDir()
		inherited := append(environment(), "PWD="+other, "pwd="+other)
		env, e := n.environment(inherited)
		mustContext(t, e)
		pwdCount := 0
		for _, entry := range env {
			key, value, _ := strings.Cut(entry, "=")
			if strings.EqualFold(key, "PWD") {
				pwdCount++
				if key != "PWD" || value != n.root {
					t.Fatal("child PWD not bound to verified root")
				}
			}
		}
		if pwdCount != 1 || digest([]byte(strings.Join(env, "\x00"))) == digest([]byte(strings.Join(inherited, "\x00"))) {
			t.Fatal("final environment does not bind unique verified PWD")
		}
		executable, e := os.Executable()
		mustContext(t, e)
		for _, test := range []struct{ mode, dir string }{{"valid", root}, {"wrong-directory", other}} {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			raw, childErr := command(ctx, test.dir, append(append([]string(nil), env...), "SA_NATIVE_CONTEXT_CWD_TEST="+test.mode), executable, "-test.run=^TestNativeFrozenSourceContext$")
			cancel()
			if childErr != nil || string(raw) != "native-context-cwd-ok\n" {
				t.Fatal("actual child working-directory boundary failed", test.mode)
			}
			mustContext(t, n.verify())
			mustContext(t, verify(root, m))
			mustContext(t, rejectExtraSource(root, m))
		}
	})
	t.Run("phase-source-mode", func(t *testing.T) {
		for _, phase := range []string{"P02", "P03", "P04", "P05", "P06"} {
			t.Run(phase, func(t *testing.T) {
				root, m := contextFixture(t, phase)
				n, e := newNativeFrozenContext(root, m)
				mustContext(t, e)
				defer func() { mustContext(t, n.close()) }()
				if n.context.Phase != phase || n.context.Source != digest(manifestBytes(m)) || n.context.Commit != m.Commit || !n.context.Dirty {
					t.Fatal("producer binding")
				}
				info, e := os.Stat(filepath.Join(root, "file"))
				mustContext(t, e)
				if n.context.Files[0].Mode != uint32(info.Mode().Perm()) {
					t.Fatal("staged mode lost")
				}
				mustContext(t, n.verify())
			})
		}
	})
	t.Run("exclusive-bounded-private", func(t *testing.T) {
		root, m := contextFixture(t, "P02")
		n, e := newNativeFrozenContext(root, m)
		mustContext(t, e)
		defer func() { mustContext(t, n.close()) }()
		if e = controller.WritePrivateEvidence(n.file, []byte("replacement")); e == nil {
			t.Fatal("existing handoff overwritten")
		}
		if _, e = controller.ReadPrivateEvidence(n.file); e != nil {
			t.Fatal(e)
		}
		huge := n.context
		huge.Root = strings.Repeat("x", 128<<10)
		if _, e = checkresult.EncodeFrozenContext(huge); e == nil {
			t.Fatal("oversize accepted")
		}
	})
	t.Run("final-environment-and-output", func(t *testing.T) {
		root, m := contextFixture(t, "P02")
		n, e := newNativeFrozenContext(root, m)
		mustContext(t, e)
		defer func() { mustContext(t, n.close()) }()
		env, e := n.environment(environment("CGO_ENABLED=1", "SYT_NATIVE_BIN_DIR=synthetic"))
		mustContext(t, e)
		if _, present, e := checkresult.FrozenSettings(env); e != nil || !present {
			t.Fatal("handoff missing")
		}
		joined := strings.Join(env, "\x00")
		if !strings.Contains(joined, "SA_VERIFY_OUTPUT_DIR="+n.output) || strings.HasPrefix(n.output, root+string(filepath.Separator)) {
			t.Fatal("output not external")
		}
		if digest([]byte(joined)) == digest([]byte(strings.Join(environment(), "\x00"))) {
			t.Fatal("environment digest not bound to actual final settings")
		}
		if _, e = n.environment(env); e == nil {
			t.Fatal("inherited explicit context accepted")
		}
		files, e := os.ReadDir(root)
		mustContext(t, e)
		if len(files) != 1 || files[0].Name() != "file" {
			t.Fatal("source mutated")
		}
	})
	t.Run("child-failure-and-cancellation", func(t *testing.T) {
		for _, cancelled := range []bool{false, true} {
			root, m := contextFixture(t, "P02")
			n, e := newNativeFrozenContext(root, m)
			mustContext(t, e)
			env, e := n.environment(environment())
			mustContext(t, e)
			ctx, cancel := context.WithCancel(context.Background())
			if cancelled {
				cancel()
			}
			raw, e := command(ctx, root, env, "go", "tool", "does-not-exist")
			cancel()
			if e == nil || cancelled && !errors.Is(e, context.Canceled) {
				t.Fatal("child failure changed", safeFailure(raw))
			}
			mustContext(t, n.verify())
			mustContext(t, n.close())
			if _, e = os.Stat(n.dir); !os.IsNotExist(e) {
				t.Fatal("owned workspace retained")
			}
		}
	})
	t.Run("preserve-replacement-and-evidence", func(t *testing.T) {
		root, m := contextFixture(t, "P02")
		n, e := newNativeFrozenContext(root, m)
		mustContext(t, e)
		prior := filepath.Join(filepath.Dir(n.dir), "unrelated-"+filepath.Base(n.dir))
		mustContext(t, os.WriteFile(prior, []byte("prior evidence"), 0600))
		defer os.Remove(prior)
		mustContext(t, os.Rename(n.file, n.file+"-old"))
		mustContext(t, controller.WritePrivateEvidence(n.file, []byte("replacement")))
		if n.close() == nil {
			t.Fatal("replacement cleanup accepted")
		}
		raw, e := controller.ReadPrivateEvidence(n.file)
		mustContext(t, e)
		if string(raw) != "replacement" {
			t.Fatal("replacement removed")
		}
		if _, e = os.Stat(prior); e != nil {
			t.Fatal("prior evidence removed")
		}
		defer os.RemoveAll(n.dir)
	})
	t.Run("stale-output-identity", func(t *testing.T) {
		root, m := contextFixture(t, "P02")
		n, e := newNativeFrozenContext(root, m)
		mustContext(t, e)
		mustContext(t, os.Rename(n.output, n.output+"-old"))
		mustContext(t, controller.PrivateDirectory(n.output))
		marker := filepath.Join(n.output, "replacement")
		mustContext(t, os.WriteFile(marker, []byte("retain"), 0600))
		if n.close() == nil {
			t.Fatal("replaced output adopted")
		}
		if _, e = os.Stat(marker); e != nil {
			t.Fatal("replacement output removed")
		}
		defer os.RemoveAll(n.dir)
	})
	t.Run("exact-manifest-bytes", func(t *testing.T) {
		root, m := contextFixture(t, "P02")
		file := filepath.Join(t.TempDir(), "manifest.json")
		raw := manifestBytes(m)
		mustContext(t, os.WriteFile(file, raw, 0600))
		got, e := decodeManifest(file)
		mustContext(t, e)
		if digest(manifestBytes(got)) != digest(raw) {
			t.Fatal("manifest bytes changed")
		}
		for _, invalid := range [][]byte{append(append([]byte(nil), raw...), '\n'), []byte(strings.Replace(string(raw), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1))} {
			mustContext(t, os.WriteFile(file, invalid, 0600))
			if _, e = decodeManifest(file); e == nil {
				t.Fatal("noncanonical/duplicate manifest accepted")
			}
		}
		_ = root
	})
	t.Run("invalid-producer-source", func(t *testing.T) {
		root, m := contextFixture(t, "P02")
		mustContext(t, os.WriteFile(filepath.Join(root, "extra"), nil, 0600))
		if n, e := newNativeFrozenContext(root, m); e == nil {
			n.close()
			t.Fatal("extra source accepted")
		}
	})
}
