package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	result "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestP07ContainerEnvelope(t *testing.T) {
	h := strings.Repeat("a", 64)
	good := p07ContainerProof{Wave: "current", Owner: "syt-p07-synthetic", Source: h, ImageID: "sha256:" + h, UpgradeImageID: "sha256:" + strings.Repeat("b", 64), ImageBytes: 20, BinaryBytes: 10, RootFSGzipBytes: 10, BudgetPassed: true, DaemonVersion: "29.4.0", DaemonOS: "linux", DaemonArch: "arm64", Passed: true, Limitations: []string{"synthetic shape only"}}
	raw, _ := json.Marshal(good)
	if validateP07ContainerProof(raw, "current", h) != nil {
		t.Fatal("complete shape")
	}
	for _, kind := range []string{"wave", "source", "daemon", "image", "upgrade", "binary", "missing", "false", "unknown", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			p := good
			switch kind {
			case "wave":
				p.Wave = "old"
			case "source":
				p.Source = "old"
			case "daemon":
				p.DaemonOS = "darwin"
			case "image":
				p.ImageID = "unverified"
			case "upgrade":
				p.UpgradeImageID = p.ImageID
			case "binary":
				p.BinaryBytes = 0
			case "false":
				p.Passed = false
			}
			b, _ := json.Marshal(p)
			switch kind {
			case "missing":
				b = []byte(strings.Replace(string(b), `"passed":true,`, "", 1))
			case "unknown":
				b = []byte(strings.Replace(string(b), `"passed":true`, `"forged":true,"passed":true`, 1))
			case "duplicate":
				b = []byte(strings.Replace(string(b), `"passed":true`, `"passed":true,"passed":true`, 1))
			}
			if validateP07ContainerProof(b, "current", h) == nil {
				t.Fatal("forged container proof")
			}
		})
	}
}
func TestP07BrowserEnvelope(t *testing.T) {
	h := strings.Repeat("a", 64)
	handle := p07BrowserHandle{Origin: "https://127.0.0.1:1234", PID: 123, Nonce: "current-invocation-nonce", Source: h, Binary: h, ControlSocket: filepath.Join(t.TempDir(), "synthetic.sock"), Wave: "current"}
	routes, err := p07AdminAssetRoutes(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	good := p07BrowserProof{Schema: 1, Mode: "live", Passed: true, Nonce: handle.Nonce, Source: h, Binary: h, PID: 123, Wave: "current", SpaceID: 14, Cases: map[string]bool{}, Assets: map[string]string{}}
	for _, route := range routes {
		good.Assets[route] = h
	}
	for _, name := range p07BrowserCases {
		good.Cases[name] = true
	}
	raw, _ := json.Marshal(good)
	hr, _ := json.Marshal(handle)
	if validateP07BrowserProof(raw, hr, "current", routes) != nil {
		t.Fatal("complete shape")
	}
	// A proof of the retired P09 asset set no longer matches the build.
	retired := good
	retired.Assets = map[string]string{"/": h, "/admin.css": h, "/admin.js": h}
	retiredRaw, _ := json.Marshal(retired)
	if validateP07BrowserProof(retiredRaw, hr, "current", routes) == nil {
		t.Fatal("retired P09 asset proof accepted")
	}
	if validateP07BrowserProof(raw, hr, "current", nil) == nil {
		t.Fatal("proof accepted without a build asset set")
	}
	for _, socket := range []string{"", "synthetic.sock", filepath.Join("relative", "synthetic.sock")} {
		t.Run("control_socket_"+socket, func(t *testing.T) {
			invalid := handle
			invalid.ControlSocket = socket
			invalidRaw, _ := json.Marshal(invalid)
			if validateP07BrowserProof(raw, invalidRaw, "current", routes) == nil {
				t.Fatal("empty or relative control socket accepted")
			}
		})
	}
	for _, kind := range []string{"contract", "nonce", "wave", "source", "binary", "pid", "space", "case", "asset", "extra-asset", "unknown", "missing", "duplicate", "truncated"} {
		t.Run(kind, func(t *testing.T) {
			var p p07BrowserProof
			json.Unmarshal(raw, &p)
			switch kind {
			case "contract":
				p.Mode = "contract"
			case "nonce":
				p.Nonce = "stale"
			case "wave":
				p.Wave = "old"
			case "source":
				p.Source = strings.Repeat("b", 64)
			case "binary":
				p.Binary = strings.Repeat("b", 64)
			case "pid":
				p.PID++
			case "space":
				p.SpaceID = 0
			case "case":
				delete(p.Cases, "traffic")
			case "asset":
				delete(p.Assets, routes[len(routes)-1])
			case "extra-asset":
				p.Assets["/assets/extra.js"] = h
			}
			b, _ := json.Marshal(p)
			switch kind {
			case "unknown":
				b = []byte(strings.Replace(string(b), `"passed":true`, `"forged":true,"passed":true`, 1))
			case "missing":
				b = []byte(strings.Replace(string(b), `"passed":true,`, "", 1))
			case "duplicate":
				b = []byte(strings.Replace(string(b), `"passed":true`, `"passed":true,"passed":true`, 1))
			case "truncated":
				b = b[:len(b)-1]
			}
			if validateP07BrowserProof(b, hr, "current", routes) == nil {
				t.Fatal("forged browser proof")
			}
		})
	}
}
func TestP07ChildEnvironmentAndExclusiveEvidence(t *testing.T) {
	t.Setenv("SYT_P07_BROWSER_STATE_DIR", "approved-state")
	t.Setenv("SYT_P07_BROWSER_RESUME", "1")
	t.Setenv("SYT_P07_BROWSER_SCREENSHOTS", "0")
	t.Setenv("SYT_P07_NATIVE_ACCEPTANCE", "caller-disabled")
	t.Setenv("SYT_P07_BROWSER_ACCEPTANCE", "caller-disabled")
	t.Setenv("WAVE_ID", "old")
	env, envErr := p07ChildEnv("/current/output", "current-wave")
	if envErr != nil {
		t.Fatal(envErr)
	}
	joined := strings.Join(env, "\n")
	for _, entry := range []string{"SA_VERIFY_OUTPUT_DIR=/current/output", "SA_VERIFY_WAVE_ID=current-wave", "WAVE_ID=current-wave", "SYT_P07_NATIVE_ACCEPTANCE=1", "SYT_P07_BROWSER_ACCEPTANCE=1", "SYT_P07_BROWSER_STATE_DIR=approved-state", "SYT_P07_BROWSER_RESUME=1", "SYT_P07_BROWSER_SCREENSHOTS=0"} {
		if !strings.Contains(joined, entry) {
			t.Fatal("child environment missing", entry)
		}
	}
	if strings.Contains(joined, "caller-disabled") {
		t.Fatal("caller flags overrode strict selection")
	}
	// The escape cases below resolve to the outer fixture directory. Its
	// privacy must not depend on the caller's umask: t.TempDir creates it with
	// 0777 &^ umask, which is owner-only (and therefore a legitimate private
	// evidence parent) under umask 077. Make it deliberately non-private and
	// prove that precondition so the escape cases test what they claim.
	outer := t.TempDir()
	if e := os.Chmod(outer, 0o755); e != nil {
		t.Fatal(e)
	}
	if controller.CheckDirectory(outer) == nil {
		t.Fatal("outer fixture directory is unexpectedly private")
	}
	dir := filepath.Join(outer, "private")
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "proof.json")
	if p07Write(path, []byte("{}")) != nil {
		t.Fatal("exclusive write")
	}
	if p07Write(path, []byte("forged")) == nil {
		t.Fatal("overwrote evidence")
	}
	for _, invalid := range []string{"relative.json", filepath.Join(dir, "..", "outside.json"), dir + "/../outside.json"} {
		if err := p07Write(invalid, []byte("{}")); err == nil {
			t.Fatal("unsafe evidence path accepted")
		}
	}
	large := filepath.Join(dir, "source.json")
	manifest := bytes.Repeat([]byte("x"), 80<<10)
	if err := p07Write(large, manifest); err != nil {
		t.Fatal("full source evidence refused", err)
	}
	if actual, err := p07PrivateRead(large); err != nil || !bytes.Equal(actual, manifest) {
		t.Fatal("full source evidence mismatch", err)
	}
	if err := p07Write(filepath.Join(dir, "oversized.json"), bytes.Repeat([]byte("x"), (128<<10)+1)); err == nil {
		t.Fatal("unbounded evidence accepted")
	}
	os.Remove(path)
	if e := os.Symlink(filepath.Join(dir, "other"), path); e == nil {
		if _, e := p07PrivateRead(path); e == nil {
			t.Fatal("symlink evidence accepted")
		}
	}
}

func TestP07SourceIncludesContentAndModes(t *testing.T) {
	p07IsolateFrozenFixture(t)
	root := t.TempDir()
	command := exec.Command("git", "init", "-q", root)
	if e := command.Run(); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(root, "case.go")
	if e := os.WriteFile(path, []byte("package synthetic\n"), 0600); e != nil {
		t.Fatal(e)
	}
	files, before, native, e := p07Source(root)
	if e != nil || len(files) != 1 {
		t.Fatal("source inventory", e)
	}
	if e = os.Chmod(path, 0700); e != nil {
		t.Fatal(e)
	}
	_, modeChanged, nativeAfter, e := p07Source(root)
	if e != nil || runtime.GOOS != "windows" && modeChanged == before || nativeAfter != native {
		t.Fatal("source mode not independently bound", e)
	}
	if e = os.WriteFile(path, []byte("package changed\n"), 0700); e != nil {
		t.Fatal(e)
	}
	_, contentChanged, changedNative, e := p07Source(root)
	if e != nil || contentChanged == modeChanged || changedNative == native {
		t.Fatal("source content not bound", e)
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("missing", path); e != nil {
		if runtime.GOOS == "windows" {
			t.Log("Windows symlink creation unavailable; no Unix source-link claim")
			return
		}
		t.Fatal(e)
	}
	if _, _, _, e = p07Source(root); e == nil {
		t.Fatal("symlink source accepted")
	}
}

// This inventory and the literal expected stream below are independent inputs:
// neither is obtained from p07BrowserSource or a copy of its path selection.
func p07SyntheticBrowserSource(t *testing.T, reverse bool) string {
	t.Helper()
	root := t.TempDir()
	files := []struct{ name, content string }{
		{"tests/e2e/admin/run-browser.mjs", "run\n"},
		{"internal/nested/view.html", "<view>\n"},
		{"package.json", "{}\n"},
		{"cmd/syt-server/main.go", "package main\n"},
		{"tests/e2e/admin/portable-driver.mjs", "portable\n"},
		{"internal/style.css", "body{}\n"},
		{"go.sum", "sum\n"},
		{"tests/e2e/admin/install-browser.mjs", "install\n"},
		{"internal/app.js", "raw\x00bytes\r\n"},
		{"package-lock.json", "lock\n"},
		{"tests/e2e/admin/case_test.go", "package admin\n"},
		{"go.mod", "module synthetic\n"},
		{"internal/nested/model.go", "package model\n"},
		// Deliberately excluded: unrelated directory, unrelated extension, root script.
		{"docs/unrelated.go", "excluded\n"},
		{"internal/notes.txt", "excluded\n"},
		{"unrelated.mjs", "excluded\n"},
	}
	for i := range files {
		index := i
		if reverse {
			index = len(files) - 1 - i
		}
		f := files[index]
		path := filepath.Join(root, filepath.FromSlash(f.name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(f.content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// p07SyntheticAdminBuild adds a minimal committed admin build to a synthetic
// root and returns the asset routes a matching browser proof must carry.
func p07SyntheticAdminBuild(t *testing.T, root string) []string {
	t.Helper()
	dist := filepath.Join(root, "internal", "admin", "assets", "dist")
	for name, content := range map[string]string{"index.html": "<page>\n", "assets/index-abc.js": "js\n", "assets/style-def.css": "css\n"} {
		path := filepath.Join(dist, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"/", "/assets/index-abc.js", "/assets/style-def.css"}
}

func TestP07AdminAssetRoutes(t *testing.T) {
	root := p07SyntheticBrowserSource(t, false)
	if _, err := p07AdminAssetRoutes(root); err == nil {
		t.Fatal("missing admin build accepted")
	}
	want := p07SyntheticAdminBuild(t, root)
	got, err := p07AdminAssetRoutes(root)
	if err != nil || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("routes=%v want=%v err=%v", got, want, err)
	}
	if err := os.Mkdir(filepath.Join(root, "internal", "admin", "assets", "dist", "assets", "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := p07AdminAssetRoutes(root); err == nil {
		t.Fatal("directory inside dist/assets accepted as an asset")
	}
	actual, err := p07AdminAssetRoutes(filepath.Join("..", ".."))
	if err != nil || len(actual) < 3 || actual[0] != "/" {
		t.Fatalf("checkout admin routes=%v err=%v", actual, err)
	}
	for _, route := range actual[1:] {
		if !strings.HasPrefix(route, "/assets/") || route == "/assets/admin.js" {
			t.Fatalf("unexpected checkout route %s", route)
		}
	}
}

func TestP07BrowserSourceIndependentInventory(t *testing.T) {
	// Explicit byte stream in the contract's lexical path order, including raw NUL
	// and CRLF bytes. No production enumeration/filter supplies this expectation.
	const input = "cmd/syt-server/main.go\npackage main\n" +
		"go.mod\nmodule synthetic\n" +
		"go.sum\nsum\n" +
		"internal/app.js\nraw\x00bytes\r\n" +
		"internal/nested/model.go\npackage model\n" +
		"internal/nested/view.html\n<view>\n" +
		"internal/style.css\nbody{}\n" +
		"package-lock.json\nlock\n" +
		"package.json\n{}\n" +
		"tests/e2e/admin/case_test.go\npackage admin\n" +
		"tests/e2e/admin/install-browser.mjs\ninstall\n" +
		"tests/e2e/admin/portable-driver.mjs\nportable\n" +
		"tests/e2e/admin/run-browser.mjs\nrun\n"
	expected := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ReplaceAll(input, "/", string(filepath.Separator)))))
	for _, reverse := range []bool{false, true} {
		// Separate temporary roots also prove that absolute prefixes are excluded.
		root := p07SyntheticBrowserSource(t, reverse)
		actual, err := p07BrowserSource(root)
		if err != nil {
			t.Fatal(err)
		}
		if actual != expected {
			t.Errorf("reverse=%v: digest=%s, independent expected=%s", reverse, actual, expected)
		}
		for _, name := range []string{"docs/unrelated.go", "internal/notes.txt", "unrelated.mjs"} {
			if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte("changed exclusion\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		after, err := p07BrowserSource(root)
		if err != nil || after != actual {
			t.Fatal("irrelevant file mutation changed source", err)
		}
	}
}

func TestP07BrowserSourceSelectedMutation(t *testing.T) {
	// Each of the seven formerly omitted inputs must independently invalidate a
	// matching proof. Existing extensions and each source directory are also bound.
	for _, name := range []string{
		"go.mod", "go.sum", "package.json", "package-lock.json",
		"tests/e2e/admin/install-browser.mjs", "tests/e2e/admin/portable-driver.mjs", "tests/e2e/admin/run-browser.mjs",
		"cmd/syt-server/main.go", "internal/nested/model.go", "internal/app.js",
		"internal/nested/view.html", "internal/style.css", "tests/e2e/admin/case_test.go",
	} {
		t.Run(name, func(t *testing.T) {
			root := p07SyntheticBrowserSource(t, false)
			routes := p07SyntheticAdminBuild(t, root)
			before, err := p07BrowserSource(root)
			if err != nil {
				t.Fatal(err)
			}
			binary := strings.Repeat("b", 64)
			handle := p07BrowserHandle{Origin: "https://127.0.0.1:1234", PID: 123, Nonce: "synthetic-current-nonce", Source: before, Binary: binary, ControlSocket: filepath.Join(t.TempDir(), "control.sock"), Wave: "current"}
			proof := p07BrowserProof{Schema: 1, Mode: "live", Passed: true, Nonce: handle.Nonce, Source: before, Binary: binary, PID: handle.PID, Wave: handle.Wave, SpaceID: 52, Cases: map[string]bool{}, Assets: map[string]string{}}
			for _, route := range routes {
				proof.Assets[route] = binary
			}
			for _, name := range p07BrowserCases {
				proof.Cases[name] = true
			}
			child := t.TempDir()
			dir := filepath.Join(child, "p07-admin-browser")
			if err := controller.PrivateDirectory(dir); err != nil {
				t.Fatal(err)
			}
			for name, value := range map[string]any{"fixture-handle.json": handle, "browser-result.json": proof} {
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				if err := p07Write(filepath.Join(dir, name), raw); err != nil {
					t.Fatal(err)
				}
			}
			if err := validateP07BrowserFiles(root, child, "current"); err != nil {
				t.Fatal("matching synthetic proof refused", err)
			}
			path := filepath.Join(root, filepath.FromSlash(name))
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(content, []byte("changed\n")...), 0600); err != nil {
				t.Fatal(err)
			}
			after, err := p07BrowserSource(root)
			if err != nil {
				t.Fatal(err)
			}
			if after == before {
				t.Error("selected mutation did not change source digest")
			}
			if err := validateP07BrowserFiles(root, child, "current"); err == nil || err.Error() != "P07 browser stale source" {
				t.Errorf("previously matching proof must be stale: %v", err)
			}
		})
	}
}

func TestP07BrowserSourceMissingAndReadErrors(t *testing.T) {
	for _, name := range []string{"go.mod", "go.sum", "package.json", "package-lock.json", "cmd/syt-server", "internal", "tests/e2e/admin"} {
		t.Run(name, func(t *testing.T) {
			root := p07SyntheticBrowserSource(t, false)
			if err := os.RemoveAll(filepath.Join(root, filepath.FromSlash(name))); err != nil {
				t.Fatal(err)
			}
			if _, err := p07BrowserSource(root); err == nil {
				t.Fatal("missing required source accepted")
			}
		})
	}
	t.Run("required-manifest-read-failure", func(t *testing.T) {
		root := p07SyntheticBrowserSource(t, false)
		// A required manifest replaced by a directory deterministically fails
		// ReadFile on every platform, without chmod or symlink privileges.
		path := filepath.Join(root, "go.mod")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := p07BrowserSource(root); err == nil {
			t.Fatal("required manifest read failure accepted")
		}
	})
}

// This same regression must pass on both native OSes. On the old Windows
// implementation it fails the first write before permissions are protected.
func TestP07PrivateEvidencePlatformProtection(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := controller.PrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "source.json")
	payload := bytes.Repeat([]byte("x"), 128<<10)
	if err := p07Write(path, payload); err != nil {
		t.Fatal("protected write", err)
	}
	if got, err := p07PrivateRead(path); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("protected bounded read", err)
	}
	if err := p07Write(path, []byte("replacement")); err == nil {
		t.Fatal("overwritten evidence")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := p07Write(path, append(payload, 'x')); err == nil {
		t.Fatal("oversized write")
	}
	// Write with the shared protected creator then append through a local
	// handle to exercise the independent bounded reader, rather than writer refusal.
	if err := p07Write(path, payload); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.Write([]byte("x")); err != nil || n != 1 {
		t.Fatal("oversized fixture")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := p07PrivateRead(path); err == nil {
		t.Fatal("oversized read")
	}
	for _, bad := range []string{"relative.json", dir + string(filepath.Separator) + ".." + string(filepath.Separator) + "source.json", filepath.Join(dir, "bad..json"), filepath.Join(dir, "bad name.json")} {
		if _, err := p07PrivateRead(bad); err == nil {
			t.Fatal("invalid read path")
		}
	}
}

// p07IsolateFrozenFixture scopes process settings to an independent fixture.
// Preserve empty values and original presence, including distinct Unix spellings;
// Windows environment keys are restored using the OS's case-insensitive semantics.
// Callers must remain serial because the process environment is shared.
func p07IsolateFrozenFixture(t *testing.T) {
	t.Helper()
	var saved [][2]string
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		for _, frozenKey := range result.FrozenEnvironmentKeys {
			if strings.EqualFold(key, frozenKey) {
				saved = append(saved, [2]string{key, value})
				break
			}
		}
	}
	t.Cleanup(func() {
		for _, entry := range saved {
			if err := os.Setenv(entry[0], entry[1]); err != nil {
				t.Errorf("restore fixture input %s: %v", entry[0], err)
			}
		}
	})
	for _, entry := range saved {
		if err := os.Unsetenv(entry[0]); err != nil {
			t.Fatal(err)
		}
	}
}

func TestP07FrozenSourceContext(t *testing.T) {
	p07IsolateFrozenFixture(t)
	t.Run("fixture-setting-presence", func(t *testing.T) {
		key := result.FrozenEnvironmentKeys[0]
		if runtime.GOOS != "windows" {
			key = strings.ToLower(key)
		}
		t.Setenv(key, "")
		t.Run("isolated", func(t *testing.T) {
			p07IsolateFrozenFixture(t)
			if _, present, err := result.FrozenSettings(os.Environ()); err != nil || present {
				t.Fatal("fixture context was not absent", err)
			}
		})
		if value, present := os.LookupEnv(key); !present || value != "" {
			t.Fatal("empty inherited value was not restored")
		}
		if _, present := os.LookupEnv(result.FrozenEnvironmentKeys[1]); present {
			t.Fatal("absent inherited value was created")
		}
	})
	root := t.TempDir()
	file := filepath.Join(root, "source")
	if e := os.WriteFile(file, []byte("frozen"), 0600); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(file)
	if e != nil {
		t.Fatal(e)
	}
	c := result.FrozenContext{Version: 1, Phase: "P02", Commit: strings.Repeat("a", 40), Source: result.PS7Digest([]byte("manifest")), Root: root, Files: []result.FrozenFile{{Path: "source", SHA256: result.PS7Digest([]byte("frozen")), Size: 6, Mode: uint32(info.Mode().Perm())}}}
	c.Inventory = result.FrozenInventoryDigest(c.Files)
	private := filepath.Join(t.TempDir(), "private")
	if e = controller.PrivateDirectory(private); e != nil {
		t.Fatal(e)
	}
	raw, e := result.EncodeFrozenContext(c)
	if e != nil {
		t.Fatal(e)
	}
	handoff := filepath.Join(private, "source.json")
	if e = controller.WritePrivateEvidence(handoff, raw); e != nil {
		t.Fatal(e)
	}
	outer := result.FrozenEnvironment(handoff, raw, c)
	if files, present, err := result.FrozenSourceFromEnvironment(root, outer); err != nil || !present || len(files) != 1 {
		t.Fatal("independent legal outer handoff", err)
	}
	for _, entry := range outer {
		k, v, _ := strings.Cut(entry, "=")
		t.Setenv(k, v)
	}
	files, contentMode, content, e := p07Source(root)
	if e != nil || len(files) != 1 {
		t.Fatal("actual checker archive consumer", e)
	}
	expected := []byte(fmt.Sprintf(`[{"path":"source","sha256":"%x","mode":%d}]`, sha256.Sum256([]byte("frozen")), info.Mode().Perm()))
	if contentMode != fmt.Sprintf("%x", sha256.Sum256(expected)) || content != fmt.Sprintf("%x", sha256.Sum256([]byte("source\x00"+files[0].SHA256+"\n"))) {
		t.Fatal("content and mode digest streams changed")
	}
	env, e := p07ChildEnv(filepath.Join(private, "output"), "wave")
	if e != nil {
		t.Fatal(e)
	}
	if _, present, e := result.FrozenSettings(env); e != nil || !present {
		t.Fatal("nested handoff lost")
	}
	if _, _, e = result.FrozenSourceFromEnvironment(root, env); e != nil {
		t.Fatal(e)
	}
	// Exercise the actual independent Git fixture with a legal inherited
	// archive contract. Its cleanup must finish before the outer consumer runs.
	t.Run("independent-git-fixture", TestP07SourceIncludesContentAndModes)
	for _, entry := range outer {
		key, value, _ := strings.Cut(entry, "=")
		if got, present := os.LookupEnv(key); !present || got != value {
			t.Fatalf("outer setting %s was not restored", key)
		}
	}
	if restored, modeDigest, digest, err := p07Source(root); err != nil || len(restored) != len(files) || modeDigest != contentMode || digest != content {
		t.Fatal("outer consumer after fixture cleanup", err)
	}
	gitRoot := t.TempDir()
	if err := exec.Command("git", "init", "-q", gitRoot).Run(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := p07Source(gitRoot); err == nil {
		t.Fatal("different-root explicit context fell through to real Git")
	}
	t.Run("inherited-context-test-binary", func(t *testing.T) {
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(binary, "-test.run=^TestP07SourceIncludesContentAndModes$", "-test.v", "-test.count=1")
		cmd.Env = os.Environ() // The real child must inherit the complete legal contract.
		output, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(output, []byte("=== RUN   TestP07SourceIncludesContentAndModes\n")) || !bytes.Contains(output, []byte("--- PASS: TestP07SourceIncludesContentAndModes (")) || bytes.Contains(output, []byte("--- FAIL:")) {
			t.Fatalf("actual inherited-context root did not execute and pass: %v\n%s", err, output)
		}
	})
	t.Setenv("SA_FROZEN_SHA256", strings.Repeat("b", 64))
	if _, _, _, e = p07Source(root); e == nil {
		t.Fatal("invalid explicit context fell through")
	}
}
