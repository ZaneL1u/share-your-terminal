package bootstrap

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

type fixture struct {
	key      *rsa.PrivateKey
	policy   release.PublisherPolicy
	want     release.Expectation
	manifest release.Manifest
	raw      []byte
	dir      string
	script   string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	// Synthetic private keys remain in this test process; only public data is written.
	p := release.PublisherPolicy{Publisher: "test-bootstrap", Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	w := release.Expectation{Version: "1.2.3-test", OS: runtime.GOOS, Arch: runtime.GOARCH, Asset: "syt.tar.gz"}
	h := sha256.Sum256([]byte("archive"))
	bh := sha256.Sum256([]byte("binary"))
	m := release.Manifest{Publisher: p.Publisher, Version: w.Version, OS: w.OS, Arch: w.Arch, Asset: w.Asset, Size: 7, SHA256: hex.EncodeToString(h[:]), BinarySize: 6, BinarySHA256: hex.EncodeToString(bh[:])}
	raw, e := m.Encode()
	if e != nil {
		t.Fatal(e)
	}
	ext := "sh"
	if runtime.GOOS == "windows" {
		ext = "ps1"
	}
	tpl, e := os.ReadFile(filepath.Join(bootstrapSource(t), "scripts", "bootstrap", "bootstrap."+ext))
	if e != nil {
		t.Fatal(e)
	}
	script, e := release.RenderBootstrap(tpl, p, w)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "bootstrap."+ext)
	write(t, path, script)
	write(t, filepath.Join(dir, "archive"), []byte("archive"))
	write(t, filepath.Join(dir, "binary"), []byte("binary"))
	return fixture{key, p, w, m, raw, dir, path}
}
func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func (f fixture) sign(t *testing.T, raw []byte) []byte {
	t.Helper()
	h := sha256.Sum256(raw)
	sig, e := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, h[:])
	if e != nil {
		t.Fatal(e)
	}
	return sig
}
func (f fixture) native(t *testing.T, raw, sig []byte, archive, binary []byte) error {
	t.Helper()
	write(t, filepath.Join(f.dir, "manifest"), raw)
	write(t, filepath.Join(f.dir, "signature"), sig)
	write(t, filepath.Join(f.dir, "archive"), archive)
	write(t, filepath.Join(f.dir, "binary"), binary)
	args := []string{f.script, filepath.Join(f.dir, "manifest"), filepath.Join(f.dir, "signature"), filepath.Join(f.dir, "archive"), filepath.Join(f.dir, "binary")}
	program := "/bin/sh"
	if runtime.GOOS == "windows" {
		program = "powershell.exe"
		args = append([]string{"-NoLogo", "-NoProfile", "-NonInteractive", "-File"}, args...)
	}
	cmd := exec.Command(program, args...)
	out, e := cmd.CombinedOutput()
	if e == nil && strings.TrimSpace(string(out)) != "release verified" {
		t.Fatalf("unexpected verifier output: %q", out)
	}
	if e != nil {
		// Fixture output is synthetic; keep the verifier's refusal readable.
		return fmt.Errorf("%w: %q", e, bounded(out))
	}
	return nil
}

// Prebuilt canonical packages execute from the frozen source root; ordinary go
// test executes from this package. Both must resolve the same authored template.
func bootstrapSource(t *testing.T) string {
	t.Helper()
	cwd, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	for {
		b, e := os.ReadFile(filepath.Join(cwd, "go.mod"))
		if e == nil && strings.Contains(string(b), "module github.com/ZaneL1u/share-your-terminal") {
			return cwd
		}
		parent := filepath.Dir(cwd)
		if parent == cwd {
			t.Fatal("authored bootstrap source missing")
		}
		cwd = parent
	}
}

// bounded keeps diagnostic output short enough for a test failure line.
func bounded(b []byte) string {
	const limit = 2048
	if len(b) > limit {
		return string(b[:limit]) + "…"
	}
	return string(b)
}
