package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

// TestP09OneLineLaunchAssembly resolves a relative launch.release_directory
// against the configuration file, pins the configured public_url and leaves
// the routes unavailable (503) when the directory is missing or unverifiable.
func TestP09OneLineLaunchAssembly(t *testing.T) {
	root := t.TempDir()
	releases := filepath.Join(root, "releases")
	if e := os.Mkdir(releases, 0700); e != nil {
		t.Fatal(e)
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	p := release.PublisherPolicy{Publisher: "test-assembly", Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	binary := []byte("binary")
	sum := sha256.Sum256(binary)
	m := release.Manifest{Publisher: p.Publisher, Version: "2.0.0-test", OS: "linux", Arch: "amd64", Asset: "syt-linux-amd64", Size: 6, SHA256: hex.EncodeToString(sum[:]), BinarySize: 6, BinarySHA256: hex.EncodeToString(sum[:])}
	raw, e := m.Encode()
	if e != nil {
		t.Fatal(e)
	}
	sig, e := release.SignManifest(raw, key, p)
	if e != nil {
		t.Fatal(e)
	}
	for name, b := range map[string][]byte{release.PublisherKeyFile: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), "linux-amd64.manifest": raw, "linux-amd64.manifest.sig": sig, "syt-linux-amd64": binary} {
		if e = os.WriteFile(filepath.Join(releases, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	d := config.Defaults()
	d.Server.PublicURL = "https://platform.example:8443/"
	d.Launch.ReleaseDirectory = "releases"
	get := func(h http.Handler, path string) (int, string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://internal.invalid"+path, nil))
		b, _ := io.ReadAll(w.Result().Body)
		return w.Code, string(b)
	}
	h := oneLineLaunch(d, filepath.Join(root, "config.toml"), nil)
	if h == nil {
		t.Fatal("no launch handler")
	}
	code, body := get(h, "/mac")
	if code != 200 || !strings.Contains(body, "'--relay' 'https://platform.example:8443'") || !strings.Contains(body, "syt_base='https://platform.example:8443/releases/linux-amd64'") || !strings.Contains(body, "release 2.0.0-test") || strings.Contains(body, "internal.invalid") {
		t.Fatalf("/mac %d", code)
	}
	if code, _ = get(h, "/win"); code != http.StatusServiceUnavailable {
		t.Fatal("/win without a Windows release", code)
	}
	// Skip-consent is visible in the generated script and only there.
	d.Launch.Consent = "skip"
	if _, body = get(oneLineLaunch(d, filepath.Join(root, "config.toml"), nil), "/mac"); !strings.Contains(body, "'--yes'") {
		t.Fatal("skip-consent launch setting not applied")
	}
	d.Launch.Consent = "prompt"
	// Relative to the configuration file, not the working directory.
	if code, _ = get(oneLineLaunch(d, filepath.Join(t.TempDir(), "config.toml"), nil), "/mac"); code != http.StatusServiceUnavailable {
		t.Fatal("release directory resolved elsewhere", code)
	}
	if e = os.WriteFile(filepath.Join(releases, "syt-linux-amd64"), []byte("tamper"), 0600); e != nil {
		t.Fatal(e)
	}
	if code, _ = get(oneLineLaunch(d, filepath.Join(root, "config.toml"), nil), "/mac"); code != http.StatusServiceUnavailable {
		t.Fatal("unverified release offered", code)
	}
}
