package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

func TestExplicitPolicyRequired(t *testing.T) {
	for _, a := range [][]string{nil, {"--closed-test-candidate"}, {"--policy", "missing"}} {
		if run(a) == nil {
			t.Fatal("missing policy accepted")
		}
	}
}
func TestProductionGenerationGuard(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}

	der, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "policy.json")
	out := filepath.Join(dir, "bootstrap.sh")
	save := func(p policyFile) {
		t.Helper()
		b, e := json.Marshal(p)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	p := policyFile{Publisher: "test-generator", Mode: release.TestCandidate, PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	save(p)
	args := []string{"--policy", path, "--template", "../bootstrap/bootstrap.sh", "--output", out, "--source", "https://release.example/bootstrap.sh", "--version", "1.2.3-test", "--os", "darwin", "--arch", "arm64", "--asset", "syt.bin"}
	if run(args) == nil {
		t.Fatal("test key policy entered production")
	}
	if _, e = os.Stat(out); !os.IsNotExist(e) {
		t.Fatal("production rejection wrote asset")
	}
	p.Mode = release.Production
	save(p)
	if run(args) == nil {
		t.Fatal("synthetic issuer accepted as production")
	}
	p.Mode = release.TestCandidate
	save(p)
	if e = run(append(args, "--closed-test-candidate")); e != nil {
		t.Fatal("closed candidate rejected", e)
	}
	if e = run(append(args, "--closed-test-candidate")); e == nil {
		t.Fatal("immutable output replaced")
	}
	protected := filepath.Join(dir, "signing-input")
	if e = controller.PrivateDirectory(protected); e != nil {
		t.Fatal(e)
	}
	invalidKey := filepath.Join(protected, "key.pem")
	// This public malformed fixture tests the protected reader without writing
	// synthetic private key material. The parser is reached only after protection.
	if e = controller.WritePrivate(invalidKey, []byte("public malformed fixture")); e != nil {
		t.Fatal(e)
	}
	signArgs := []string{"--policy", path, "--closed-test-candidate", "--manifest", filepath.Join(dir, "absent-manifest"), "--private-key", invalidKey, "--signature", filepath.Join(dir, "signature")}
	if e = run(signArgs); e == nil || e.Error() != "private key rejected" {
		t.Fatal("protected reader did not reach PEM parser", e)
	}
	unsafeKey := filepath.Join(dir, "unprotected-key.pem")
	if e = os.WriteFile(unsafeKey, []byte("public malformed fixture"), 0644); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(unsafeKey, 0644); e != nil {
		t.Fatal(e)
	}
	for i, a := range signArgs {
		if a == invalidKey {
			signArgs[i] = unsafeKey
		}
	}
	if e = run(signArgs); e == nil || e.Error() != "private key must be an owned protected regular file in a protected directory" {
		t.Fatal("unsafe signing input accepted", e)
	}
	p.Publisher = "publisher"
	p.Mode = release.Production
	save(p)
	if _, e = loadPolicy(path, true); e == nil {
		t.Fatal("production key accepted in synthetic mode")
	}
}
