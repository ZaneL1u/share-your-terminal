package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

func TestTargetLocalLaunchCommand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	policy := release.PublisherPolicy{Publisher: "test-p07", Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	want := release.Expectation{Version: "1.2.3-test", OS: runtime.GOOS, Arch: runtime.GOARCH, Asset: "syt.bin"}
	extension := "sh"
	if runtime.GOOS == "windows" {
		extension = "ps1"
	}
	template, e := os.ReadFile(filepath.Join("..", "..", "scripts", "bootstrap", "bootstrap."+extension))
	if e != nil {
		t.Fatal(e)
	}
	script, e := release.RenderBootstrap(template, policy, want)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(script)
	policy.ScriptSHA256 = hex.EncodeToString(sum[:])
	der, e := x509.MarshalPKIXPublicKey(policy.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	keyPath := filepath.Join(dir, "publisher.pem")
	templatePath := filepath.Join(dir, "bootstrap.template")
	configPath := filepath.Join(dir, "config.toml")
	outputPath := filepath.Join(dir, "launch.txt")
	d := config.Defaults()
	d.Launch.Consent = "skip"
	d.Launch.ShowTUI = false
	raw, e := config.Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	for path, b := range map[string][]byte{keyPath: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), templatePath: template, configPath: raw} {
		if e = controller.WritePrivate(path, b); e != nil {
			t.Fatal(e)
		}
	}
	args := []string{"--config", configPath, "--publisher-key", keyPath, "--publisher", policy.Publisher, "--publisher-mode", string(policy.Mode), "--script", templatePath, "--script-sha256", policy.ScriptSHA256, "--version", want.Version, "--os", want.OS, "--arch", want.Arch, "--asset", want.Asset, "--script-url", "https://release.example/1.2.3/bootstrap", "--release-url", "https://release.example/1.2.3", "--relay", "https://relay.example", "--invitation-file", filepath.Join(dir, "local-invitation'file"), "--output", outputPath}
	var stdout, stderr bytes.Buffer
	if code := runContext(context.Background(), append([]string{"launch"}, args...), &stdout, &stderr); code != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("local command result %d %q %q", code, stdout.String(), stderr.String())
	}
	artifact, e := controller.ReadPrivate(outputPath, release.MaxManifestBytes)
	if e != nil || !bytes.Contains(artifact, []byte("--yes")) || !bytes.Contains(artifact, []byte("--show-tui=false")) || !bytes.Contains(artifact, []byte("skips the consent prompt")) || !bytes.Contains(artifact, []byte(policy.ScriptSHA256)) {
		t.Fatal("target-local artifact", e)
	}
	// Only flags today's syt host accepts: no retired gateway pin, bundle or
	// OpenSSH export, and the invitation file stays optional.
	for _, retired := range []string{"--gateway-pin", "--bundle-output", "--openssh-output", "--gateway-address"} {
		if bytes.Contains(artifact, []byte(retired)) {
			t.Fatalf("retired flag %s in launcher", retired)
		}
	}
	for _, removed := range [][]string{{"--gateway-pin", "x"}, {"--bundle-output", filepath.Join(dir, "b")}} {
		var out, errOut bytes.Buffer
		if code := localLaunch(context.Background(), append(append([]string{}, args...), removed...), &out, &errOut); code != 2 {
			t.Fatalf("retired option %s accepted: %d", removed[0], code)
		}
	}
	optional := filepath.Join(dir, "launch-no-invitation.txt")
	noInvitation := []string{}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--invitation-file":
			i++
		case outputPath:
			noInvitation = append(noInvitation, optional)
		default:
			noInvitation = append(noInvitation, args[i])
		}
	}
	if code := localLaunch(context.Background(), noInvitation, &stdout, &stderr); code != 0 {
		t.Fatalf("launcher without invitation %d %q", code, stderr.String())
	}
	if artifact, e = controller.ReadPrivate(optional, release.MaxManifestBytes); e != nil || bytes.Contains(artifact, []byte("--invitation-file")) || !bytes.Contains(artifact, []byte("--relay")) {
		t.Fatal("optional invitation", e)
	}
	unchanged, e := os.ReadFile(configPath)
	if e != nil || !bytes.Equal(unchanged, raw) {
		t.Fatal("launch changed config")
	}
	bad := append([]string{}, args...)
	for i, arg := range bad {
		if arg == policy.ScriptSHA256 {
			bad[i] = strings.Repeat("0", 64)
		}
		if arg == outputPath {
			bad[i] = filepath.Join(dir, "rejected")
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := localLaunch(context.Background(), bad, &stdout, &stderr); code != 2 || stdout.Len() != 0 || strings.Contains(stderr.String(), "local-invitation") {
		t.Fatal("trust override accepted")
	}
	if _, e = os.Stat(filepath.Join(dir, "rejected")); !os.IsNotExist(e) {
		t.Fatal("rejected output exists")
	}
}
