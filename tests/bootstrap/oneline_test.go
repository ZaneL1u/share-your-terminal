package bootstrap

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

// onelineRelease writes a synthetic signed release directory with one direct
// binary asset per target. Only public data is written.
func onelineRelease(t *testing.T, key *rsa.PrivateKey, version string, assets map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	p := release.PublisherPolicy{Publisher: "test-oneline", Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	der, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	write(t, filepath.Join(dir, release.PublisherKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	for id, binary := range assets {
		goos, goarch, _ := strings.Cut(id, "-")
		sum := sha256.Sum256(binary)
		m := release.Manifest{Publisher: p.Publisher, Version: version, OS: goos, Arch: goarch, Asset: "syt-" + id, Size: int64(len(binary)), SHA256: hex.EncodeToString(sum[:]), BinarySize: int64(len(binary)), BinarySHA256: hex.EncodeToString(sum[:])}
		raw, e := m.Encode()
		if e != nil {
			t.Fatal(e)
		}
		sig, e := release.SignManifest(raw, key, p)
		if e != nil {
			t.Fatal(e)
		}
		write(t, filepath.Join(dir, id+".manifest"), raw)
		write(t, filepath.Join(dir, id+".manifest.sig"), sig)
		write(t, filepath.Join(dir, "syt-"+id), binary)
	}
	return dir
}

// buildSyt compiles the real target program once per test.
func buildSyt(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "syt")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", out, "./cmd/syt")
	cmd.Dir = bootstrapSource(t)
	cmd.WaitDelay = 10 * time.Second
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("build share-your-terminal: %v %s", e, b)
	}
	return out
}

var shellWord = regexp.MustCompile(`'((?:[^']|'\\'')*)'`)

// TestP09GeneratedLaunchArgumentsAcceptedBySytHost parses every generated
// launch argument list with the real share-your-terminal host flag parser. `syt ... --help`
// validates the complete argument list before printing help, and the cache
// option the bootstrap appends is included.
func TestP09GeneratedLaunchArgumentsAcceptedBySytHost(t *testing.T) {
	syt := buildSyt(t)
	accepted := func(args []string) bool {
		return exec.Command(syt, append(append(append([]string{}, args...), "--cache-dir="+filepath.Join(t.TempDir(), "cache")), "--help")...).Run() == nil
	}
	// Negative controls prove the parser rejects the retired flags.
	for _, retired := range [][]string{{"--gateway-pin", "SHA256:x"}, {"--bundle-output", "/tmp/b"}, {"--openssh-output", "/tmp/o"}, {"--gateway-address", "relay.example:2222"}} {
		if accepted(append([]string{"host", "--relay", "https://relay.example"}, retired...)) {
			t.Fatalf("share-your-terminal host accepted retired %s", retired[0])
		}
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	set, e := release.LoadReleaseDirectory(onelineRelease(t, key, "1.2.3-test", map[string][]byte{"linux-amd64": []byte("binary"), "windows-arm64": []byte("binary")}))
	if e != nil {
		t.Fatal(e)
	}
	for _, consent := range []string{"prompt", "skip"} {
		for _, language := range []string{"auto", "zh-CN", "en"} {
			for _, show := range []bool{true, false} {
				l := config.Defaults().Launch
				l.Consent, l.Language, l.ShowTUI = consent, language, show
				f, e := release.NewFutureLaunch(l)
				if e != nil {
					t.Fatal(e)
				}
				for _, invitation := range []string{"", filepath.Join(t.TempDir(), "invitation file")} {
					g, e := f.WithTarget(release.TargetLocalOptions{Relay: "https://relay.example:8443", InvitationFile: invitation})
					if e != nil {
						t.Fatal(e)
					}
					if !accepted(g.Arguments()) {
						t.Fatalf("share-your-terminal host refused launch file arguments %q", g.Arguments())
					}
				}
				// The arguments actually rendered into GET /mac.
				o, e := release.NewOneLine("https://relay.example", set, func() (config.Launch, string) { return l, "cached" })
				if e != nil {
					t.Fatal(e)
				}
				mac, e := o.POSIXScript()
				if e != nil {
					t.Fatal(e)
				}
				line := regexp.MustCompile(`(?m)^ /bin/sh "\$syt_dir/bootstrap" --download "\$syt_base" 'cached' auto (.*) </dev/tty \|\| syt_status=\$\?$`).FindStringSubmatch(string(mac))
				if line == nil {
					t.Fatal("/mac launch line")
				}
				args := []string{}
				for _, w := range shellWord.FindAllStringSubmatch(line[1], -1) {
					args = append(args, strings.ReplaceAll(w[1], `'\''`, "'"))
				}
				if len(args) < 6 || args[0] != "host" || (consent == "skip") != strings.Contains(line[1], "'--yes'") || !accepted(args) {
					t.Fatalf("share-your-terminal host refused /mac arguments %q", args)
				}
			}
		}
	}
}
