package release

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	bootstrapscripts "github.com/ZaneL1u/share-your-terminal/scripts/bootstrap"
)

var (
	onelineKeyOnce sync.Once
	onelineKey     *rsa.PrivateKey
)

func onelinePrivateKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	onelineKeyOnce.Do(func() {
		k, e := rsa.GenerateKey(rand.Reader, 3072)
		if e != nil {
			panic(e)
		}
		onelineKey = k
	})
	return onelineKey
}

type releaseFixture struct {
	dir    string
	key    *rsa.PrivateKey
	policy PublisherPolicy
}

// newReleaseFixture writes a synthetic signed release directory with direct
// binary assets. The private key stays in this process.
func newReleaseFixture(t *testing.T, version string, ids ...string) releaseFixture {
	t.Helper()
	key := onelinePrivateKey(t)
	f := releaseFixture{dir: t.TempDir(), key: key, policy: PublisherPolicy{Publisher: "test-oneline", Mode: TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}}
	der, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	f.write(t, PublisherKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	for _, id := range ids {
		f.target(t, id, version, []byte("binary "+id))
	}
	return f
}

func (f releaseFixture) write(t *testing.T, name string, b []byte) {
	t.Helper()
	if e := os.WriteFile(filepath.Join(f.dir, name), b, 0600); e != nil {
		t.Fatal(e)
	}
}

func (f releaseFixture) target(t *testing.T, id, version string, binary []byte) {
	t.Helper()
	goos, goarch, _ := strings.Cut(id, "-")
	sum := sha256.Sum256(binary)
	m := Manifest{Publisher: f.policy.Publisher, Version: version, OS: goos, Arch: goarch, Asset: "syt-" + id, Size: int64(len(binary)), SHA256: hex.EncodeToString(sum[:]), BinarySize: int64(len(binary)), BinarySHA256: hex.EncodeToString(sum[:])}
	raw, e := m.Encode()
	if e != nil {
		t.Fatal(e)
	}
	f.sign(t, id, raw)
	f.write(t, "syt-"+id, binary)
}

func (f releaseFixture) sign(t *testing.T, id string, raw []byte) {
	t.Helper()
	sig, e := SignManifest(raw, f.key, f.policy)
	if e != nil {
		t.Fatal(e)
	}
	f.write(t, id+".manifest", raw)
	f.write(t, id+".manifest.sig", sig)
}

func defaultSettings() (config.Launch, string) {
	d := config.Defaults()
	return d.Launch, d.TargetDownload.Mode
}

func newTestOneLine(t *testing.T, set *ReleaseSet, settings LaunchSettings) *OneLine {
	t.Helper()
	o, e := NewOneLine("https://relay.example", set, settings)
	if e != nil {
		t.Fatal(e)
	}
	return o
}

var allTargets = []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64", "windows-arm64"}

func TestP09ReleaseDirectoryVerification(t *testing.T) {
	f := newReleaseFixture(t, "1.2.3-test", allTargets...)
	set, e := LoadReleaseDirectory(f.dir)
	if e != nil {
		t.Fatal(e)
	}
	if set.Version() != "1.2.3-test" || set.Publisher().Publisher != "test-oneline" || set.Publisher().Mode != TestCandidate || strings.Join(set.Targets(), ",") != strings.Join(allTargets, ",") || len(set.Paths()) != 18 {
		t.Fatalf("set %q %q %q", set.Version(), set.Targets(), set.Paths())
	}
	partial := newReleaseFixture(t, "1.2.3-test", "linux-arm64")
	if set, e = LoadReleaseDirectory(partial.dir); e != nil || strings.Join(set.Targets(), ",") != "linux-arm64" {
		t.Fatal("partial release", e)
	}
	if _, e = LoadReleaseDirectory("relative"); e == nil {
		t.Fatal("relative directory accepted")
	}
	if _, e = LoadReleaseDirectory(filepath.Join(t.TempDir(), "absent")); !errors.Is(e, ErrLaunchUnavailable) {
		t.Fatal("absent directory", e)
	}
	if _, e = LoadReleaseDirectory(newReleaseFixture(t, "1.2.3-test").dir); !errors.Is(e, ErrLaunchUnavailable) {
		t.Fatal("key without releases", e)
	}
	refused := map[string]func(t *testing.T, f releaseFixture){
		"bad-signature": func(t *testing.T, f releaseFixture) {
			sig, _ := os.ReadFile(filepath.Join(f.dir, "linux-amd64.manifest.sig"))
			sig[10] ^= 1
			f.write(t, "linux-amd64.manifest.sig", sig)
		},
		"other-publisher-key": func(t *testing.T, f releaseFixture) {
			other, e := rsa.GenerateKey(rand.Reader, 3072)
			if e != nil {
				t.Fatal(e)
			}
			der, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
			f.write(t, PublisherKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		},
		"asset-digest": func(t *testing.T, f releaseFixture) {
			b, _ := os.ReadFile(filepath.Join(f.dir, "syt-darwin-arm64"))
			b[0] ^= 1
			f.write(t, "syt-darwin-arm64", b)
		},
		"asset-size": func(t *testing.T, f releaseFixture) {
			f.write(t, "syt-windows-amd64", []byte("binary windows-amd64 longer"))
		},
		"asset-missing": func(t *testing.T, f releaseFixture) {
			os.Remove(filepath.Join(f.dir, "syt-linux-arm64"))
		},
		"asset-symlink": func(t *testing.T, f releaseFixture) {
			b, _ := os.ReadFile(filepath.Join(f.dir, "syt-linux-arm64"))
			f.write(t, "elsewhere", b)
			os.Remove(filepath.Join(f.dir, "syt-linux-arm64"))
			if os.Symlink(filepath.Join(f.dir, "elsewhere"), filepath.Join(f.dir, "syt-linux-arm64")) != nil {
				t.Skip("symlink unavailable")
			}
		},
		"mixed-versions": func(t *testing.T, f releaseFixture) {
			f.target(t, "windows-arm64", "1.2.4-test", []byte("binary windows-arm64"))
		},
		"manifest-under-other-target": func(t *testing.T, f releaseFixture) {
			raw, _ := os.ReadFile(filepath.Join(f.dir, "darwin-amd64.manifest"))
			sig, _ := os.ReadFile(filepath.Join(f.dir, "darwin-amd64.manifest.sig"))
			f.write(t, "linux-amd64.manifest", raw)
			f.write(t, "linux-amd64.manifest.sig", sig)
		},
		"signature-missing": func(t *testing.T, f releaseFixture) {
			os.Remove(filepath.Join(f.dir, "darwin-arm64.manifest.sig"))
		},
		"hostile-version": func(t *testing.T, f releaseFixture) {
			raw, _ := os.ReadFile(filepath.Join(f.dir, "linux-amd64.manifest"))
			raw = bytes.Replace(raw, []byte("version=1.2.3-test\n"), []byte("version=1.2.3';id;'\n"), 1)
			sum := sha256.Sum256(raw)
			sig, e := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
			if e != nil {
				t.Fatal(e)
			}
			f.write(t, "linux-amd64.manifest", raw)
			f.write(t, "linux-amd64.manifest.sig", sig)
		},
		"key-not-pem": func(t *testing.T, f releaseFixture) {
			f.write(t, PublisherKeyFile, []byte("not a key"))
		},
	}
	for name, mutate := range refused {
		t.Run(name, func(t *testing.T) {
			f := newReleaseFixture(t, "1.2.3-test", allTargets...)
			mutate(t, f)
			if set, e := LoadReleaseDirectory(f.dir); e == nil || set != nil {
				t.Fatal("tampered release accepted")
			}
		})
	}
}

func TestP09OriginValidation(t *testing.T) {
	for _, ok := range []string{"https://relay.example", "https://relay.example:8443", "https://127.0.0.1:443", "https://a-b.c-d.example"} {
		if !ValidOrigin(ok) {
			t.Fatalf("valid origin refused %q", ok)
		}
	}
	for _, bad := range []string{"", "http://relay.example", "https://relay.example/", "https://relay.example/path", "https://relay.example?x=1", "https://relay.example#f", "https://user@relay.example", "https://relay.example';id;'", "https://relay.example$(id)", "https://re`id`.example", "https://relay.example\n", "https://relay.example\\x", "https://relay example", "https://[::1]:443", "https://relay.example:0", "https://relay.example:99999", "https://relay.example:08", "https://rélay.example", "https://.relay.example", "https://relay..example", "https://-relay.example", "https://relay.example:", "https://"} {
		if ValidOrigin(bad) {
			t.Fatalf("hostile origin accepted %q", bad)
		}
		if _, e := NewOneLine(bad, nil, defaultSettings); e == nil {
			t.Fatalf("one-line origin accepted %q", bad)
		}
	}
}

func TestP09ScriptQuoting(t *testing.T) {
	if q, e := shellQuote("a'b $(id) `x`"); e != nil || q != `'a'\''b $(id) `+"`x`"+`'` {
		t.Fatalf("sh quote %q %v", q, e)
	}
	if q, e := powerShellQuote("a'b $(id) `x`"); e != nil || q != "'a''b $(id) `x`'" {
		t.Fatalf("ps quote %q %v", q, e)
	}
	for _, bad := range []string{"a\nb", "a\rb", "\x00", "\x1b[31m", "a’b", "é"} {
		if _, e := shellQuote(bad); e == nil {
			t.Fatalf("sh quoted %q", bad)
		}
		if _, e := powerShellQuote(bad); e == nil {
			t.Fatalf("ps quoted %q", bad)
		}
	}
}

// heredocBody returns the embedded bootstrap for one target of a /mac script.
func heredocBody(t *testing.T, script, id string) string {
	t.Helper()
	delimiter := "SYT_BOOTSTRAP_" + strings.ToUpper(strings.ReplaceAll(id, "-", "_")) + "_EOF"
	start := strings.Index(script, "<<'"+delimiter+"'\n")
	if start < 0 {
		t.Fatalf("no heredoc for %s", id)
	}
	rest := script[start+len("<<'"+delimiter+"'\n"):]
	end := strings.Index(rest, "\n"+delimiter+"\n")
	if end < 0 {
		t.Fatalf("unterminated heredoc for %s", id)
	}
	return rest[:end+1]
}

func TestP09OneLineScriptsPinRelease(t *testing.T) {
	f := newReleaseFixture(t, "1.2.3-test", allTargets...)
	set, e := LoadReleaseDirectory(f.dir)
	if e != nil {
		t.Fatal(e)
	}
	o := newTestOneLine(t, set, defaultSettings)
	der, _ := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
	fingerprint := sha256.Sum256(der)
	keyPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	mac, e := o.POSIXScript()
	if e != nil {
		t.Fatal(e)
	}
	text := string(mac)
	for _, want := range []string{
		"#!/bin/sh\n",
		"curl -fsSL https://relay.example/mac | sh",
		"release 1.2.3-test",
		"publisher test-oneline (closed-test-candidate)",
		hex.EncodeToString(fingerprint[:]),
		"trusts that platform",
		"is not consent",
		"--download \"$syt_base\" 'cached' auto 'host' '--lang' 'auto' '--show-tui=true' '--relay' 'https://relay.example' </dev/tty",
		"\nsyt_launch \"$@\"\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("/mac lacks %q", want)
		}
	}
	if strings.Contains(text, "--yes") || strings.Contains(text, "invitation") || strings.Contains(text, "windows-") {
		t.Fatal("/mac carries skip-consent, invitation or Windows content")
	}
	if !strings.HasSuffix(text, "syt_launch \"$@\"\n") {
		t.Fatal("/mac runs before the whole script is read")
	}
	for _, id := range allTargets[:4] {
		goos, goarch, _ := strings.Cut(id, "-")
		want, e := RenderBootstrap(bootstrapscripts.POSIX(), set.policy, Expectation{Version: "1.2.3-test", OS: goos, Arch: goarch, Asset: "syt-" + id})
		if e != nil {
			t.Fatal(e)
		}
		body := heredocBody(t, text, id)
		if body != string(want) || !strings.Contains(body, keyPEM) || !strings.Contains(body, "v!=\"test-oneline\"") || !strings.Contains(body, "v!=\"1.2.3-test\"") {
			t.Fatalf("/mac %s does not embed the exact pinned bootstrap", id)
		}
		if !strings.Contains(text, " "+id+")\n  syt_base='https://relay.example/releases/"+id+"'\n") {
			t.Fatalf("/mac %s base", id)
		}
	}

	win, e := o.WindowsScript()
	if e != nil {
		t.Fatal(e)
	}
	wtext := string(win)
	for _, want := range []string{"irm https://relay.example/win | iex", "release 1.2.3-test", "publisher test-oneline (closed-test-candidate)", hex.EncodeToString(fingerprint[:]), "trusts that platform", "is not consent", "\n& {\n", "New-SytExecutionDirectory", "-EncodedCommand", "Preparing Windows client 1.2.3-test..."} {
		if !strings.Contains(wtext, want) {
			t.Fatalf("/win lacks %q", want)
		}
	}
	if strings.Contains(wtext, "--yes") || strings.Contains(wtext, "darwin-") || strings.Contains(wtext, "ExecutionPolicy") || regexp.MustCompile(`(?m)^\s*exit\b`).MatchString(wtext) {
		t.Fatal("/win carries skip-consent, other targets, policy changes or a session-closing exit")
	}
	mod, exp, _ := set.policy.PublicParameters()
	line := regexp.MustCompile(`if\(\$sytArch -ceq '(AMD64|ARM64)'\)\{\$sytDigest='([0-9a-f]{64})';\$sytCommand='((?:[^']|'')*)';\$sytScript='([A-Za-z0-9+/=]+)'\}`)
	matches := line.FindAllStringSubmatch(wtext, -1)
	if len(matches) != 2 {
		t.Fatalf("/win targets %d", len(matches))
	}
	for _, m := range matches {
		id := "windows-" + strings.ToLower(m[1])
		script, e := base64.StdEncoding.DecodeString(m[4])
		if e != nil {
			t.Fatal(e)
		}
		want, e := RenderBootstrap(bootstrapscripts.Windows(), set.policy, Expectation{Version: "1.2.3-test", OS: "windows", Arch: strings.ToLower(m[1]), Asset: "syt-" + id})
		if e != nil {
			t.Fatal(e)
		}
		sum := sha256.Sum256(script)
		if !bytes.Equal(script, want) || m[2] != hex.EncodeToString(sum[:]) || !bytes.Contains(script, []byte(mod)) || !bytes.Contains(script, []byte(exp)) || !bytes.Contains(script, []byte("'test-oneline'")) || !bytes.Contains(script, []byte("'1.2.3-test'")) {
			t.Fatalf("/win %s does not embed the exact pinned bootstrap", id)
		}
		inner := strings.ReplaceAll(m[3], "''", "'")
		if !strings.Contains(inner, "-cne '"+m[2]+"'") || !strings.Contains(inner, "-ShowProgress -BaseURL 'https://relay.example/releases/"+id+"' -Mode 'cached' -Cache 'auto' -Arguments @('host','--lang','auto','--show-tui=true','--relay','https://relay.example')") || !strings.Contains(inner, "$f='@@SYT_BOOTSTRAP_PATH@@'") {
			t.Fatalf("/win %s child command %q", id, inner)
		}
	}
}

func TestP09OneLineLaunchSettings(t *testing.T) {
	f := newReleaseFixture(t, "1.2.3-test", "linux-amd64", "windows-amd64")
	set, e := LoadReleaseDirectory(f.dir)
	if e != nil {
		t.Fatal(e)
	}
	var mu sync.Mutex
	launch, mode := defaultSettings()
	o := newTestOneLine(t, set, func() (config.Launch, string) { mu.Lock(); defer mu.Unlock(); return launch, mode })
	mu.Lock()
	launch.Consent, launch.Language, launch.ShowTUI, mode = "skip", "zh-CN", false, "ephemeral"
	mu.Unlock()
	mac, e := o.POSIXScript()
	if e != nil {
		t.Fatal(e)
	}
	win, e := o.WindowsScript()
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{string(mac), string(win)} {
		if !strings.Contains(s, "NOTICE: this platform enables skip-consent launch") || !strings.Contains(s, "skips the consent prompt (--yes)") {
			t.Fatal("skip-consent not visible")
		}
	}
	if !strings.Contains(string(mac), "'ephemeral' auto 'host' '--lang' 'zh-CN' '--show-tui=false' '--yes' '--relay' 'https://relay.example' </dev/tty") {
		t.Fatal("/mac skip arguments")
	}
	if !strings.Contains(string(win), "-Mode ''ephemeral'' -Cache ''auto'' -Arguments @(''host'',''--lang'',''zh-CN'',''--show-tui=false'',''--yes'',''--relay'',''https://relay.example'')") {
		t.Fatal("/win skip arguments")
	}
	mu.Lock()
	launch.Consent = "prompt"
	mu.Unlock()
	if mac, _ = o.POSIXScript(); strings.Contains(string(mac), "--yes") {
		t.Fatal("prompt launch still skips consent")
	}
	// Invalid settings refuse rendering rather than emit a partial script.
	for _, bad := range []func(){func() { launch.Consent = "always" }, func() { launch.Consent = "prompt"; mode = "auto" }, func() { mode = "cached"; launch.Language = "en';id;'" }} {
		mu.Lock()
		bad()
		mu.Unlock()
		if _, e = o.POSIXScript(); e == nil {
			t.Fatal("invalid settings rendered")
		}
		if _, e = o.WindowsScript(); e == nil {
			t.Fatal("invalid settings rendered")
		}
	}
	// A platform without a target family refuses that script.
	only := newReleaseFixture(t, "1.2.3-test", "darwin-arm64")
	set, e = LoadReleaseDirectory(only.dir)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = newTestOneLine(t, set, defaultSettings).WindowsScript(); !errors.Is(e, ErrLaunchUnavailable) {
		t.Fatal("/win without Windows release", e)
	}
	if _, e = newTestOneLine(t, nil, defaultSettings).POSIXScript(); !errors.Is(e, ErrLaunchUnavailable) {
		t.Fatal("/mac without release", e)
	}
}

func TestP09OneLineScriptSyntax(t *testing.T) {
	f := newReleaseFixture(t, "1.2.3-test", allTargets...)
	set, e := LoadReleaseDirectory(f.dir)
	if e != nil {
		t.Fatal(e)
	}
	for _, consent := range []string{"prompt", "skip"} {
		o := newTestOneLine(t, set, func() (config.Launch, string) {
			l, m := defaultSettings()
			l.Consent = consent
			return l, m
		})
		mac, e := o.POSIXScript()
		if e != nil {
			t.Fatal(e)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "mac.sh")
		if e = os.WriteFile(path, mac, 0600); e != nil {
			t.Fatal(e)
		}
		checked := 0
		for _, shell := range []string{"/bin/sh", "dash", "bash"} {
			p, e := exec.LookPath(shell)
			if e != nil {
				continue
			}
			if out, e := exec.Command(p, "-n", path).CombinedOutput(); e != nil {
				t.Fatalf("%s -n: %v %s", shell, e, out)
			}
			checked++
		}
		if checked == 0 {
			t.Skip("no POSIX shell available for sh -n")
		}
		win, e := o.WindowsScript()
		if e != nil {
			t.Fatal(e)
		}
		pwsh, e := exec.LookPath("pwsh")
		if e != nil && runtime.GOOS == "windows" {
			pwsh, e = exec.LookPath("powershell.exe")
		}
		if e != nil {
			t.Log("PowerShell parse check skipped: pwsh is not installed")
			continue
		}
		wpath := filepath.Join(dir, "win.ps1")
		if e = os.WriteFile(wpath, win, 0600); e != nil {
			t.Fatal(e)
		}
		parse := "$t=$null;$errors=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($env:SYT_PARSE_FILE,[ref]$t,[ref]$errors);if($errors.Count -ne 0){$errors|ForEach-Object{[Console]::Error.WriteLine($_.Message)};exit 1}"
		cmd := exec.Command(pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", parse)
		cmd.Env = append(os.Environ(), "SYT_PARSE_FILE="+wpath)
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("PowerShell parse: %v %s", e, out)
		}
	}
}

func TestP09OneLineHTTP(t *testing.T) {
	f := newReleaseFixture(t, "1.2.3-test", "darwin-arm64", "windows-amd64")
	set, e := LoadReleaseDirectory(f.dir)
	if e != nil {
		t.Fatal(e)
	}
	o := newTestOneLine(t, set, defaultSettings)
	server := httptest.NewTLSServer(o)
	defer server.Close()
	do := func(method, path string, header map[string]string) (*http.Response, []byte) {
		t.Helper()
		r, e := http.NewRequest(method, server.URL+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		for k, v := range header {
			r.Header.Set(k, v)
		}
		if r.Header.Get("Host") != "" {
			r.Host = r.Header.Get("Host")
		}
		resp, e := server.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	wantMac, _ := o.POSIXScript()
	wantWin, _ := o.WindowsScript()
	for path, want := range map[string][]byte{"/mac": wantMac, "/win": wantWin} {
		// The configured origin is pinned; request Host and forwarding headers are ignored.
		resp, body := do(http.MethodGet, path, map[string]string{"Host": "evil.example", "X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http"})
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Set-Cookie") != "" || !bytes.Equal(body, want) || bytes.Contains(body, []byte("evil")) {
			t.Fatalf("%s %d %v", path, resp.StatusCode, resp.Header)
		}
		if resp, body = do(http.MethodHead, path, nil); resp.StatusCode != 200 || len(body) != 0 || resp.ContentLength != int64(len(want)) {
			t.Fatalf("HEAD %s", path)
		}
		for _, c := range []struct{ method, path string }{{http.MethodPost, path}, {http.MethodGet, path + "?x=1"}, {http.MethodDelete, path}, {http.MethodGet, path + "?"}} {
			if resp, _ := do(c.method, c.path, nil); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s %s: %d", c.method, c.path, resp.StatusCode)
			}
		}
	}
	for path, want := range map[string]string{"/releases/darwin-arm64/manifest": "darwin-arm64.manifest", "/releases/darwin-arm64/signature": "darwin-arm64.manifest.sig", "/releases/windows-amd64/syt-windows-amd64": "syt-windows-amd64"} {
		b, _ := os.ReadFile(filepath.Join(f.dir, want))
		resp, body := do(http.MethodGet, path, nil)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/octet-stream" || resp.Header.Get("Cache-Control") != "no-store" || !bytes.Equal(body, b) {
			t.Fatalf("%s %d", path, resp.StatusCode)
		}
	}
	for _, path := range []string{"/releases/linux-amd64/manifest", "/releases/darwin-arm64/publisher.pem", "/releases/darwin-arm64/syt-windows-amd64", "/releases/darwin-arm64", "/releases/../publisher.pem", "/other"} {
		if resp, _ := do(http.MethodGet, path, nil); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
	}
	// A replaced asset of another size is refused; the bootstrap's digest
	// check covers same-size changes on the target.
	f.write(t, "syt-darwin-arm64", []byte("replaced with another size"))
	if resp, _ := do(http.MethodGet, "/releases/darwin-arm64/syt-darwin-arm64", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatal("resized asset served", resp.StatusCode)
	}
	unavailable := httptest.NewTLSServer(newTestOneLine(t, nil, defaultSettings))
	defer unavailable.Close()
	for _, path := range []string{"/mac", "/win"} {
		resp, e := unavailable.Client().Get(unavailable.URL + path)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("unconfigured %s: %d", path, resp.StatusCode)
		}
	}
}

// Exercise the PowerShell download loop without a network or a Windows ACL.
// The first interactive asset response ends early. The retry is chunked,
// so its progress must use the signed size, even without Content-Length.
func TestWindowsDownloadProgress(t *testing.T) {
	source := string(bootstrapscripts.Windows())
	start := strings.Index(source, "$sytInteractive=")
	end := strings.Index(source, "if(-not $BaseURL)")
	const request = "[Net.HttpWebRequest]::Create($u)"
	if start < 0 || end <= start || strings.Count(source[start:end], request) != 1 {
		t.Fatal("cannot isolate bootstrap download functions")
	}
	script := `
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$ShowProgress=$true
[Threading.Thread]::CurrentThread.CurrentCulture=[Globalization.CultureInfo]::InvariantCulture
function New-SytFile($Path){return [IO.File]::Create($Path)}
function Assert-SytFile($Path){if(-not [IO.File]::Exists($Path)){throw 'missing partial file'}}
function New-TestRequest {
 $r=[pscustomobject]@{AllowAutoRedirect=$false;Timeout=0;ReadWriteTimeout=0}
 $r | Add-Member ScriptMethod Abort {}
 $r | Add-Member ScriptMethod GetResponse {
  $resp=[pscustomobject]@{StatusCode=200;ContentLength=-1}
  if($attempt -eq 1 -and $Asset -and $sytInteractive){$resp.ContentLength=$Max}
  $resp | Add-Member ScriptMethod Dispose {}
  $resp | Add-Member ScriptMethod GetResponseStream {
   $size=if($this.ContentLength -gt 0){1}else{$Max}
   return [IO.MemoryStream]::new([byte[]]::new($size))
  }
  return $resp
 }
 return $r
}
` + strings.Replace(source[start:end], request, "New-TestRequest", 1) + `
$url='https://release.example/asset'
Get-SytDownload $url 'redirected' 16 -Asset
$sytInteractive=$true
Get-SytDownload $url 'metadata' 16
Write-SytBar 999999 1000000
[Console]::Error.WriteLine()
Get-SytDownload $url 'asset' 1000000 -Asset
if((Get-Item 'asset').Length -ne 1000000){throw 'wrong download size'}
`
	shells := []string{"pwsh"}
	if runtime.GOOS == "windows" {
		shells = append(shells, "powershell.exe")
	}
	for _, shell := range shells {
		t.Run(shell, func(t *testing.T) {
			path, err := exec.LookPath(shell)
			if err != nil {
				t.Skip("PowerShell unavailable")
			}
			cmd := exec.CommandContext(t.Context(), path, "-NoProfile", "-NonInteractive", "-Command", script)
			cmd.Dir = t.TempDir()
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil || stdout.Len() != 0 {
				t.Fatalf("download: %v stdout=%q stderr=%q", err, stdout.String(), stderr.String())
			}
			got := strings.ReplaceAll(stderr.String(), "\r\n", "\n")
			if !strings.HasPrefix(got, "\rShare Your Terminal: Downloading [###################-]  99%") ||
				strings.Count(got, "[--------------------]   0%") != 2 ||
				!strings.Contains(got, "\nShare Your Terminal: Retrying download (2/3)...\n") ||
				!strings.HasSuffix(got, "[####################] 100% 1.00 / 1.00 MB\n") {
				t.Fatalf("unexpected progress %q", got)
			}
		})
	}
}

func TestBootstrapExecutableNames(t *testing.T) {
	f := newReleaseFixture(t, "1.2.3-test", "windows-amd64")
	for _, platform := range []string{"windows", "linux"} {
		template := bootstrapscripts.POSIX()
		if platform == "windows" {
			template = bootstrapscripts.Windows()
		}
		for _, name := range []string{"share-your-terminal", "syt"} {
			script, err := RenderBootstrap(template, f.policy, Expectation{Version: "1.2.3-test", OS: platform, Arch: "amd64", Asset: name + "-" + platform + "-amd64.zip"})
			if err != nil {
				t.Fatal(err)
			}
			want := "exec(\"$version/" + name + "\",@args)"
			if platform == "windows" {
				want = "FullName -cne '" + name + ".exe'"
			}
			if !bytes.Contains(script, []byte(want)) || bytes.Contains(script, []byte("@@CLIENT@@")) {
				t.Errorf("wrong executable name for %s %s", platform, name)
			}
		}
	}
}
