package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"github.com/coder/websocket"
)

type p07Stack struct {
	ready          *atomic.Bool
	writer         *config.Service
	account        *admin.Account
	admin          *admin.HTTP
	relay          *relay.Service
	backend, proxy *httptest.Server
	path, password string
}

func p07Setup(t *testing.T, trusted ...string) p07Stack {
	t.Helper()
	backend := httptest.NewUnstartedServer(nil)
	proxy := httptest.NewUnstartedServer(nil)
	d := config.Defaults()
	d.TLS.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
	if len(trusted) > 0 {
		d.TLS.TrustedProxyCIDRs = trusted
	}
	d.Server.PublicURL = "https://" + proxy.Listener.Addr().String()
	d.Server.HTTPListen = backend.Listener.Addr().String()
	d.Admin.BootstrapPending = false
	d.Admin.AuthEpoch = 1
	password := "synthetic-password-012345"
	var e error
	d.Admin.PasswordHash, e = admin.NewHasher().Hash(context.Background(), password)
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(t.TempDir(), "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "server.toml")
	writer, e := config.Initialize(context.Background(), path, d, config.Overrides{})
	if e != nil {
		t.Fatal(e)
	}
	account, e := admin.Open(context.Background(), writer)
	if e != nil {
		t.Fatal(e)
	}
	management, e := admin.NewHTTP(account, admin.HTTPOptions{})
	if e != nil {
		t.Fatal(e)
	}
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	service, e := relay.NewConfiguredService(writer.Snapshot().Values(), relay.Infrastructure{Signing: signing, Gateway: gateway})
	if e != nil {
		t.Fatal(e)
	}
	ready := &atomic.Bool{}
	ready.Store(true)
	service.MountManagement(management, func() bool { return ready.Load() && !writer.Degraded() })
	service.SetAdmissionRates(func() (uint64, uint64) {
		v := writer.Snapshot().Values()
		return v.Limits.MaxRegistrationAttemptsPerMinutePerSource, v.Limits.MaxLoginAttemptsPerMinutePerSource
	})
	backend.Config = service.HTTPServer(tls.Certificate{})
	backend.Start()
	u, _ := url.Parse(backend.URL)
	reverse := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(u)
		p.Out.Host = proxy.Listener.Addr().String()
		for k := range p.Out.Header {
			low := strings.ToLower(k)
			if low == "forwarded" || low == "x-real-ip" || strings.HasPrefix(low, "x-forwarded-") {
				p.Out.Header.Del(k)
			}
		}
		source, _, err := net.SplitHostPort(p.In.RemoteAddr)
		if err != nil {
			return
		}
		p.Out.Header.Set("X-Forwarded-Proto", "https")
		p.Out.Header.Set("X-Forwarded-Host", p.Out.Host)
		p.Out.Header.Set("X-Forwarded-For", source)
	}, ErrorLog: backend.Config.ErrorLog}
	proxy.Config.Handler = reverse
	proxy.Config.ErrorLog = backend.Config.ErrorLog
	proxy.StartTLS()
	proxy.Client().Timeout = 4 * time.Second
	t.Cleanup(func() { management.Close(); service.Close(); backend.Close(); proxy.Close(); account.Close() })
	return p07Stack{ready, writer, account, management, service, backend, proxy, path, password}
}
func p07Request(t *testing.T, f p07Stack, path, method, body string, cookie *http.Cookie, csrf string) (int, []byte, []*http.Cookie) {
	t.Helper()
	r, _ := http.NewRequest(method, f.proxy.URL+path, strings.NewReader(body))
	r.Header.Set("Origin", f.proxy.URL)
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if csrf != "" {
		r.Header.Set("X-CSRF-Token", csrf)
	}
	response, e := f.proxy.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	b, e := io.ReadAll(io.LimitReader(response.Body, 65537))
	if e != nil || len(b) > 65536 {
		t.Fatal("response bound")
	}
	return response.StatusCode, b, response.Cookies()
}
func p07Login(t *testing.T, f p07Stack) (*http.Cookie, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"password": f.password})
	status, b, cookies := p07Request(t, f, "/api/login", "POST", string(body), nil, "")
	if status != 200 || len(cookies) != 1 {
		t.Fatal("login", status)
	}
	var dto struct {
		CSRF string `json:"csrf_token"`
	}
	if json.Unmarshal(b, &dto) != nil || len(dto.CSRF) != 43 {
		t.Fatal("csrf")
	}
	return cookies[0], dto.CSRF
}

func TestP07PasswordTransaction(t *testing.T) {
	f := p07Setup(t)
	cookie, csrf := p07Login(t, f)
	old := f.writer.Snapshot()
	d := old.DiskValues()
	d.Revision++
	raw, e := config.Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	raw = []byte(strings.Replace(string(raw), "[admin]", "[admin]\npassword_plaintext = 'synthetic-new-password-012345'", 1))
	if e = os.WriteFile(f.path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = config.Load(raw, config.Overrides{}); e == nil {
		t.Fatal("normal parser accepted plaintext")
	}
	status, _, _ := p07Request(t, f, "/api/config/check", "POST", "{}", cookie, csrf)
	if status != 200 {
		t.Fatal("refresh", status)
	}
	disk, e := os.ReadFile(f.path)
	if e != nil || bytes.Contains(disk, []byte("password_plaintext")) || bytes.Contains(disk, []byte("synthetic-new-password")) {
		t.Fatal("plaintext persisted")
	}
	if f.account.Verify(context.Background(), "synthetic-new-password-012345") != nil || f.account.Verify(context.Background(), f.password) == nil {
		t.Fatal("account publication")
	}
	status, _, _ = p07Request(t, f, "/api/config", "GET", "", cookie, "")
	if status != 401 {
		t.Fatal("old login retained")
	}
	f.password = "synthetic-new-password-012345"
	cookie, csrf = p07Login(t, f)
	revision := f.writer.Snapshot().Revision()
	patch := func(rev uint64) string {
		b, _ := json.Marshal(map[string]any{"expected_revision": rev, "consent": "skip", "language": "zh-CN", "show_tui": true, "notice_zh": "", "notice_en": "", "login_limit": 2, "registration_limit": 2})
		return string(b)
	}
	status, b, _ := p07Request(t, f, "/api/config", "PATCH", patch(revision), cookie, csrf)
	if status != 200 || !bytes.Contains(b, []byte(`"consent":"skip"`)) {
		t.Fatal("patch", status)
	}
	status, _, _ = p07Request(t, f, "/api/config", "PATCH", patch(revision), cookie, csrf)
	if status != 409 {
		t.Fatal("CAS conflict", status)
	}
	for _, forbidden := range []string{"password_hash", "routing", "private_key", "bootstrap", "grant", "command", "host"} {
		if bytes.Contains(b, []byte(forbidden)) {
			t.Fatal("config DTO exposed forbidden field")
		}
	}
	// The operator authorization notice is saved, returned and hot-applied;
	// an undisplayable sentence or a missing field is refused.
	revision = f.writer.Snapshot().Revision()
	withNotice := func(rev uint64, zh, en string) string {
		m := map[string]any{"expected_revision": rev, "consent": "prompt", "language": "auto", "show_tui": true, "notice_zh": zh, "notice_en": en, "login_limit": 2, "registration_limit": 2}
		b, _ := json.Marshal(m)
		return string(b)
	}
	zh, en := "本次仅授权 Example Assist（assist.example.com）进行远程协助", "This session only authorizes Example Assist to assist remotely"
	status, b, _ = p07Request(t, f, "/api/config", "PATCH", withNotice(revision, zh, en), cookie, csrf)
	if status != 200 {
		t.Fatal("notice patch", status)
	}
	var view struct {
		Persisted, Effective struct {
			NoticeZH string `json:"notice_zh"`
			NoticeEN string `json:"notice_en"`
		}
	}
	if json.Unmarshal(b, &view) != nil || view.Persisted.NoticeZH != zh || view.Effective.NoticeZH != zh || view.Persisted.NoticeEN != en || view.Effective.NoticeEN != en {
		t.Fatalf("notice not saved and hot-applied: %s", b)
	}
	if got := f.writer.Snapshot().DiskValues().Launch.NoticeZH; got != zh {
		t.Fatalf("notice not persisted: %q", got)
	}
	revision = f.writer.Snapshot().Revision()
	for _, bad := range []string{"two\nlines", " padded ", strings.Repeat("字", 201)} {
		if status, _, _ = p07Request(t, f, "/api/config", "PATCH", withNotice(revision, bad, ""), cookie, csrf); status != 400 {
			t.Fatalf("invalid notice %q accepted: %d", bad, status)
		}
	}
	missing := `{"expected_revision":` + fmt.Sprint(revision) + `,"consent":"prompt","language":"auto","show_tui":true,"login_limit":2,"registration_limit":2}`
	if status, _, _ = p07Request(t, f, "/api/config", "PATCH", missing, cookie, csrf); status != 400 {
		t.Fatalf("patch without notice fields accepted: %d", status)
	}
}

func TestP07ProxyTrust(t *testing.T) {
	t.Run("untrusted-immediate-peer", func(t *testing.T) {
		untrusted := p07Setup(t, "192.0.2.1/32")
		status, _, _ := p07Request(t, untrusted, "/api/login", "POST", `{"password":"synthetic-password-012345"}`, nil, "")
		if status != 403 {
			t.Fatal("untrusted proxy accepted", status)
		}
	})

	f := p07Setup(t)
	cookie, csrf := p07Login(t, f)
	revision := f.writer.Snapshot().Revision()
	patch := `{"expected_revision":` + fmt.Sprint(revision) + `,"consent":"prompt","language":"auto","show_tui":true,"notice_zh":"","notice_en":"","login_limit":1,"registration_limit":1}`
	status, _, _ := p07Request(t, f, "/api/config", "PATCH", patch, cookie, csrf)
	if status != 200 {
		t.Fatal("rate update", status)
	}
	// The HTTPS edge overwrites client-provided source identities. Forgery cannot
	// obtain another bucket after the already consumed login allowance shrinks.
	request, _ := http.NewRequest("POST", f.proxy.URL+"/api/login", strings.NewReader(`{"password":"wrong-password-012345"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", f.proxy.URL)
	request.Header.Set("X-Forwarded-For", "192.0.2.99")
	response, e := f.proxy.Client().Do(request)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 429 {
		t.Fatal("source quota bypass", response.StatusCode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, _, e := websocket.Dial(ctx, "wss"+f.proxy.URL[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: f.proxy.Client(), Subprotocols: []string{protocol.Subprotocol}})
	if e != nil {
		t.Fatal("real proxy WSS", e)
	}
	hello, _ := protocol.Hello(protocol.Register)
	sendFrame(t, c, protocol.HELLO, hello)
	frame, e := readFrame(c)
	c.CloseNow()
	if e != nil || frame.Type != protocol.CHALLENGE {
		t.Fatal("proxy challenge")
	}
	c, response, e = websocket.Dial(ctx, "wss"+f.proxy.URL[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: f.proxy.Client(), Subprotocols: []string{protocol.Subprotocol}, HTTPHeader: http.Header{"X-Forwarded-For": []string{"192.0.2.98"}}})
	if e == nil {
		c.CloseNow()
		t.Fatal("registration quota bypass")
	}
	if response == nil || response.StatusCode != 429 {
		t.Fatal("quota response")
	}
	response.Body.Close()
	for _, bad := range []string{"comma", "unknown", "wrong-proto", "wrong-host", "wrong-origin", "noncanonical", "missing"} {
		t.Run(bad, func(t *testing.T) {
			r, _ := http.NewRequest("POST", f.backend.URL+"/api/login", strings.NewReader(`{"password":"wrong-password-012345"}`))
			r.Host = f.proxy.Listener.Addr().String()
			r.Header.Set("Origin", f.proxy.URL)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Forwarded-Proto", "https")
			r.Header.Set("X-Forwarded-Host", r.Host)
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
			switch bad {
			case "comma":
				r.Header.Set("X-Forwarded-For", "127.0.0.1,192.0.2.1")
			case "unknown":
				r.Header.Set("X-Forwarded-Client-Cert", "forged")
			case "wrong-proto":
				r.Header.Set("X-Forwarded-Proto", "http")
			case "wrong-host":
				r.Header.Set("X-Forwarded-Host", "evil.example")
			case "wrong-origin":
				r.Header.Set("Origin", "https://evil.example")
			case "noncanonical":
				r.Header.Set("X-Forwarded-For", "::ffff:127.0.0.1")
			case "missing":
				r.Header.Del("X-Forwarded-Proto")
			}
			response, e := f.backend.Client().Do(r)
			if e != nil {
				t.Fatal(e)
			}
			response.Body.Close()
			if response.StatusCode != 403 {
				t.Fatal("invalid proxy accepted", response.StatusCode)
			}
		})
	}
}

func TestP07HealthTransport(t *testing.T) {
	f := p07Setup(t)
	for _, path := range []string{"/health", "/live"} {
		r, e := f.backend.Client().Get(f.backend.URL + path)
		if e != nil {
			t.Fatal(e)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != 200 || string(b) != "ok\n" {
			t.Fatal("local health")
		}
	}
	r, _ := http.NewRequest("GET", f.backend.URL+"/health", nil)
	r.Header.Set("X-Forwarded-For", "127.0.0.1")
	response, e := f.backend.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatal("health source bypass")
	}
	f.ready.Store(false) // no concurrent requests during fixture policy replacement
	response, e = f.backend.Client().Get(f.backend.URL + "/health")
	if e != nil {
		t.Fatal(e)
	}
	b, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 503 || len(b) != 0 {
		t.Fatal("degraded metadata")
	}
	response, e = f.backend.Client().Get(f.backend.URL + "/live")
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("liveness")
	}
}

func TestP07FutureLaunchConsent(t *testing.T) {
	grant, e := consent.Request(context.Background(), true, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer grant.Revoke()
	launch := config.Defaults().Launch
	prompt, e := release.NewFutureLaunch(launch)
	if e != nil {
		t.Fatal(e)
	}
	launch.Consent = "skip"
	launch.Language = "zh-CN"
	launch.ShowTUI = false
	skip, e := release.NewFutureLaunch(launch)
	if e != nil || !strings.Contains(skip.Warning(), "--yes") {
		t.Fatal("deliberate local warning")
	}
	if strings.Contains(strings.Join(prompt.Arguments(), " "), "--yes") || !strings.Contains(strings.Join(skip.Arguments(), " "), "--yes") || !strings.Contains(strings.Join(skip.Arguments(), " "), "--show-tui=false") {
		t.Fatal("snapshot arguments")
	}
	if _, e = consent.Request(context.Background(), false, nil); e == nil {
		t.Fatal("default No")
	}
	if grant.Check() != nil {
		t.Fatal("running grant changed")
	}
	for _, hostile := range []string{"en';exit 1", "en\n--yes", "skip --yes"} {
		bad := launch
		bad.Language = hostile
		if _, e = release.NewFutureLaunch(bad); e == nil {
			t.Fatal("hostile enum")
		}
	}
	// Native reviewed Unix bootstrap exercises exact signed asset and argv handoff.
	// Windows transport execution remains a separate native matrix requirement.

	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	helper := []byte("package main\nimport(\"os\";\"encoding/json\")\nfunc main(){json.NewEncoder(os.Stdout).Encode(os.Args[1:]);os.Stderr.WriteString(\"synthetic-stderr\\n\");os.Exit(7)}\n")
	sourcePath := filepath.Join(dir, "argv.go")
	if e = os.WriteFile(sourcePath, helper, 0600); e != nil {
		t.Fatal(e)
	}
	binaryPath := filepath.Join(dir, "syt.bin")
	buildCtx, cancelBuild := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancelBuild()
	if output, e := exec.CommandContext(buildCtx, "go", "build", "-o", binaryPath, sourcePath).CombinedOutput(); e != nil {
		t.Fatalf("argv helper %v %s", e, output)
	}
	binary, e := os.ReadFile(binaryPath)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(binary)
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	policy := release.PublisherPolicy{Publisher: "test-p07", Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	want := release.Expectation{Version: "1.2.3-test", OS: runtime.GOOS, Arch: runtime.GOARCH, Asset: "syt.bin"}
	manifest := release.Manifest{Publisher: policy.Publisher, Version: want.Version, OS: want.OS, Arch: want.Arch, Asset: want.Asset, Size: int64(len(binary)), SHA256: hex.EncodeToString(sum[:]), BinarySize: int64(len(binary)), BinarySHA256: hex.EncodeToString(sum[:])}
	raw, e := manifest.Encode()
	if e != nil {
		t.Fatal(e)
	}
	signature, e := release.SignManifest(raw, key, policy)
	if e != nil {
		t.Fatal(e)
	}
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
	scriptSum := sha256.Sum256(script)
	policy.ScriptSHA256 = hex.EncodeToString(scriptSum[:])
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bootstrap":
			_, _ = w.Write(script)
		case "/manifest":
			_, _ = w.Write(raw)
		case "/signature":
			_, _ = w.Write(signature)
		case "/syt.bin":
			_, _ = w.Write(binary)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	ca := filepath.Join(dir, "ca.pem")
	if e = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	for _, choice := range []struct {
		name    string
		options release.FutureLaunch
	}{{"prompt", prompt}, {"skip", skip}} {
		t.Run(choice.name, func(t *testing.T) {
			home := filepath.Join(dir, choice.name)
			if e = controller.PrivateDirectory(home); e != nil {
				t.Fatal(e)
			}
			localOptions, err := choice.options.WithTarget(release.TargetLocalOptions{Relay: server.URL, InvitationFile: filepath.Join(home, "invitation file")})
			if err != nil {
				t.Fatal(err)
			}
			line, e := localOptions.Launcher(template, server.URL+"/bootstrap", server.URL, "auto", "ephemeral", policy, want)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "/bin/sh", "-c", line)
			if runtime.GOOS == "windows" {
				pin := sha256.Sum256(server.Certificate().Raw)
				// Process-local test verifier pins the synthetic loopback TLS certificate.
				// It never alters the user's certificate store or production scripts.
				cs := `using System;using System.Net;using System.Net.Security;using System.Security.Cryptography;using System.Security.Cryptography.X509Certificates;public static class SytP07FixtureTLS {static bool Verify(object sender,X509Certificate cert,X509Chain chain,SslPolicyErrors errors){using(var sha=SHA256.Create()){return Convert.ToBase64String(sha.ComputeHash(cert.GetRawCertData()))=="` + base64.StdEncoding.EncodeToString(pin[:]) + `";}}public static void Install(){ServicePointManager.ServerCertificateValidationCallback=Verify;}}`
				command = exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "Add-Type -TypeDefinition '"+cs+"'; [SytP07FixtureTLS]::Install(); "+line)
			}
			command.Env = append(withoutPS7ModulePath(os.Environ()), "HOME="+home, "XDG_CACHE_HOME="+home, "CURL_CA_BUNDLE="+ca)
			var stdout, stderr bytes.Buffer
			command.Stdout = &stdout
			command.Stderr = &stderr
			e = command.Run()
			var exit *exec.ExitError
			if !errors.As(e, &exit) || exit.ExitCode() != 7 || stderr.String() != "synthetic-stderr\n" {
				t.Fatalf("exact bootstrap result %v stderr %q", e, stderr.String())
			}
			var args []string
			if json.Unmarshal(stdout.Bytes(), &args) != nil || len(args) != len(localOptions.Arguments())+1 || !reflect.DeepEqual(args[:len(args)-1], localOptions.Arguments()) || !strings.HasPrefix(args[len(args)-1], "--cache-dir=") {
				t.Fatalf("real argv %q", args)
			}
			if grant.Check() != nil {
				t.Fatal("existing authorization changed")
			}
		})
	}
	bad := policy
	bad.ScriptSHA256 = strings.Repeat("0", 64)
	if _, e = skip.Launcher(template, server.URL+"/bootstrap", server.URL, "auto", "cached", bad, want); e == nil {
		t.Fatal("script trust bypass")
	}
	wrong := want
	wrong.Version = "1.2.4-test"
	if _, e = skip.Launcher(template, server.URL+"/bootstrap", server.URL, "auto", "cached", policy, wrong); e == nil {
		t.Fatal("version trust bypass")
	}
}

// withoutPS7ModulePath drops PSModulePath on Windows before a Windows
// PowerShell 5.1 child starts. A PowerShell 7 parent exports its own module
// path, and an inheriting powershell.exe cannot autoload built-in modules
// such as Microsoft.PowerShell.Utility (Get-FileHash). End users run the
// launcher in their own shell, so this changes the fixture, not the product.
func withoutPS7ModulePath(env []string) []string {
	if runtime.GOOS != "windows" {
		return env
	}
	out := make([]string, 0, len(env))
	for _, v := range env {
		if k, _, _ := strings.Cut(v, "="); strings.EqualFold(k, "PSModulePath") {
			continue
		}
		out = append(out, v)
	}
	return out
}
