package native_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/hostedci"
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
)

// All retained values are public candidate bindings. The helper key is a
// synthetic test-local key registered in the fixture platform; the target
// prints only its public `ssh -J` line, which holds no secret.
type p05Binding struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}
type p05ShellProof struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}
type p05FixtureProof struct {
	BootstrapURL   string                  `json:"bootstrap_url"`
	Launcher       string                  `json:"launcher"`
	LauncherSHA256 string                  `json:"launcher_sha256"`
	Shells         []p05ShellProof         `json:"shells"`
	SchemaVersion  int                     `json:"schema_version"`
	OS             string                  `json:"os"`
	Arch           string                  `json:"arch"`
	Publisher      string                  `json:"publisher"`
	Bindings       []p05Binding            `json:"bindings"`
	Cases          []string                `json:"cases"`
	Script         []byte                  `json:"script"`
	Manifest       []byte                  `json:"manifest"`
	Signature      []byte                  `json:"signature"`
	Template       []byte                  `json:"template"`
	Modulus        string                  `json:"modulus"`
	Exponent       string                  `json:"exponent"`
	ResultFixtures []p05ResultFixtureProof `json:"result_fixtures,omitempty"`
}

func p05Hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func p05Write(t *testing.T, path string, b []byte) {
	t.Helper()
	if e := p05PrivateWrite(path, b); e != nil {
		t.Fatal("private fixture write", e)
	}
}
func p05Directory(t *testing.T, parent, name string) string {
	t.Helper()
	p := filepath.Join(parent, name)
	if e := controller.PrivateDirectory(p); e != nil {
		t.Fatal(e)
	}
	return p
}
func p05Environment(extra ...string) []string {
	fixed := map[string]string{}
	for _, s := range extra {
		k, v, _ := strings.Cut(s, "=")
		fixed[strings.ToUpper(k)] = v
	}
	out := []string{}
	for _, s := range os.Environ() {
		k, _, _ := strings.Cut(s, "=")
		k = strings.ToUpper(k)
		if _, ok := fixed[k]; !ok && !strings.HasPrefix(k, "SYT_") && k != "CURL_CA_BUNDLE" && k != "SSL_CERT_FILE" {
			out = append(out, s)
		}
	}
	for k, v := range fixed {
		out = append(out, k+"="+v)
	}
	return out
}
func p05Binary(t *testing.T, root, name string) string {
	t.Helper()
	file := name
	if runtime.GOOS == "windows" {
		file += ".exe"
	}
	if bin := os.Getenv("SYT_NATIVE_BIN_DIR"); bin != "" {
		p := filepath.Join(bin, file)
		i, e := os.Lstat(p)
		if e != nil || !i.Mode().IsRegular() || i.Mode()&os.ModeSymlink != 0 {
			t.Fatal("bound compiled binary absent")
		}
		return p
	}
	p := filepath.Join(p05Directory(t, root, "bin-"+name), file)
	cmd := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-buildvcs=false", "-o", p, "./cmd/"+name)
	cmd.Dir = p05Source(t)
	cmd.Env = p05Environment("CGO_ENABLED=0", "GOTOOLCHAIN="+toolchain.Name(), "GOFLAGS=-mod=readonly -buildvcs=false", "GOWORK=off")
	if _, e := cmd.CombinedOutput(); e != nil {
		t.Fatal("actual fixture binary build failed", e)
	}
	return p
}
func p05Source(t *testing.T) string {
	t.Helper()
	cwd, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	for {
		if b, e := os.ReadFile(filepath.Join(cwd, "go.mod")); e == nil && bytes.Contains(b, []byte("module github.com/ZaneL1u/share-your-terminal")) {
			return cwd
		}
		p := filepath.Dir(cwd)
		if p == cwd {
			t.Fatal("authored source unavailable")
		}
		cwd = p
	}
}

type p05Buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *p05Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *p05Buffer) bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.b.Bytes()...)
}

type p05Process struct {
	birth    uint64
	cmd      *exec.Cmd
	out, err p05Buffer
	done     chan error
	stop     func() error
	joined   bool
}

func p05Start(t *testing.T, cmd *exec.Cmd) *p05Process {
	t.Helper()
	p := &p05Process{cmd: cmd, done: make(chan error, 1)}
	cmd.Stdout = &p.out
	cmd.Stderr = &p.err
	stop, wait, e := controller.StartOpenSSH(cmd)
	if e != nil {
		t.Fatal("owned fixture process start failed", e)
	}
	p.stop = stop
	go func() { p.done <- wait() }()
	t.Cleanup(func() {
		if !p.joined {
			if e := p.stop(); e != nil {
				t.Error("owned fixture process cleanup", e)
			}
			select {
			case <-p.done:
				p.joined = true
			case <-time.After(5 * time.Second):
				t.Error("owned fixture join exceeded 5s")
			}
		}
	})
	p05ObserveProcess(t, p)
	return p
}
func (p *p05Process) join(t *testing.T) {
	t.Helper()
	if p.joined {
		return
	}
	if e := p.stop(); e != nil {
		t.Fatal(e)
	}
	select {
	case <-p.done:
		p.joined = true
	case <-time.After(5 * time.Second):
		t.Fatal("owned fixture join exceeded 5s")
	}
}
func p05Await(t *testing.T, test func() bool) {
	t.Helper()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for !test() {
		select {
		case <-timer.C:
			t.Fatal("fixture readiness not observed")
		case <-ticker.C:
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
	}
}
func p05Address(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	a := l.Addr().String()
	if e = l.Close(); e != nil {
		t.Fatal(e)
	}
	return a
}
func p05TLS(t *testing.T) (tls.Certificate, []byte, []byte) {
	t.Helper()
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	var pub crypto.PublicKey = &key.PublicKey
	cert := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "synthetic-p05-local"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	pair, e := tls.X509KeyPair(ca, private)
	if e != nil {
		t.Fatal(e)
	}
	return pair, ca, private
}

type p05Fixture struct {
	trustedLauncher, bootstrapURL                           string
	template                                                []byte
	t                                                       *testing.T
	root, client, server, config, ca, issuer, origin, cache string
	// helper is the platform-registered helper key; known is the
	// platform's published /ssh/known_hosts parsed independently.
	helper                                                 *helperfixture.Helper
	known                                                  helperclient.KnownHosts
	knownText                                              []byte
	serverProcess                                          *p05Process
	invitation                                             func(*testing.T, string) string
	publisher                                              *httptest.Server
	publisherCA                                            string
	publisherCertificate                                   []byte
	script, manifest, signature, archive                   []byte
	policy                                                 release.PublisherPolicy
	bindings                                               []p05Binding
	downloads                                              atomic.Int64
	bootstrapRequests, manifestRequests, signatureRequests atomic.Int64
	malicious, failFetch, badSignature                     atomic.Bool
}

func newP05Fixture(t *testing.T) *p05Fixture {
	// Every fixture user runs the shipped launcher under the restricted
	// product PATH; skip here, in the caller's own goroutine.
	hostedci.Without(t, hostedci.CleanPath)
	t.Helper()
	parent, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	root := p05Directory(t, parent, "protected")
	f := &p05Fixture{t: t, root: root}
	f.client = p05Binary(t, root, "syt")
	f.server = p05Binary(t, root, "syt-server")
	pair, ca, key := p05TLS(t)
	f.ca = filepath.Join(root, "relay-cert")
	p05Write(t, f.ca, ca)
	keyPath := filepath.Join(root, "relay-key")
	p05Write(t, keyPath, key)
	d := config.Defaults()
	d.Server.HTTPListen = p05Address(t)
	d.Server.SSHListen = p05Address(t)
	d.Server.PublicURL = "https://" + d.Server.HTTPListen
	d.Server.SSHAdvertiseHost = "127.0.0.1"
	_, port, _ := net.SplitHostPort(d.Server.SSHListen)
	fmt.Sscan(port, &d.Server.SSHAdvertisePort)
	d.TLS.Mode = "direct"
	d.TLS.CertificateFile = f.ca
	d.TLS.PrivateKeyFile = keyPath
	_, signing, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	f.helper = p05PlatformKeys(t, &d, signing)
	raw, e := config.Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	f.config = filepath.Join(root, "server.toml")
	p05Write(t, f.config, raw)
	f.origin = d.Server.PublicURL
	f.issuer = p05Issuer(t, root)
	f.cache = p05Directory(t, root, "cache")
	f.startServer()
	f.known, f.knownText = p05KnownHosts(t, f.origin, f.ca)
	health := exec.CommandContext(t.Context(), f.server, "health", "--config", f.config, "--tls-ca-file", f.ca)
	health.Env = p05Environment()
	if b, e := health.CombinedOutput(); e != nil || len(b) != 0 {
		t.Fatal("actual compiled health CLI failed")
	}
	f.preparePublisher(pair)
	t.Cleanup(func() { f.publisher.Close(); f.serverProcess.join(t) })
	return f
}
func (f *p05Fixture) startServer() {
	t := f.t
	cmd := exec.Command(f.server, "serve", "--config", f.config, "--issuer", f.issuer)
	cmd.Env = p05Environment()
	f.serverProcess = p05Start(t, cmd)
	client, e := controller.TrustedTLSClient(f.ca)
	if e != nil {
		t.Fatal(e)
	}
	client.Timeout = time.Second
	p05Await(t, func() bool {
		r, e := client.Get(f.origin + "/health")
		if e != nil {
			return false
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4))
		return r.StatusCode == 200 && string(b) == "ok\n"
	})
}
func (f *p05Fixture) invite(t *testing.T, name string) string {
	if f.invitation != nil {
		return f.invitation(t, name)
	}
	p := filepath.Join(f.root, name)
	cmd := exec.CommandContext(f.t.Context(), f.server, "admin", "invite", "--config", f.config, "--issuer", f.issuer, "--output", p)
	cmd.Env = p05Environment()
	if b, e := cmd.CombinedOutput(); e != nil || len(b) != 0 {
		t.Fatal("actual compiled invitation CLI failed")
	}
	return p
}
func (f *p05Fixture) preparePublisher(_ tls.Certificate) {
	f.preparePublisherBinary(nil)
}
func (f *p05Fixture) preparePublisherBinary(override []byte) {
	t := f.t
	binary, e := os.ReadFile(f.client)
	if e != nil {
		t.Fatal(e)
	}
	if override != nil {
		binary = override
	}
	server, e := os.ReadFile(f.server)
	if e != nil {
		t.Fatal(e)
	}
	var archive bytes.Buffer
	asset := "syt.tar.gz"
	if runtime.GOOS == "windows" {
		asset = "syt.zip"
		z := zip.NewWriter(&archive)
		h := &zip.FileHeader{Name: "syt.exe", Method: zip.Deflate}
		h.SetMode(0700)
		w, e := z.CreateHeader(h)
		if e != nil {
			t.Fatal(e)
		}
		w.Write(binary)
		if e = z.Close(); e != nil {
			t.Fatal(e)
		}
	} else {
		gz := gzip.NewWriter(&archive)
		tw := tar.NewWriter(gz)
		if e := tw.WriteHeader(&tar.Header{Name: "syt", Mode: 0700, Size: int64(len(binary))}); e != nil {
			t.Fatal(e)
		}
		tw.Write(binary)
		tw.Close()
		gz.Close()
	}
	f.archive = archive.Bytes()
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	f.policy = release.PublisherPolicy{Publisher: "test-p05-native", Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	want := release.Expectation{Version: "0.0.0-p05-synthetic", OS: runtime.GOOS, Arch: runtime.GOARCH, Asset: asset}
	ext := "sh"
	if runtime.GOOS == "windows" {
		ext = "ps1"
	}
	tpl, e := os.ReadFile(filepath.Join(p05Source(t), "scripts", "bootstrap", "bootstrap."+ext))
	if e != nil {
		t.Fatal(e)
	}
	f.template = tpl
	f.script, e = release.RenderBootstrap(tpl, f.policy, want)
	if e != nil {
		t.Fatal(e)
	}
	f.policy.ScriptSHA256 = p05Hash(f.script)
	m := release.Manifest{Publisher: f.policy.Publisher, Version: want.Version, OS: want.OS, Arch: want.Arch, Asset: asset, Size: int64(len(f.archive)), SHA256: p05Hash(f.archive), BinarySize: int64(len(binary)), BinarySHA256: p05Hash(binary)}
	f.manifest, e = m.Encode()
	if e != nil {
		t.Fatal(e)
	}
	f.signature, e = release.SignManifest(f.manifest, key, f.policy)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = release.VerifyManifest(f.manifest, f.signature, f.policy, want); e != nil {
		t.Fatal("fixture binding failed")
	}
	pair, ca, _ := p05TLS(t)
	f.publisherCA = filepath.Join(f.root, "publisher-cert")
	p05Write(t, f.publisherCA, ca)
	f.publisherCertificate = pair.Certificate[0]
	f.publisher = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		if f.failFetch.Load() {
			w.WriteHeader(503)
			return
		}
		var b []byte
		switch r.URL.Path {
		case "/bootstrap":
			f.bootstrapRequests.Add(1)
			b = f.script
			if f.malicious.Load() {
				b = []byte(p05Malicious(filepath.Join(f.root, "malicious-executed")))
			}
		case "/manifest":
			f.manifestRequests.Add(1)
			b = f.manifest
		case "/signature":
			f.signatureRequests.Add(1)
			b = f.signature
			if f.badSignature.Load() {
				b = append([]byte(nil), b...)
				b[0] ^= 1
			}
		case "/" + asset:
			f.downloads.Add(1)
			b = f.archive
		default:
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		w.Write(b)
	}))
	f.publisher.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	f.publisher.StartTLS()
	f.bootstrapURL = f.publisher.URL + "/bootstrap"
	f.trustedLauncher, e = release.TrustedLauncher(f.script, f.bootstrapURL, f.policy, runtime.GOOS)
	if e != nil {
		t.Fatal("trusted fixture launcher binding failed")
	}
	f.bindings = []p05Binding{{"syt", p05Hash(binary)}, {"syt-server", p05Hash(server)}, {"bootstrap", p05Hash(f.script)}, {"manifest", p05Hash(f.manifest)}, {"signature", p05Hash(f.signature)}, {"archive", p05Hash(f.archive)}, {"publisher-certificate", p05Hash(pair.Certificate[0])}}
	// All candidate bytes are bound before executing any downloaded script.
	for _, b := range f.bindings {
		if len(b.SHA256) != 64 {
			t.Fatal("incomplete fixture binding")
		}
	}
}
func (f *p05Fixture) launcher(mode, cache, shell string, args ...string) *exec.Cmd {
	t := f.t
	line, e := release.TrustedLauncher(f.script, f.bootstrapURL, f.policy, runtime.GOOS)
	if e != nil || line != f.trustedLauncher {
		t.Fatal("trusted fixture launcher changed")
	}
	cmd := p05Launcher(t, f, f.trustedLauncher, mode, cache, shell, args)
	p05AssertNoDevelopmentTools(t, cmd)
	return cmd
}

// hostArgs launches a consenting target against the fixture platform. The
// platform registers without an invitation (the default), so the only
// inputs are the verified origin and its TLS trust. Headless, stdout carries
// exactly the helper's `ssh -J` line.
// tuiHostArgs keeps the default TUI, which shows the helper command on the
// local terminal and leaves redirected stdout and stderr empty.
func (f *p05Fixture) tuiHostArgs() []string {
	return []string{"host", "--relay", f.origin, "--tls-ca-file", f.ca}
}
func (f *p05Fixture) hostArgs(yes bool) []string {
	a := []string{"host", "--relay", f.origin, "--tls-ca-file", f.ca, "--show-tui=false"}
	if yes {
		a = append(a, "--yes")
	}
	return a
}
func p05AssertNoDevelopmentTools(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	path := ""
	for _, entry := range cmd.Env {
		k, v, _ := strings.Cut(entry, "=")
		if strings.EqualFold(k, "PATH") {
			path = v
		}
	}
	if path == "" {
		t.Fatal("restricted product PATH absent")
	}
	for _, dir := range filepath.SplitList(path) {
		for _, name := range []string{"go", "node", "sshd", "go.exe", "node.exe", "sshd.exe"} {
			if st, e := os.Stat(filepath.Join(dir, name)); e == nil && !st.IsDir() {
				t.Fatal("development tool exposed by product PATH")
			}
		}
	}
}
func p05Exit(err error) int {
	if err == nil {
		return 0
	}
	if e, ok := err.(*exec.ExitError); ok {
		return e.ExitCode()
	}
	return -1
}

// p05NoTTYRefusal is the exact headless refusal of `share-your-terminal host --lang en`
// without an interactive terminal: the --yes hint, then the fixed refusal.
var p05NoTTYRefusal = consent.NoTerminalHint("en") + "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n"

// p05PlatformKeys completes a fixture platform document: infrastructure
// keys and one registered, enabled synthetic helper key.
func p05PlatformKeys(t *testing.T, d *config.Document, signing ed25519.PrivateKey) *helperfixture.Helper {
	t.Helper()
	_, gateway, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	_, ca, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	d.Server.RoutingTicketSigningKey = base64.StdEncoding.EncodeToString(signing)
	d.Server.GatewayHostPrivateKey = base64.StdEncoding.EncodeToString(gateway)
	d.Infrastructure.HostCAPrivateKey = base64.StdEncoding.EncodeToString(ca)
	d.Limits.MaxRegistrationAttemptsPerMinutePerSource = 1000
	d.Limits.MaxLoginAttemptsPerMinutePerSource = 1000
	h := helperfixture.NewHelper(t, "p05-native-helper")
	d.Helpers = append(d.Helpers, config.Helper{Name: h.Name, PublicKey: h.AuthorizedKey, Enabled: true, AddedAt: time.Now().UTC().Truncate(time.Second)})
	return h
}

// p05KnownHosts fetches and parses the platform's published known_hosts.
func p05KnownHosts(t *testing.T, origin, ca string) (helperclient.KnownHosts, []byte) {
	t.Helper()
	client, e := controller.TrustedTLSClient(ca)
	if e != nil {
		t.Fatal(e)
	}
	client.Timeout = 5 * time.Second
	r, e := client.Get(origin + relay.KnownHostsPath)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	b, e := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if e != nil || r.StatusCode != http.StatusOK {
		t.Fatal("platform known_hosts unavailable")
	}
	k, e := helperclient.ParseKnownHosts(b)
	if e != nil {
		t.Fatal("platform known_hosts malformed", e)
	}
	return k, b
}

// p05Endpoint waits for a headless target's single stdout line and parses
// it as the helper's `ssh -J` command.
func p05Endpoint(t *testing.T, out *p05Buffer) helperclient.Endpoint {
	t.Helper()
	var line string
	p05Await(t, func() bool {
		l, _, ok := strings.Cut(string(out.bytes()), "\n")
		line = l
		return ok
	})
	e, err := helperclient.ParseCommand(line)
	if err != nil {
		t.Fatal("printed helper command malformed", err)
	}
	return e
}

// p05OnlyCommand requires stdout to be exactly the helper command line.
func p05OnlyCommand(t *testing.T, out []byte, e helperclient.Endpoint) {
	t.Helper()
	got, err := helperclient.ParseCommand(strings.TrimSuffix(string(out), "\n"))
	if err != nil || got != e || bytes.Count(out, []byte("\n")) != 1 || !bytes.HasSuffix(out, []byte("\n")) {
		t.Fatal("headless target stdout is not exactly its helper command")
	}
}

func (f *p05Fixture) helperConfig(e helperclient.Endpoint, timeout time.Duration) helperclient.Config {
	return helperclient.Config{Endpoint: e, Known: f.known, Signer: f.helper.Signer, Timeout: timeout}
}

// connectAttempt connects the registered helper exactly like `ssh -J`.
func (f *p05Fixture) connectAttempt(ctx context.Context, e helperclient.Endpoint, timeout time.Duration) (*helperclient.Client, error) {
	return helperclient.Dial(ctx, f.helperConfig(e, timeout))
}
func (f *p05Fixture) connect(t *testing.T, e helperclient.Endpoint) *helperclient.Client {
	t.Helper()
	c, err := f.connectAttempt(t.Context(), e, 5*time.Second)
	if err != nil {
		t.Fatal("real helper SSH connection failed", err)
	}
	return c
}

// runController runs one exec over a fresh helper connection and returns
// the exact remote exit status and separate stdout/stderr bytes. A missing
// status or connection failure is -1.
func (f *p05Fixture) runController(e helperclient.Endpoint, command string) (int, []byte, []byte) {
	t := f.t
	c, err := f.connectAttempt(t.Context(), e, 5*time.Second)
	if err != nil {
		return -1, nil, nil
	}
	defer c.Close()
	r, err := c.Exec(t.Context(), command, nil)
	if err != nil || !r.HasExit {
		return -1, r.Stdout, r.Stderr
	}
	return r.Exit, r.Stdout, r.Stderr
}

// p05Retired requires that a stopped target no longer accepts the helper:
// the gateway still authenticates the registered key, but the session ID is
// no longer routable.
func (f *p05Fixture) p05Retired(t *testing.T, e helperclient.Endpoint) {
	t.Helper()
	c, err := f.connectAttempt(t.Context(), e, 3*time.Second)
	if err == nil {
		c.Close()
		t.Fatal("stopped target still admitted the helper")
	}
	if !helperclient.FailedAt(err, helperclient.StageTunnel) {
		t.Fatal("stopped target refusal was not a routing refusal", err)
	}
}

func p05ShellVersion(t *testing.T, shell string) p05ShellProof {
	t.Helper()
	args := []string{"-c", `printf '%s' "$BASH_VERSION"`}
	if runtime.GOOS == "windows" {
		args = []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString()"}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, shell, args...)
	cmd.Env = p05Environment()
	raw, e := cmd.Output()
	if e != nil {
		t.Fatal("native shell runtime discovery failed")
	}
	version := strings.TrimSpace(string(raw))
	if version == "" || len(version) > 64 || strings.ContainsAny(version, "\r\n\x00") {
		t.Fatal("native shell runtime unavailable")
	}
	binary, e := os.ReadFile(shell)
	if e != nil {
		t.Fatal("native shell executable unavailable")
	}
	return p05ShellProof{filepath.Base(shell), version, p05Hash(binary)}
}
