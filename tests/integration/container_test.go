package integration

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/hostedci"
	"github.com/coder/websocket"
)

// This acceptance case always requires a real Linux Docker daemon. In particular,
// the ordinary repository gate cannot turn missing Docker into a lifecycle pass.
func TestP07ContainerLifecycle(t *testing.T) {
	hostedci.Without(t, hostedci.LinuxDocker)
	root := p07Root(t)
	parent := os.Getenv("SA_VERIFY_OUTPUT_DIR")
	if parent == "" {
		parent = filepath.Join(root, "dist", "container")
	}
	if !filepath.IsAbs(parent) {
		t.Fatal("evidence parent must be absolute")
	}
	if e := os.MkdirAll(parent, 0755); e != nil {
		t.Fatal(e)
	}
	dir, e := os.MkdirTemp(parent, "p07-container-")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	wave := os.Getenv("SA_VERIFY_WAVE_ID")
	if wave == "" {
		wave = "standalone"
	}
	id := make([]byte, 8)
	if _, e = rand.Read(id); e != nil {
		t.Fatal(e)
	}
	f := &containerFixture{t: t, root: root, dir: dir, owner: "syt-p07-" + hex.EncodeToString(id), wave: wave}
	f.startedAt = time.Now()
	f.ctx, f.cancel = context.WithTimeout(context.Background(), 12*time.Minute)
	defer f.cancel()
	defer f.cleanup()
	source, e := p07Sources(f.ctx, root)
	if e != nil {
		t.Fatal("source inventory unavailable")
	}
	before := p07MapDigest(source)
	if e = p07Freeze(root, filepath.Join(dir, "source"), source); e != nil {
		t.Fatal("source freeze failed")
	}
	daemon := f.must(nil, "version", "--format", "{{json .Server}}")
	var server struct{ Version, Os, Arch string }
	if json.Unmarshal(daemon, &server) != nil || server.Os != "linux" {
		t.Fatal("real Linux Docker daemon required")
	}
	f.image = f.owner + ":v1"
	f.image2 = f.owner + ":v2"
	t.Log("building current-wave Linux image", f.owner)
	f.must(nil, "build", "--label", "syt.acceptance="+f.owner, "--label", "syt.wave="+wave, "--build-arg", "VERSION=acceptance-v1", "--build-arg", "REVISION="+before, "-t", f.image, filepath.Join(dir, "source"))
	f.must(nil, "build", "--label", "syt.acceptance="+f.owner, "--label", "syt.wave="+wave, "--build-arg", "VERSION=acceptance-v2", "--build-arg", "REVISION="+before, "-t", f.image2, filepath.Join(dir, "source"))
	var image struct {
		ID               string
		Size             int64
		Architecture, Os string
		Config           struct{ User string }
	}
	if json.Unmarshal(f.must(nil, "image", "inspect", "--format", "{{json .}}", f.image), &image) != nil || image.Config.User != "65532:65532" || image.Os != "linux" || image.Architecture != server.Arch {
		t.Fatal("image identity/platform invalid")
	}
	var upgradedImage struct {
		ID     string
		Config struct{ Labels map[string]string }
	}
	if json.Unmarshal(f.must(nil, "image", "inspect", "--format", "{{json .}}", f.image2), &upgradedImage) != nil || upgradedImage.ID == image.ID || upgradedImage.Config.Labels["org.opencontainers.image.version"] != "acceptance-v2" {
		t.Fatal("versioned image identity not distinct")
	}
	f.volume = f.owner + "-state"
	f.must(nil, "volume", "create", "--label", "syt.acceptance="+f.owner, "--label", "syt.wave="+wave, f.volume)
	// Start with an empty named volume: the image supplies directory ownership.
	name := f.create("cold", f.image, f.volume, false, nil)
	initial := f.files(name, "/var/lib/syt/.")
	if len(initial) != 0 {
		t.Fatal("cold volume contained unexpected files")
	}
	f.checkDirectory(name)
	d, assets, pool, helper := containerProvision(t)
	f.pool = pool
	f.document = d
	f.helper = helper
	f.install(name, assets)
	f.must(nil, "start", name)
	f.ready(name)
	pending := f.documentAt(name)
	if !pending.Admin.BootstrapPending || pending.Admin.PasswordHash == "" {
		t.Fatal("pending account was not initialized")
	}
	f.must(nil, "restart", "-t", "5", name)
	f.ready(name)
	pending2 := f.documentAt(name)
	if pending.Admin.PasswordHash == pending2.Admin.PasswordHash || pending2.Admin.AuthEpoch <= pending.Admin.AuthEpoch {
		t.Fatal("unclaimed restart did not rotate only pending account")
	}
	raw, err := f.command(nil, "exec", "-t", name, "/usr/local/bin/share-your-terminal-server", "admin", "claim", "--bootstrap", "/tmp/syt/admin.sock", "--tty")
	if err != nil || len(bytes.TrimSpace(raw)) < 20 || len(raw) > 256 {
		t.Fatal("real local one-time claim failed")
	}
	password := string(bytes.TrimSpace(raw))
	clear(raw)
	f.forbidden = append(f.forbidden, password)
	if _, e = f.command(nil, "exec", "-t", name, "/usr/local/bin/share-your-terminal-server", "admin", "claim", "--bootstrap", "/tmp/syt/admin.sock", "--tty"); e == nil {
		t.Fatal("second claim succeeded")
	}
	f.endpoint = f.address(name)
	f.origin = d.Server.PublicURL
	cookie, csrf := f.login(password)
	revision := f.documentAt(name).Revision
	status, _, _ := f.request("PATCH", "/api/config", fmt.Sprintf(`{"expected_revision":%d,"consent":"prompt","language":"en","show_tui":true,"notice_zh":"","notice_en":"","login_limit":100,"registration_limit":100}`, revision), cookie, csrf)
	if status != 200 {
		t.Fatal("atomic directory config update", status)
	}
	revision = f.documentAt(name).Revision
	newPassword := "synthetic-container-password-" + f.owner
	f.forbidden = append(f.forbidden, newPassword, "synthetic-command-output-"+f.owner, "synthetic-file-content-"+f.owner)
	status, _, _ = f.request("POST", "/api/password", fmt.Sprintf(`{"current_password":%q,"expected_revision":%d,"password":%q}`, password, revision, newPassword), cookie, csrf)
	if status != 204 {
		t.Fatal("password transaction", status)
	}
	if code, _, _ := f.request("GET", "/api/config", "", cookie, ""); code != 401 {
		t.Fatal("old login retained after password change")
	}
	f.login(newPassword)
	claimed := f.documentAt(name)
	f.must(nil, "restart", "-t", "5", name)
	f.ready(name)
	f.endpoint = f.address(name)
	f.login(newPassword)
	if got := f.documentAt(name); got.Admin != claimed.Admin || got.Launch != claimed.Launch || got.Revision != claimed.Revision {
		t.Fatal("claimed account/config changed on restart")
	}
	// Populate the real volatile list before replacement; the upgrade must clear it.
	liveClient := f.routedClient()
	defer liveClient.CloseIdleConnections()
	liveID, _ := target(t)
	liveRegistration, e := liveID.Dial(f.ctx, f.origin, f.invite(name), liveClient)
	if e != nil {
		t.Fatal("pre-upgrade live registration failed")
	}
	defer liveRegistration.Close()
	cookie, _ = f.login(newPassword)
	status, body, _ := f.request("GET", "/api/session-status", "", cookie, "")
	var live []json.RawMessage
	if status != 200 || json.Unmarshal(body, &live) != nil || len(live) != 1 {
		t.Fatal("pre-upgrade volatile list missing")
	}
	f.stop(name)
	f.scan(name)
	// Read-only whole volume must preserve the old state, including account hash.
	readonly := f.create("readonly", f.image, f.volume, true, nil)
	f.must(nil, "start", readonly)
	f.expectExit(readonly)
	if got := f.documentAt(readonly); got.Admin != claimed.Admin || got.Revision != claimed.Revision {
		t.Fatal("read-only startup changed persisted state")
	}
	// Single-file mount cannot support the writer's directory lock/atomic rename.
	fileOnly := f.create("fileonly", f.image, "", false, []string{"--mount", "type=volume,src=" + f.volume + ",dst=/var/lib/syt/config.toml,volume-subpath=config.toml,readonly", "--mount", "type=volume,src=" + f.volume + ",dst=/var/lib/syt/cert.pem,volume-subpath=cert.pem,readonly", "--mount", "type=volume,src=" + f.volume + ",dst=/var/lib/syt/key.pem,volume-subpath=key.pem,readonly"})
	startup, _ := f.command(nil, "start", "--attach", fileOnly)
	if !bytes.Contains(startup, []byte("INVALID_CONFIG: invalid configuration")) {
		t.Fatal("single-file mount did not reach configuration writer failure")
	}
	f.expectExit(fileOnly)
	if got := f.documentAt(readonly); got.Admin != claimed.Admin || got.Revision != claimed.Revision {
		t.Fatal("file-mount startup changed persisted state")
	}
	upgraded := f.create("upgrade", f.image2, f.volume, false, nil)
	f.must(nil, "start", upgraded)
	f.ready(upgraded)
	f.endpoint = f.address(upgraded)
	cookie, _ = f.login(newPassword)
	if got := f.documentAt(upgraded); got.Admin != claimed.Admin || got.Revision != claimed.Revision || got.Launch != claimed.Launch {
		t.Fatal("versioned upgrade lost account/config")
	}
	status, body, _ = f.request("GET", "/api/session-status", "", cookie, "")
	if status != 200 || strings.TrimSpace(string(body)) != "[]" {
		t.Fatal("upgrade did not start with empty volatile list", status)
	}
	f.inspect(upgraded)
	f.healthTransition(upgraded, newPassword)
	f.longShutdown(upgraded)
	f.scan(upgraded)
	// Exercise actual configured trusted proxy on the same product image.
	f.proxyLifecycle(assets, newPassword)
	after, e := p07Sources(f.ctx, root)
	if e != nil || before != p07MapDigest(after) {
		t.Fatal("source changed during lifecycle acceptance")
	}
	report := map[string]any{"wave": wave, "owner": f.owner, "source_sha256": before, "image_id": image.ID, "image_bytes": image.Size, "daemon_version": server.Version, "daemon_os": server.Os, "daemon_arch": server.Arch, "passed": true, "limitations": []string{"Docker Linux daemon validation; not Windows/macOS native runtime validation", "host audit and Docker administrative access are outside application residue guarantees", "40 MiB compressed image goal is reported using measured gzip export below; release registry compression may differ"}}
	report["upgrade_image_id"] = upgradedImage.ID
	f.imageInventory(report)
	f.cleanup()
	report["passed"] = !t.Failed()
	raw, e = json.MarshalIndent(report, "", "  ")
	if e != nil || os.WriteFile(filepath.Join(dir, "report.json"), raw, 0600) != nil {
		t.Fatal("current-wave evidence write failed")
	}
	t.Log("current-wave container evidence", dir)
}

type containerFixture struct {
	t                                                               *testing.T
	ctx                                                             context.Context
	cancel                                                          context.CancelFunc
	root, dir, owner, wave, image, image2, volume, endpoint, origin string
	cleaned                                                         bool
	startedAt                                                       time.Time
	containers                                                      []string
	layerBaseline                                                   map[string][]byte
	forbidden                                                       []string
	document                                                        config.Document
	pool                                                            *x509.CertPool
	// helper is the registered helper key; its private half never leaves
	// the test.
	helper *helperfixture.Helper
}

// Commands never print argv/output on failure: claim and provisioning are private.
func (f *containerFixture) command(input []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(f.ctx, 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = f.root
	cmd.Stdin = bytes.NewReader(input)
	var out containerBound
	cmd.Stdout = &out
	cmd.Stderr = &out
	e := cmd.Run()
	if out.exceeded {
		return nil, fmt.Errorf("docker output exceeded bound")
	}
	f.rejectSecrets(out.b)
	return out.b, e
}

type containerBound struct {
	b        []byte
	exceeded bool
}

func (w *containerBound) Write(b []byte) (int, error) {
	n := len(b)
	if len(w.b)+n > 64<<20 {
		w.exceeded = true
		return 0, fmt.Errorf("output limit")
	}
	w.b = append(w.b, b...)
	return n, nil
}
func (f *containerFixture) must(input []byte, args ...string) []byte {
	f.t.Helper()
	b, e := f.command(input, args...)
	if e != nil {
		f.t.Fatalf("Docker %s failed (private output discarded): %v", args[0], e)
	}
	return b
}
func (f *containerFixture) create(suffix, image, volume string, readonly bool, extra []string) string {
	name := f.owner + "-" + suffix
	args := []string{"create", "--name", name, "--label", "dev.orbstack.add-ca-certificates=false", "--label", "syt.acceptance=" + f.owner, "--label", "syt.wave=" + f.wave, "--user", "65532:65532", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--cpus", "1", "--memory", "512m", "--pids-limit", "64", "--stop-timeout", "5", "--log-driver", "none", "--tmpfs", "/tmp/syt:rw,noexec,nosuid,nodev,size=16777216,mode=0700,uid=65532,gid=65532", "-p", "127.0.0.1::8080", "-p", "127.0.0.1::2222"}
	if volume != "" {
		mount := "type=volume,src=" + volume + ",dst=/var/lib/syt"
		if readonly {
			mount += ",readonly"
		}
		args = append(args, "--mount", mount)
	}
	args = append(args, extra...)
	args = append(args, image)
	f.must(nil, args...)
	f.containers = append(f.containers, name)
	if f.layerBaseline == nil {
		f.layerBaseline = map[string][]byte{}
	}
	f.layerBaseline[name] = f.must(nil, "diff", name)
	return name
}
func (f *containerFixture) install(name string, files map[string][]byte) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for name, raw := range files {
		if e := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Uid: 65532, Gid: 65532, Size: int64(len(raw))}); e != nil {
			f.t.Fatal(e)
		}
		if _, e := tw.Write(raw); e != nil {
			f.t.Fatal(e)
		}
	}
	if tw.Close() != nil {
		f.t.Fatal("provision archive close")
	}
	f.must(b.Bytes(), "cp", "-a", "-", name+":/var/lib/syt/")
	clear(b.Bytes())
}
func (f *containerFixture) files(name, path string) map[string][]byte {
	raw := f.must(nil, "cp", name+":"+path, "-")
	defer clear(raw)
	tr := tar.NewReader(bytes.NewReader(raw))
	result := map[string][]byte{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil || h.Size > 2<<20 {
			f.t.Fatal("bounded volume archive invalid")
		}
		if h.Typeflag == tar.TypeReg {
			if h.Uid != 65532 || h.Gid != 65532 || h.Mode&0777 != 0600 {
				f.t.Fatal("persistent file ownership or mode invalid")
			}
			b, e := io.ReadAll(io.LimitReader(tr, 2<<20))
			if e != nil {
				f.t.Fatal(e)
			}
			result[filepath.Base(h.Name)] = b
		}
	}
	return result
}
func (f *containerFixture) checkDirectory(name string) {
	raw := f.must(nil, "cp", name+":/var/lib/syt", "-")
	tr := tar.NewReader(bytes.NewReader(raw))
	h, e := tr.Next()
	if e != nil || h.Uid != 65532 || h.Gid != 65532 || h.Mode&0777 != 0700 {
		f.t.Fatal("named volume did not inherit private nonroot directory ownership")
	}
}
func (f *containerFixture) documentAt(name string) config.Document {
	files := f.files(name, "/var/lib/syt/.")
	raw := files["config.toml"]
	s, e := config.Load(raw, config.Overrides{})
	if e != nil {
		f.t.Fatal("container config failed closed parsing")
	}
	return s.Values()
}
func (f *containerFixture) ready(name string) {
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		state := strings.TrimSpace(string(f.must(nil, "inspect", "--format", "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}", name)))
		if state == "running healthy" {
			f.t.Log("container healthy", name)
			return
		}
		if strings.HasPrefix(state, "exited") {
			f.t.Fatal("server exited before ready")
		}
		time.Sleep(100 * time.Millisecond)
	}
	f.t.Fatal("container readiness deadline")
}
func (f *containerFixture) address(name string) string {
	b := f.must(nil, "port", name, "8080/tcp")
	return "https://" + strings.TrimSpace(string(b))
}
func (f *containerFixture) client() *http.Client {
	return &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: f.pool, MinVersion: tls.VersionTLS12}}}
}
func (f *containerFixture) request(method, path, body string, cookie *http.Cookie, csrf string) (int, []byte, []*http.Cookie) {
	f.t.Helper()
	r, e := http.NewRequestWithContext(f.ctx, method, f.endpoint+path, strings.NewReader(body))
	if e != nil {
		f.t.Fatal(e)
	}
	u, _ := url.Parse(f.origin)
	r.Host = u.Host
	if path != "/health" && path != "/live" {
		r.Header.Set("Origin", f.origin)
	}
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if csrf != "" {
		r.Header.Set("X-CSRF-Token", csrf)
	}
	client := f.client()
	defer client.CloseIdleConnections()
	response, e := client.Do(r)
	if e != nil {
		f.t.Fatal("container HTTP failed")
	}
	defer response.Body.Close()
	b, e := io.ReadAll(io.LimitReader(response.Body, 65537))
	if e != nil || len(b) > 65536 {
		f.t.Fatal("HTTP response bound")
	}
	return response.StatusCode, b, response.Cookies()
}
func (f *containerFixture) login(password string) (*http.Cookie, string) {
	body, _ := json.Marshal(map[string]string{"password": password})
	status, b, c := f.request("POST", "/api/login", string(body), nil, "")
	var dto struct {
		CSRF string `json:"csrf_token"`
	}
	if status != 200 || len(c) != 1 || json.Unmarshal(b, &dto) != nil || len(dto.CSRF) != 43 {
		f.t.Fatal("real container login failed", status)
	}
	f.forbidden = append(f.forbidden, c[0].Value, dto.CSRF)
	return c[0], dto.CSRF
}
func (f *containerFixture) expectExit(name string) {
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		raw := f.must(nil, "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", name)
		if strings.HasPrefix(string(raw), "exited ") {
			if strings.TrimSpace(string(raw)) == "exited 0" {
				f.t.Fatal("invalid writable config accepted")
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	f.t.Fatal("invalid config did not fail startup")
}
func (f *containerFixture) stop(name string) {
	start := time.Now()
	f.must(nil, "stop", "-t", "5", name)
	if time.Since(start) > 5*time.Second {
		f.t.Fatal("graceful stop exceeded five seconds")
	}
	if strings.TrimSpace(string(f.must(nil, "inspect", "--format", "{{.State.ExitCode}} {{.State.OOMKilled}}", name))) != "0 false" {
		f.t.Fatal("server stop was not clean")
	}
}

// containerProvision returns the synthetic platform configuration with one
// registered helper key (whose private half stays in the test) and the
// platform host CA, plus TLS assets and the trusting pool.
func containerProvision(t *testing.T) (config.Document, map[string][]byte, *x509.CertPool, *helperfixture.Helper) {
	t.Helper()
	_, signing, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	_, gateway, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-container"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	d := config.Defaults()
	d.TLS.Mode = "direct"
	d.TLS.CertificateFile = "/var/lib/syt/cert.pem"
	d.TLS.PrivateKeyFile = "/var/lib/syt/key.pem"
	d.Server.PublicURL = "https://127.0.0.1:8080"
	d.Server.HTTPListen = "0.0.0.0:8080"
	d.Server.SSHListen = "0.0.0.0:2222"
	d.Server.GatewayHostPrivateKey = base64.StdEncoding.EncodeToString(gateway)
	d.Server.RoutingTicketSigningKey = base64.StdEncoding.EncodeToString(signing)
	d.Limits.MaxLoginAttemptsPerMinutePerSource = 100
	d.Limits.MaxRegistrationAttemptsPerMinutePerSource = 100
	if d.Infrastructure.HostCAPrivateKey, e = config.NewHostCAPrivateKey(rand.Reader); e != nil {
		t.Fatal(e)
	}
	helper := helperfixture.NewHelper(t, "container-helper")
	d.Helpers = []config.Helper{{Name: helper.Name, PublicKey: helper.AuthorizedKey, Enabled: true, AddedAt: time.Now().UTC().Truncate(time.Second)}}
	raw, e := config.Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("CA fixture")
	}
	return d, map[string][]byte{"config.toml": raw, "cert.pem": certPEM, "key.pem": keyPEM, "ca.pem": certPEM}, pool, helper
}
func (f *containerFixture) inspect(name string) {
	var actual struct {
		Config     struct{ User string }
		HostConfig struct {
			ReadonlyRootfs, Privileged   bool
			CapDrop, CapAdd, SecurityOpt []string
			NanoCpus, Memory, PidsLimit  int64
			LogConfig                    struct{ Type string }
			Tmpfs                        map[string]string
			NetworkMode                  string
		}
		Mounts []struct {
			Type, Destination string
			RW                bool
		}
	}
	if json.Unmarshal(f.must(nil, "inspect", "--format", "{{json .}}", name), &actual) != nil {
		f.t.Fatal("inspect decode")
	}
	inspection, _ := json.MarshalIndent(actual, "", "  ")
	if os.WriteFile(filepath.Join(f.dir, "runtime-inspect.json"), inspection, 0600) != nil {
		f.t.Fatal("runtime inspection evidence unavailable")
	}
	h := actual.HostConfig
	if actual.Config.User != "65532:65532" || !h.ReadonlyRootfs || h.Privileged || len(h.CapDrop) != 1 || strings.ToUpper(h.CapDrop[0]) != "ALL" || len(h.CapAdd) != 0 || len(h.SecurityOpt) != 1 || h.SecurityOpt[0] != "no-new-privileges:true" || h.NanoCpus != 1e9 || h.Memory != 512<<20 || h.PidsLimit != 64 || h.LogConfig.Type != "none" || h.NetworkMode == "host" {
		f.t.Fatal("effective runtime isolation differs from deployment contract")
	}
	tmp := h.Tmpfs["/tmp/syt"]
	for _, part := range []string{"noexec", "nosuid", "nodev", "size=16777216", "mode=0700", "uid=65532", "gid=65532"} {
		if !strings.Contains(tmp, part) {
			f.t.Fatal("bounded private tmpfs absent")
		}
	}
	count := 0
	for _, m := range actual.Mounts {
		if m.Destination == "/var/lib/syt" && m.Type == "volume" && m.RW {
			count++
		}
		if m.Destination == "/var/run/docker.sock" {
			f.t.Fatal("docker socket exposed")
		}
	}
	if count != 1 {
		f.t.Fatal("whole configuration directory volume absent")
	}
	// Docker top reports the running process UID/GID from the Linux daemon.
	top := string(f.must(nil, "top", name, "-eo", "pid,user,group,comm"))
	if !strings.Contains(top, "65532") || !strings.Contains(top, "share-your-term") { // Linux comm is limited to 15 bytes.
		f.t.Fatal("running nonroot process absent")
	}

}
func (f *containerFixture) healthTransition(name, password string) {
	code, b, _ := f.request("GET", "/health", "", nil, "")
	if code != 200 || string(b) != "ok\n" {
		f.t.Fatal("readiness must be closed minimal value")
	}
	code, b, _ = f.request("GET", "/live", "", nil, "")
	if code != 200 || string(b) != "ok\n" {
		f.t.Fatal("liveness must be closed minimal value")
	}
	// Invalid external input must preserve the published snapshot. The Go probe
	// independently reads that file and must transition unhealthy, then recover.
	files := f.files(name, "/var/lib/syt/.")
	old := files["config.toml"]
	cookie, csrf := f.login(password)
	f.install(name, map[string][]byte{"config.toml": []byte("invalid synthetic config\n")})
	code, _, _ = f.request("POST", "/api/config/check", "{}", cookie, csrf)
	if code != 503 {
		f.t.Fatal("invalid external config was not rejected")
	}
	code, b, _ = f.request("GET", "/health", "", nil, "")
	if code != 200 || string(b) != "ok\n" {
		f.t.Fatal("failed external reload changed published readiness", code)
	}
	code, b, _ = f.request("GET", "/live", "", nil, "")
	if code != 200 || string(b) != "ok\n" {
		f.t.Fatal("liveness confused with readiness")
	}
	// Observe the Docker health state too, not only the host HTTP response.
	deadline := time.Now().Add(15 * time.Second)
	unhealthy := false
	for time.Now().Before(deadline) {
		s := f.must(nil, "inspect", "--format", "{{.State.Health.Status}}", name)
		if strings.TrimSpace(string(s)) == "unhealthy" {
			unhealthy = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !unhealthy {
		f.t.Fatal("Docker health did not transition unhealthy")
	}
	f.install(name, map[string][]byte{"config.toml": old})
	code, _, _ = f.request("POST", "/api/config/check", "{}", cookie, csrf)
	if code != 200 {
		f.t.Fatal("restored durable configuration reload failed", code)
	}
	f.ready(name)
}
func (f *containerFixture) longShutdown(name string) {
	// A real WSS target registration remains open until container shutdown.
	invitation := f.invite(name)
	id, admission := target(f.t)
	client := f.routedClient()
	registration, e := id.DialExecutionConfigured(f.ctx, f.document, invitation, client, process.Options{Cwd: f.dir, Shell: containerShell()})
	if e != nil {
		f.t.Fatal("real container target registration failed")
	}
	defer registration.Close()
	defer admission.Stop()
	defer client.CloseIdleConnections()
	// The helper reaches the containerized gateway SSH over TCP through the
	// Docker-published gateway port, pinning the published known_hosts lines
	// (for the advertised gateway address) and authenticating both hops with
	// the registered helper key.
	resp, e := client.Get(f.origin + relay.KnownHostsPath)
	if e != nil {
		f.t.Fatal("known_hosts unavailable")
	}
	knownRaw, e := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	known, pe := helperclient.ParseKnownHosts(knownRaw)
	if e != nil || pe != nil || resp.StatusCode != http.StatusOK {
		f.t.Fatal("published known_hosts")
	}
	sessionID := sessionIDOf(f.t, id)
	tuple, _ := id.Tuple()
	hostSigner, _ := id.HostSigner()
	f.forbidden = append(f.forbidden, sessionID, string(tuple.RouteID[:]), hex.EncodeToString(tuple.RouteID[:]), base64.RawURLEncoding.EncodeToString(tuple.RouteID[:]), base64.StdEncoding.EncodeToString(hostSigner.PublicKey().Marshal()), string(f.helper.PrivateKeyPEM))
	gateway := net.JoinHostPort(f.document.Server.SSHAdvertiseHost, strconv.Itoa(int(f.document.Server.SSHAdvertisePort)))
	published := strings.TrimSpace(string(f.must(nil, "port", name, "2222/tcp")))
	dialPublished := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", published)
	}
	connection, e := helperclient.Dial(f.ctx, helperclient.Config{Endpoint: helperclient.Endpoint{Jump: gateway, Gateway: gateway, SessionID: sessionID}, Known: known, Signer: f.helper.Signer, Timeout: 5 * time.Second, Transport: dialPublished})
	if e != nil {
		f.t.Fatal("helper SSH through the container gateway")
	}
	defer connection.Close()
	inner := connection.Inner()
	defer inner.Close()
	channel, e := inner.NewSession()
	if e != nil {
		f.t.Fatal(e)
	}
	defer channel.Close()
	out, e := channel.StdoutPipe()
	if e != nil {
		f.t.Fatal(e)
	}
	command := "while :; do printf synthetic-command-output-" + f.owner + "; done"
	if runtime.GOOS == "windows" {
		command = "while ($true) { Write-Output 'synthetic-command-output-" + f.owner + "' }"
	}
	f.forbidden = append(f.forbidden, command)
	if e = channel.Start(command); e != nil {
		f.t.Fatal("long stream exec")
	}
	first := make([]byte, 64)
	readDone := make(chan error, 1)
	go func() { _, e := io.ReadFull(out, first); readDone <- e }()
	select {
	case e = <-readDone:
		if e != nil {
			f.t.Fatal("long stream missing bytes")
		}
	case <-time.After(5 * time.Second):
		f.t.Fatal("long stream did not start")
	}
	drained := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, out); close(drained) }()
	// The one-second budget starts before the single TERM request; the observer
	// runs concurrently with the blocking control command and requires a real
	// product-protocol rejection after a verified baseline on the same endpoint.
	report, e := f.shutdown(name)
	start := report.Start
	f.t.Logf("shutdown observation attempts=%d rejection_ns=%d final=%s control_return_ns=%d", report.Observation.Attempts, report.Observation.Rejection.Nanoseconds(), report.Observation.Final, report.ControlReturned.Nanoseconds())
	if e != nil {
		f.t.Fatalf("new operations not refused within one second: %v", e)
	}
	done := make(chan error, 1)
	go func() { done <- channel.Wait() }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		f.t.Fatal("stream did not join after shutdown")
	}
	select {
	case <-drained:
	case <-time.After(time.Second):
		f.t.Fatal("stream reader did not join")
	}
	f.must(nil, "wait", name)
	if time.Since(start) > 5*time.Second {
		f.t.Fatal("stream shutdown exceeded five seconds")
	}
	if strings.TrimSpace(string(f.must(nil, "inspect", "--format", "{{.State.ExitCode}}", name))) != "0" {
		f.t.Fatal("unclean stream shutdown")
	}
}

// shutdown sends TERM exactly once through the real Docker CLI in an owned
// process group/Job while NEW connections to the published endpoint are
// probed. Only bounded offsets, counts and closed classes are reported.
func (f *containerFixture) shutdown(name string) (shutdownReport, error) {
	endpoint, e := url.Parse(f.endpoint)
	if e != nil {
		return shutdownReport{}, errShutdownBaseline
	}
	origin, e := url.Parse(f.origin)
	if e != nil {
		return shutdownReport{}, errShutdownBaseline
	}
	probe := shutdownProbe{address: endpoint.Host, host: origin.Host, tls: &tls.Config{RootCAs: f.pool, ServerName: endpoint.Hostname(), MinVersion: tls.VersionTLS12}}
	output := &shutdownControlOutput{}
	control := exec.Command("docker", "kill", "--signal", "TERM", name)
	control.Dir = f.root
	control.Stdout = output
	control.Stderr = output
	report, err := runShutdownObservation(f.ctx, shutdownRequest{Budget: time.Second, Baseline: 4 * time.Second, Cleanup: 5 * time.Second, Probe: probe.attempt, Control: control})
	raw, exceeded := output.bytes()
	f.rejectSecrets(raw)
	if exceeded && err == nil {
		err = errShutdownControlFailed
	}
	return report, err
}
func containerShell() string {
	if runtime.GOOS == "windows" {
		return ""
	}
	return "/bin/sh"
}
func (f *containerFixture) routedClient() *http.Client {
	client := f.client()
	transport := client.Transport.(*http.Transport)
	u, _ := url.Parse(f.endpoint)
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, u.Host)
	}
	return client
}
func (f *containerFixture) scan(name string) {
	log, e := f.command(nil, "logs", "--tail", "100", name)
	// Docker's none driver either returns no bytes, or a fixed daemon diagnostic.
	if e == nil && len(log) != 0 {
		f.t.Fatal("application log output exists")
	}
	f.rejectSecrets(log)
	changes := f.must(nil, "diff", name)
	if os.WriteFile(filepath.Join(f.dir, name+"-layer-baseline.txt"), f.layerBaseline[name], 0600) != nil || os.WriteFile(filepath.Join(f.dir, name+"-layer-after.txt"), changes, 0600) != nil {
		f.t.Fatal("layer evidence write failed")
	}
	if !bytes.Equal(bytes.TrimSpace(changes), bytes.TrimSpace(f.layerBaseline[name])) {
		f.t.Fatal("read-only writable layer changed")
	}
	files := f.files(name, "/var/lib/syt/.")
	allowed := map[string]bool{"config.toml": true, "config.toml.lock": true, "cert.pem": true, "key.pem": true, "ca.pem": true}
	for name, raw := range files {
		if !allowed[name] {
			f.t.Fatal("unexpected persistent application artifact")
		}
		f.rejectSecrets(raw)
	}
}
func (f *containerFixture) rejectSecrets(raw []byte) {
	for _, s := range f.forbidden {
		if len(s) > 8 && bytes.Contains(raw, []byte(s)) {
			f.t.Fatal("forbidden synthetic secret/content persisted")
		}
	}
}
func (f *containerFixture) proxyLifecycle(assets map[string][]byte, password string) {
	// Use a real one-hop TLS reverse proxy into a distinct Docker server. Exact
	// trusted immediate peer comes from this daemon's bridge, not an open CIDR.
	volume := f.owner + "-proxy-state"
	f.must(nil, "volume", "create", "--label", "syt.acceptance="+f.owner, "--label", "syt.wave="+f.wave, volume)
	defer f.must(nil, "volume", "rm", volume)
	name := f.create("proxy", f.image, volume, false, []string{"--no-healthcheck"})
	gateway := strings.TrimSpace(string(f.must(nil, "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}")))
	ip := net.ParseIP(gateway)
	if ip == nil {
		f.t.Fatal("Docker immediate proxy peer unavailable")
	}
	proxy := httptest.NewUnstartedServer(nil)
	// Host->Docker forwarding uses the bridge gateway; trust exactly that address.
	d := f.document
	d.TLS.Mode = "reverse_proxy"
	d.TLS.TrustedProxyCIDRs = []string{gateway + "/32"}
	d.Server.PublicURL = "https://" + proxy.Listener.Addr().String()
	d.Admin = f.documentAt(f.containers[0]).Admin
	raw, e := config.Encode(d)
	if e != nil {
		f.t.Fatal(e)
	}
	copyAssets := map[string][]byte{}
	for k, v := range assets {
		copyAssets[k] = v
	}
	copyAssets["config.toml"] = raw
	f.install(name, copyAssets)
	f.must(nil, "start", name)
	// Go health command probes only container loopback, without forwarding headers.
	deadline := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if _, e = f.command(nil, "exec", name, "/usr/local/bin/syt-server", "health", "--config", "/var/lib/syt/config.toml"); e == nil {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		f.t.Fatal("reverse proxy local health failed")
	}
	backendURL := strings.Replace(f.address(name), "https://", "http://", 1)
	backend, _ := url.Parse(backendURL)
	proxy.Config.Handler = &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(backend)
		authority, _ := url.Parse(d.Server.PublicURL)
		p.Out.Host = authority.Host
		for k := range p.Out.Header {
			low := strings.ToLower(k)
			if low == "forwarded" || low == "x-real-ip" || strings.HasPrefix(low, "x-forwarded-") {
				p.Out.Header.Del(k)
			}
		}
		p.Out.Header.Set("X-Forwarded-Host", authority.Host)
		p.Out.Header.Set("X-Forwarded-Proto", "https")
		p.Out.Header.Set("X-Forwarded-For", "127.0.0.1")
	}, ErrorLog: log.New(io.Discard, "", 0)}
	proxy.Config.ErrorLog = log.New(io.Discard, "", 0)
	proxy.StartTLS()
	defer proxy.Close()
	oldPool, oldOrigin, oldEndpoint := f.pool, f.origin, f.endpoint
	f.pool = x509.NewCertPool()
	f.pool.AddCert(proxy.Certificate())
	f.origin = d.Server.PublicURL
	f.endpoint = proxy.URL
	cookie, _ := f.login(password)
	code, _, _ := f.request("GET", "/api/session-status", "", cookie, "")
	if code != 200 {
		f.t.Fatal("trusted proxy admin")
	}
	client := f.client()
	c, _, e := websocket.Dial(f.ctx, "wss"+strings.TrimPrefix(proxy.URL, "https")+"/v1/target", &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{protocol.Subprotocol}})
	if e != nil {
		f.t.Fatal("trusted proxy WSS")
	}
	hello, _ := protocol.Hello(protocol.Register)
	sendFrame(f.t, c, protocol.HELLO, hello)
	frame, e := readFrame(c)
	if e != nil || frame.Type != protocol.CHALLENGE {
		f.t.Fatal("proxy WSS challenge")
	}
	c.CloseNow()
	client.CloseIdleConnections()
	f.pool, f.origin, f.endpoint = oldPool, oldOrigin, oldEndpoint
	f.stop(name)
	f.scan(name)
	f.must(nil, "rm", name)
}
func (f *containerFixture) imageInventory(report map[string]any) {
	name := f.create("inventory", f.image, "", false, nil)
	// Export is read in memory and bounded, so no synthetic secret archive is kept.
	raw := f.must(nil, "export", name)
	tr := tar.NewReader(bytes.NewReader(raw))
	var binary int64
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			f.t.Fatal("image archive")
		}
		name := strings.TrimPrefix(h.Name, "/")
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if name == "usr/local/bin/share-your-terminal-server" {
			binary = h.Size
			continue
		}
		if name == "dev/console" && h.Size == 0 {
			continue
		}
		if name == "etc/passwd" || name == "etc/group" || name == "etc/ssl/certs/ca-certificates.crt" || name == "etc/hosts" || name == "etc/hostname" || name == "etc/resolv.conf" || name == ".dockerenv" {
			continue
		}
		f.t.Fatal("unexpected runtime file", name)
	}
	if binary == 0 {
		f.t.Fatal("server binary missing")
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	_, _ = gz.Write(raw)
	if gz.Close() != nil {
		f.t.Fatal("image gzip")
	}
	report["binary_bytes"] = binary
	report["rootfs_gzip_bytes"] = compressed.Len()
	report["compressed_40mib_budget_passed"] = compressed.Len() <= 40<<20
	if compressed.Len() > 40<<20 {
		f.t.Log("image compressed budget deviation", compressed.Len(), ">", 40<<20)
	}
}
func (f *containerFixture) cleanup() {
	if f.cleaned {
		return
	}
	f.cleaned = true
	cleanupFailed := false
	// Exact names created by this fixture only. No prune or broad label deletion.
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	for i := len(f.containers) - 1; i >= 0; i-- {
		name := f.containers[i]
		cmd := exec.CommandContext(ctx, "docker", "rm", "-f", name)
		if raw, e := cmd.CombinedOutput(); e != nil && !bytes.Contains(raw, []byte("No such container")) {
			cleanupFailed = true
			f.t.Error("owned container cleanup failed")
		}
	}
	for _, volume := range []string{f.volume, f.owner + "-proxy-state"} {
		if volume != "" {
			cmd := exec.CommandContext(ctx, "docker", "volume", "rm", volume)
			if raw, e := cmd.CombinedOutput(); e != nil && !bytes.Contains(raw, []byte("no such volume")) {
				cleanupFailed = true
				f.t.Error("owned volume cleanup failed")
			}
		}
	}
	for _, image := range []string{f.image, f.image2} {
		if image != "" {
			cmd := exec.CommandContext(ctx, "docker", "image", "rm", image)
			if raw, e := cmd.CombinedOutput(); e != nil && !bytes.Contains(raw, []byte("No such image")) {
				cleanupFailed = true
				f.t.Error("owned image cleanup failed")
			}
		}
	}
	for _, resource := range []string{"container", "volume", "image"} {
		args := []string{resource, "ls", "-q", "--filter", "label=syt.acceptance=" + f.owner}
		cmd := exec.CommandContext(ctx, "docker", args...)
		raw, e := cmd.CombinedOutput()
		if e != nil || len(bytes.TrimSpace(raw)) != 0 {
			cleanupFailed = true
			f.t.Error("owned resource cleanup not complete")
		}
	}
	eventCmd := exec.CommandContext(ctx, "docker", "events", "--since", f.startedAt.Format(time.RFC3339Nano), "--until", time.Now().Format(time.RFC3339Nano), "--filter", "label=syt.acceptance="+f.owner, "--format", `{"type":"{{.Type}}","action":"{{.Action}}","id":"{{.Actor.ID}}","time":{{.TimeNano}}}`)
	var events containerBound
	eventCmd.Stdout = &events
	eventCmd.Stderr = &events
	if e := eventCmd.Run(); e != nil || events.exceeded || os.WriteFile(filepath.Join(f.dir, "docker-events.jsonl"), events.b, 0600) != nil {
		cleanupFailed = true
		f.t.Error("bounded Docker event evidence unavailable")
	}
	cleanupRaw, _ := json.Marshal(map[string]any{"owner": f.owner, "cleaned": !cleanupFailed, "test_failed": f.t.Failed()})
	if os.WriteFile(filepath.Join(f.dir, "cleanup.json"), cleanupRaw, 0600) != nil {
		cleanupFailed = true
		f.t.Error("cleanup evidence unavailable")
	}

}

func (f *containerFixture) invite(name string) [32]byte {
	raw := f.must(nil, "exec", "-t", name, "/usr/local/bin/syt-server", "admin", "invite", "--issuer", "/tmp/syt/issuer.sock", "--tty")
	invitation, e := relay.ParseInvitation(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")))
	if e != nil {
		f.t.Fatal("local invitation failed")
	}
	f.forbidden = append(f.forbidden, strings.TrimSpace(string(raw)))
	clear(raw)
	return invitation
}
