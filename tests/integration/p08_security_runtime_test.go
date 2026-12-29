package integration

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	"github.com/ZaneL1u/share-your-terminal/tests/integration/p08security"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	"github.com/pkg/sftp"
)

func TestP08SecurityRuntime(t *testing.T) {
	if os.Getenv("SYT_P08_SECURITY_RUNTIME") != "1" {
		if os.Getenv("SYT_P08_SECURITY_CANDIDATE") != "" {
			t.Fatal("explicit runtime switch absent")
		}
		return
	}
	t.Run("frozen-docker", p08FrozenDocker)
	t.Run("transport-diagnostics", TestP02TargetLocalDiagnostics)
}
func p08FrozenDocker(t *testing.T) {
	root := p07Root(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	r, dir, mode, e := candidate.LoadSelectedHandoff(ctx, os.Getenv("SYT_P08_SECURITY_CANDIDATE"), root, os.Getenv("SA_VERIFY_WAVE_ID"))
	if e != nil || mode != "accepted-product" || r.Build.Fixture {
		t.Fatal("actual frozen candidate required", e)
	}
	before := map[string]string{}
	for name, m := range r.Files {
		b, e := candidate.ReadFile(filepath.Join(dir, name), 1<<30)
		if e != nil || candidate.Digest(b) != m.SHA256 {
			t.Fatal("frozen bytes mismatch")
		}
		before[name] = candidate.Digest(b)
	}
	parent := os.Getenv("SYT_P08_SECURITY_OUTPUT")
	if !filepath.IsAbs(parent) || controller.CheckDirectory(parent) != nil {
		t.Fatal("private runtime output required")
	}
	owned, e := os.MkdirTemp(parent, "docker-")
	if e != nil {
		t.Fatal(e)
	}
	nonce := make([]byte, 12)
	if _, e := io.ReadFull(strings.NewReader(candidate.Digest([]byte(owned))), nonce); e != nil {
		t.Fatal(e)
	}
	f := &containerFixture{t: t, root: root, dir: owned, owner: "syt-p08-" + hex.EncodeToString(nonce), wave: os.Getenv("SA_VERIFY_WAVE_ID"), ctx: ctx, startedAt: time.Now()}
	defer f.cleanup()
	report := p08security.DockerReport{CandidateID: r.Candidate.Binding.CandidateID, Arch: "linux/arm64", Cases: map[string]bool{}, Limitations: []string{"actual Linux ARM64 frozen server in Docker with frozen macOS ARM64 client; no Windows-to-Docker or other architecture native assertion", "host audit/admin access and malicious endpoint isolation remain outside application coverage", "historical P03 recovery failure cause remains unknown; fresh fault assertions do not establish its cause"}}
	require := func(ok bool, label string) {
		t.Helper()
		if !ok {
			t.Fatal(label)
		}
		report.Cases[label] = true
	}
	daemon := strings.TrimSpace(string(f.must(nil, "info", "--format", "{{.OSType}}/{{.Architecture}}")))
	require(daemon == "linux/aarch64", "native-arm64-daemon")
	report.DockerVersion = strings.TrimSpace(string(f.must(nil, "version", "--format", "{{.Server.Version}}/{{.Server.Os}}/{{.Server.Arch}}")))
	archive := filepath.Join(dir, "share-your-terminal-server-linux-arm64.oci.tar")
	raw, e := candidate.ReadFile(archive, 128<<20)
	if e != nil {
		t.Fatal(e)
	}
	report.ArchiveSHA = candidate.Digest(raw)
	members := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		if h.Typeflag == tar.TypeReg {
			b, e := io.ReadAll(io.LimitReader(tr, 64<<20))
			if e != nil || int64(len(b)) != h.Size {
				t.Fatal("OCI member read")
			}
			members[h.Name] = b
		}
	}
	type desc struct {
		Digest string `json:"digest"`
		Size   int64  `json:"size"`
	}
	var index struct {
		Manifests []desc `json:"manifests"`
	}
	require(json.Unmarshal(members["index.json"], &index) == nil && len(index.Manifests) == 1, "oci-index")
	get := func(d desc) []byte {
		t.Helper()
		b := members["blobs/sha256/"+strings.TrimPrefix(d.Digest, "sha256:")]
		if int64(len(b)) != d.Size || "sha256:"+candidate.Digest(b) != d.Digest {
			t.Fatal("OCI descriptor digest/size")
		}
		return b
	}
	var manifest struct {
		Config desc   `json:"config"`
		Layers []desc `json:"layers"`
	}
	if json.Unmarshal(get(index.Manifests[0]), &manifest) != nil {
		t.Fatal("manifest")
	}
	var imageConfig struct {
		Architecture string `json:"architecture"`
		OS           string `json:"os"`
		RootFS       struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if json.Unmarshal(get(manifest.Config), &imageConfig) != nil {
		t.Fatal("image config")
	}
	require(imageConfig.Architecture == "arm64" && imageConfig.OS == "linux" && len(manifest.Layers) == len(imageConfig.RootFS.DiffIDs), "oci-platform")
	for i, d := range manifest.Layers {
		b := get(d)
		report.CompressedBytes += int64(len(b))
		gz, e := gzip.NewReader(bytes.NewReader(b))
		if e != nil {
			t.Fatal(e)
		}
		layer, e := io.ReadAll(io.LimitReader(gz, 64<<20))
		closeErr := gz.Close()
		require(e == nil && closeErr == nil && "sha256:"+candidate.Digest(layer) == imageConfig.RootFS.DiffIDs[i], "oci-layer-digest")
	}
	require(report.CompressedBytes > 0 && report.CompressedBytes <= 40<<20, "compressed-image-budget")
	loaded := f.must(nil, "load", "-i", archive)
	ids := regexp.MustCompile(`(?m)^Loaded image ID: (sha256:[0-9a-f]{64})\r?$`).FindAllSubmatch(loaded, -1)
	if len(ids) != 1 {
		t.Fatal("actual Docker loaded ID absent")
	}
	report.ImageID = string(ids[0][1])
	require(strings.TrimSpace(string(f.must(nil, "image", "inspect", report.ImageID, "--format", "{{.Os}}/{{.Architecture}}"))) == "linux/arm64", "loaded-platform")
	// The loaded content is shared immutable evidence, never removed by cleanup.
	f.volume = f.owner + "-state"
	f.must(nil, "volume", "create", "--label", "syt.acceptance="+f.owner, f.volume)
	name := ""
	d, assets, _, helper := containerProvision(t)
	browserState := os.Getenv("SYT_P07_BROWSER_STATE_DIR")
	if !filepath.IsAbs(browserState) || os.Getenv("SYT_P07_BROWSER_RESUME") != "1" || os.Getenv("SYT_P07_BROWSER_SCREENSHOTS") != "0" {
		t.Fatal("explicit approved browser runtime absent")
	}
	var browserIdentity struct {
		Origin        string `json:"origin"`
		SyntheticOnly bool   `json:"synthetic_only"`
	}
	identityRaw, e := candidate.ReadPrivateEvidence(filepath.Join(browserState, "identity/origin.json"), 4096)
	if e != nil || json.Unmarshal(identityRaw, &browserIdentity) != nil || !browserIdentity.SyntheticOnly || browserIdentity.Origin != "https://127.0.0.1:62836" {
		t.Fatal("approved browser origin mismatch")
	}
	for name, path := range map[string]string{"cert.pem": "tls.pem", "key.pem": "tls.key", "ca.pem": "tls.pem"} {
		b, e := candidate.ReadPrivateEvidence(filepath.Join(browserState, "identity", path), 64<<10)
		if e != nil {
			t.Fatal("approved browser synthetic identity absent")
		}
		assets[name] = b
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(assets["ca.pem"]) {
		t.Fatal("approved synthetic CA")
	}
	f.pool = pool
	report.BrowserCertificateSHA = candidate.Digest(assets["ca.pem"])
	gatewayListen, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	gatewayAddr := gatewayListen.Addr().String()
	gatewayListen.Close()
	originListen, e := net.Listen("tcp", "127.0.0.1:62836")
	if e != nil {
		t.Fatal("approved browser origin already owned by other process")
	}
	originListen.Close()
	name = p08DockerCreate(t, f, report.ImageID, "127.0.0.1:62836", gatewayAddr)
	// Direct TLS health validates PublicURL inside the container too. Keep its
	// listener, public origin and published port aligned.
	f.origin = browserIdentity.Origin
	f.endpoint = f.origin
	d.Server.PublicURL = f.origin
	d.Server.HTTPListen = "0.0.0.0:62836"
	// The printed `ssh -J` line and the published known_hosts name the
	// host-published gateway port.
	advertise(t, &d, gatewayAddr)
	raw, e = config.Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	assets["config.toml"] = raw
	f.document = d
	f.install(name, assets)
	require(candidate.Digest(p08DockerBinary(t, f, name)) == r.Build.BinaryFiles["share-your-terminal-server-linux-arm64"].SHA256, "loaded-server-binary")
	firstAttach := p08AttachServer(t, f, name, parent, 0)
	deadline := time.Now().Add(25 * time.Second)
	healthClient := f.client()
	defer healthClient.CloseIdleConnections()
	for {
		response, e := healthClient.Get(f.endpoint + "/health")
		if e == nil {
			b, readErr := io.ReadAll(io.LimitReader(response.Body, 33))
			response.Body.Close()
			if response.StatusCode == 200 && readErr == nil && string(b) == "ok\n" {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("verified TLS external frozen server readiness timeout")
		}
		time.Sleep(100 * time.Millisecond)
	}
	require(true, "actual-frozen-server-serve")
	p08FrozenHealth(t, f, name)
	require(true, "actual-frozen-cli-health")
	require(true, "actual-docker-healthy")
	f.inspect(name)
	passwordRaw, e := f.command(nil, "exec", "-t", name, "/usr/local/bin/share-your-terminal-server", "admin", "claim", "--bootstrap", "/tmp/syt/admin.sock", "--tty")
	require(e == nil && len(bytes.TrimSpace(passwordRaw)) >= 20, "one-time-admin-claim")
	password := string(bytes.TrimSpace(passwordRaw))
	f.forbidden = append(f.forbidden, password)
	clear(passwordRaw)
	cookie, _ := f.login(password)
	local, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = controller.PrivateDirectory(filepath.Join(local, "private")); e != nil {
		t.Fatal(e)
	}
	local = filepath.Join(local, "private")
	write := func(name string, b []byte) string {
		p := filepath.Join(local, name)
		if os.WriteFile(p, b, 0600) != nil {
			t.Fatal("private synthetic input")
		}
		return p
	}
	ca := write("ca.pem", assets["ca.pem"])
	inv := write("invitation", relay.InvitationText(f.invite(name)))
	client := filepath.Join(dir, "share-your-terminal-"+runtime.GOOS+"-"+runtime.GOARCH)
	clientRaw, e := candidate.ReadFile(client, 32<<20)
	if e != nil {
		t.Fatal(e)
	}
	report.ClientSHA = candidate.Digest(clientRaw)
	// Execute the exact original frozen launcher and script against their original
	// local publisher URL, then host the downloaded verified binary against Docker.
	var base string
	scriptName := runtime.GOOS + "-" + runtime.GOARCH + ".bootstrap.sh"
	script, _ := candidate.ReadFile(filepath.Join(dir, scriptName), 1<<20)
	report.BootstrapSHA = candidate.Digest(script)
	for _, a := range r.Artifacts {
		if a.ID == runtime.GOOS+"-"+runtime.GOARCH {
			u, e := url.Parse(a.BootstrapURL)
			if e != nil {
				t.Fatal(e)
			}
			u.Path = filepath.Dir(u.Path)
			base = u.String()
		}
	}
	require(base != "", "frozen-publisher-origin")
	u, _ := url.Parse(base)
	ln, e := net.Listen("tcp", u.Host)
	if e != nil {
		t.Fatal("frozen publisher port unavailable")
	}
	pair, e := tls.X509KeyPair(assets["cert.pem"], assets["key.pem"])
	if e != nil {
		t.Fatal(e)
	}
	platform := runtime.GOOS + "-" + runtime.GOARCH
	var downloads atomic.Int64
	pub := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var n string
		switch q.URL.Path {
		case u.Path + "/" + scriptName:
			n = scriptName
		case u.Path + "/manifest":
			n = platform + ".manifest"
		case u.Path + "/signature":
			n = platform + ".manifest.sig"
		case u.Path + "/share-your-terminal-" + platform + ".zip":
			n = "share-your-terminal-" + platform + ".zip"
			downloads.Add(1)
		default:
			http.NotFound(w, q)
			return
		}
		b, e := candidate.ReadFile(filepath.Join(dir, n), 16<<20)
		if e != nil {
			w.WriteHeader(500)
			return
		}
		w.Write(b)
	}))
	pub.Listener.Close()
	pub.Listener = ln
	pub.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	pub.StartTLS()
	defer pub.Close()
	launcher, _ := candidate.ReadFile(filepath.Join(dir, platform+".launcher.txt"), 1<<20)
	manifestRaw, _ := candidate.ReadFile(filepath.Join(dir, platform+".manifest"), 1<<20)
	report.ManifestSHA = candidate.Digest(manifestRaw)
	cache := filepath.Join(local, "cache")
	line := strings.TrimSpace(string(launcher)) + ` --download "$1" ephemeral "$2" "${@:3}"`
	// /bin/bash is used only for argv forwarding around the unmodified trusted launcher.
	cmd := exec.CommandContext(ctx, "/bin/bash", "-c", line, "security-launch", base, cache, "host", "--yes", "--show-tui=false", "--lang", "en", "--relay", f.origin, "--invitation-file", inv, "--tls-ca-file", ca)
	p08SecurityProcess(cmd)
	cmd.Dir = local
	cmd.Env = append(p08ProductEnv(), "CURL_CA_BUNDLE="+ca, "SSL_CERT_FILE="+ca, "TMPDIR="+local)
	var hostOut p08LockedBound
	var hostErr containerBound
	cmd.Stdout = &hostOut
	cmd.Stderr = &hostErr
	input, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal("frozen launcher start")
	}
	joined := make(chan error, 1)
	go func() { joined <- cmd.Wait() }()
	stopped := false
	defer func() {
		if !stopped {
			p08SecurityKill(cmd)
			select {
			case <-joined:
			case <-time.After(5 * time.Second):
				t.Error("host process not joined")
			}
		}
	}()
	deadline = time.Now().Add(30 * time.Second)
	var endpoint helperclient.Endpoint
	for {
		if line, rest, ok := strings.Cut(hostOut.String(), "\n"); ok {
			if endpoint, e = helperclient.ParseCommand(line); e != nil || rest != "" || endpoint.Gateway != gatewayAddr {
				t.Fatal("frozen host stdout is not exactly the helper line")
			}
			break
		}
		select {
		case <-joined:
			stopped = true
			t.Fatal("frozen launcher ended before grant")
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("frozen host registration timeout")
		}
		time.Sleep(50 * time.Millisecond)
	}
	require(downloads.Load() == 1, "actual-frozen-bootstrap-download")
	printed := hostOut.String()
	knownRaw := p08KnownHosts(t, f)
	known, e := helperclient.ParseKnownHosts(knownRaw)
	if e != nil {
		t.Fatal("published known_hosts", e)
	}
	helperConfig := helperclient.Config{Endpoint: endpoint, Known: known, Signer: helper.Signer, Timeout: 2 * time.Second}
	f.forbidden = append(f.forbidden, endpoint.SessionID, printed, string(helper.PrivateKeyPEM))
	command := "printf '\\000\\377o'; printf '\\000\\376e' >&2; exit 37"
	f.forbidden = append(f.forbidden, command)
	// The helper's own standard OpenSSH runs the exact command through the
	// printed line (the label keeps the P08 evidence schema).
	tools := helperfixture.NewOpenSSH(t, knownRaw, helper)
	result, e := tools.Run(ctx, local, nil, tools.SSH, tools.SSHArgsTo(endpoint, command)...)
	require(e == nil && result.Exit == 37 && bytes.Equal(result.Stdout, []byte{0, 255, 'o'}) && bytes.Equal(result.Stderr, []byte{0, 254, 'e'}), "frozen-controller-exact-streams-status")
	inner := p08DockerInner(t, helperConfig)
	defer inner.Close()
	s, e := sftp.NewClient(inner.Inner())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	p04RoundTrip(t, s, filepath.Join(local, "synthetic-transfer"), 1<<20)
	require(true, "frozen-target-standard-sftp")
	for _, kind := range []string{"direct-tcpip", "forwarded-tcpip", "auth-agent@openssh.com", "x11", "local-rpc"} {
		if ch, _, e := inner.Inner().OpenChannel(kind, nil); e == nil {
			ch.Close()
			t.Fatal("reverse accepted")
		}
	}
	require(true, "reverse-channel-rejection")
	marker := filepath.Join(local, "effects")
	channel, e := inner.Inner().NewSession()
	if e != nil {
		t.Fatal(e)
	}
	defer channel.Close()
	ready := &barrierWriter{ready: make(chan struct{})}
	channel.Stdout = ready
	require(channel.Start("printf x >> '"+marker+"'; printf READY; sleep 600") == nil, "unknown-exec-started")
	p03Await(t, ready.ready, 5*time.Second, "actual candidate exec side effect")
	filePath := filepath.Join(local, "interrupted-write")
	wire, e := p08NewLossWire(gatewayAddr)
	if e != nil {
		t.Fatal(e)
	}
	defer wire.Close()
	fileInner, e := p08DockerWireInner(helperConfig, wire)
	if e != nil {
		t.Fatal("file fault SSH setup")
	}
	defer fileInner.Close()
	fileSFTP, e := sftp.NewClient(fileInner.Inner())
	if e != nil {
		t.Fatal(e)
	}
	defer fileSFTP.Close()
	file, e := fileSFTP.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
	if e != nil {
		t.Fatal(e)
	}
	data := []byte("synthetic-file-content-" + f.owner)
	f.forbidden = append(f.forbidden, string(data))
	wire.gate.Store(true)
	writeResult := make(chan error, 1)
	go func() { _, e := file.Write(data); writeResult <- e }()
	writeJoined := false
	defer func() {
		wire.Close()
		fileInner.Close()
		if !writeJoined {
			select {
			case <-writeResult:
			case <-time.After(5 * time.Second):
				t.Error("failed-path SFTP write worker not joined")
			}
		}
	}()
	deadline = time.Now().Add(5 * time.Second)
	for {
		b, e := os.ReadFile(filePath)
		if e == nil && bytes.Equal(b, data) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("actual in-flight file side effect not observed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-writeResult:
		writeJoined = true
		t.Fatal("file response wasn't held before network fault")
	default:
	}
	wire.Close()
	select {
	case e := <-writeResult:
		writeJoined = true
		require(e != nil, "unknown-file-write-result")
	case <-time.After(5 * time.Second):
		t.Fatal("unknown SFTP write worker not joined")
	}
	fileInner.Close()
	fileSFTP.Close()
	oldResult := make(chan error, 1)
	go func() { oldResult <- channel.Wait() }()
	f.must(nil, "stop", "-t", "5", name)
	firstAttach.join()
	secondAttach := p08AttachServer(t, f, name, parent, 1)
	p08FrozenHealth(t, f, name)
	require(true, "restarted-frozen-cli-health")
	require(true, "restarted-docker-healthy")
	select {
	case e := <-oldResult:
		require(e != nil, "unknown-exec-not-success")
	case <-time.After(5 * time.Second):
		t.Fatal("old exec worker not joined")
	}
	require(file.Close() != nil, "interrupted-file-not-success")
	inner.Close()
	s.Close()
	// Reauthenticate explicitly through the same printed line after process recovery.
	deadline = time.Now().Add(15 * time.Second)
	var fresh *helperclient.Client
	for {
		fresh, e = p08DockerTryInner(helperConfig)
		if e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("actual frozen recovery timeout")
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer fresh.Close()
	// The same process recovered under the same session ID: its one line is
	// unchanged and was never reprinted.
	require(hostOut.String() == printed, "same-process-identity-retained")
	b, e := os.ReadFile(marker)
	require(e == nil && string(b) == "x", "unknown-exec-zero-replay")
	b, e = os.ReadFile(filePath)
	require(e == nil && bytes.Equal(b, data), "unknown-file-zero-replay")
	freshSession, e := fresh.Inner().NewSession()
	if e != nil {
		t.Fatal(e)
	}
	freshSession.Run("printf x >> '" + marker + "'")
	freshSession.Close()
	b, e = os.ReadFile(marker)
	require(e == nil && string(b) == "xx", "one-new-explicit-command")
	// Scan actual management responses, rendered HTML/JS, logs, persistent volume
	// and writable layer both before and after relay restart using synthetic probes.
	cookie, _ = f.login(password)
	for _, path := range []string{"/", "/api/config", "/api/session-status"} {
		code, b, _ := f.request("GET", path, "", cookie, "")
		require(code == 200, "management-response-"+strings.ReplaceAll(path, "/", "_"))
		f.rejectSecrets(b)
	}
	p08DockerBrowser(t, f, root, local, browserState, password, r.Candidate.Binding.CandidateID)
	require(true, "actual-browser-dom-storage-api-console-scan")
	f.scan(name)
	require(true, "api-html-logs-volume-layer-secret-scan")
	if e = p08SecurityStop(cmd); e != nil {
		t.Fatal("target local stop signal")
	}
	input.Close()
	select {
	case <-joined:
		stopped = true
	case <-time.After(5 * time.Second):
		t.Fatal("frozen host stop did not join")
	}
	require(hostOut.b != nil || !hostOut.exceeded, "bounded-host-output")
	require(!hostOut.exceeded && !hostErr.exceeded, "bounded-host-streams")
	stopCtx, stopCancel := context.WithTimeout(ctx, 10*time.Second)
	if c, e := helperclient.Dial(stopCtx, helperConfig); e == nil || !helperclient.FailedAt(e, helperclient.StageTunnel) {
		stopCancel()
		if c != nil {
			c.Close()
		}
		t.Fatal("target grant not removed", e)
	}
	stopCancel()
	require(true, "target-stop-grant-cleanup")
	f.stop(name)
	secondAttach.join()
	require(firstAttach.joined && secondAttach.joined, "actual-server-stdio-captured")
	f.scan(name)
	f.cleanup()
	report.Cleaned = !t.Failed()
	report.FilesUnchanged = true
	for name, hash := range before {
		b, e := candidate.ReadFile(filepath.Join(dir, name), 1<<30)
		if e != nil || candidate.Digest(b) != hash {
			report.FilesUnchanged = false
		}
	}
	require(report.FilesUnchanged, "frozen-files-unchanged")
	if e = p08security.Write(filepath.Join(parent, "docker.json"), report); e != nil {
		t.Fatal(e)
	}
}
func p08ProductEnv() []string {
	var env []string
	for _, entry := range candidate.ToolEnvironment() {
		k, _, _ := strings.Cut(entry, "=")
		if k == "HOME" || k == "TMPDIR" || k == "LANG" || k == "TZ" {
			env = append(env, entry)
		}
	}
	return append(env, "PATH=/usr/bin:/bin", "SHELL=/bin/sh")
}
func p08DockerInner(t *testing.T, c helperclient.Config) *helperclient.Client {
	t.Helper()
	inner, e := p08DockerTryInner(c)
	if e != nil {
		t.Fatal("actual Docker standard SSH connection", e)
	}
	return inner
}
func p08DockerTryInner(c helperclient.Config) (*helperclient.Client, error) {
	raw, e := net.DialTimeout("tcp", c.Endpoint.Gateway, 2*time.Second)
	if e != nil {
		return nil, e
	}
	return p08DockerWireInner(c, raw)
}

// p08DockerWireInner runs the helper's `ssh -J` over raw (an interruptible
// transport to the gateway). Closing the result closes both hops.
func p08DockerWireInner(c helperclient.Config, raw net.Conn) (*helperclient.Client, error) {
	c.Transport = func(context.Context) (net.Conn, error) { return raw, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, e := helperclient.Dial(ctx, c)
	if e != nil {
		raw.Close()
		return nil, e
	}
	return client, nil
}

// p08KnownHosts reads the container platform's public helper known_hosts.
func p08KnownHosts(t *testing.T, f *containerFixture) []byte {
	t.Helper()
	client := f.client()
	defer client.CloseIdleConnections()
	resp, e := client.Get(f.endpoint + relay.KnownHostsPath)
	if e != nil {
		t.Fatal("known_hosts unavailable")
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if e != nil || resp.StatusCode != http.StatusOK {
		t.Fatal("known_hosts unavailable")
	}
	return raw
}

// p08LockedBound is a bounded, goroutine-safe output buffer.
type p08LockedBound struct {
	mu sync.Mutex
	containerBound
}

func (w *p08LockedBound) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.containerBound.Write(b)
}

func (w *p08LockedBound) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return string(w.b)
}

func p08DockerCreate(t *testing.T, f *containerFixture, image, httpAddr, sshAddr string) string {
	t.Helper()
	name := f.owner + "-product"
	f.must(nil, "create", "--name", name, "--label", "dev.orbstack.add-ca-certificates=false", "--label", "syt.acceptance="+f.owner, "--user", "65532:65532", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--cpus", "1", "--memory", "512m", "--pids-limit", "64", "--stop-timeout", "5", "--log-driver", "none", "--tmpfs", "/tmp/syt:rw,noexec,nosuid,nodev,size=16777216,mode=0700,uid=65532,gid=65532", "-p", httpAddr+":62836", "-p", sshAddr+":2222", "--mount", "type=volume,src="+f.volume+",dst=/var/lib/syt", image)
	f.containers = append(f.containers, name)
	f.layerBaseline = map[string][]byte{name: f.must(nil, "diff", name)}
	return name
}

// p08FrozenHealth exercises the actual image command with its real protected
// config and synthetic CA, then independently waits for Docker's own probe.
func p08FrozenHealth(t *testing.T, f *containerFixture, name string) {
	t.Helper()
	f.ready(name)
	output, e := f.command(nil, "exec", name, "/usr/local/bin/share-your-terminal-server", "health", "--config", "/var/lib/syt/config.toml", "--tls-ca-file", "/var/lib/syt/ca.pem")
	if e != nil || len(output) != 0 {
		t.Fatal("actual frozen CLI health must return zero with empty streams")
	}
}
func p08DockerBrowser(t *testing.T, f *containerFixture, root, local, state, password, id string) {
	t.Helper()
	spaceID, e := p08security.LoadBrowserSpace(state)
	if e != nil {
		t.Fatal("approved browser space absent")
	}
	input := map[string]any{"space_id": spaceID, "origin": f.origin, "password": password, "sentinels": f.forbidden, "candidate_id": id, "nonce": f.owner}
	raw, e := json.Marshal(input)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(local, "browser-input.json")
	if os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("browser private input")
	}
	defer os.Remove(path)
	script, e := os.ReadFile(filepath.Join(root, "tests/integration/p08security/browser.js"))
	if e != nil {
		t.Fatal(e)
	}
	encoded, _ := json.Marshal(path)
	source := "const p08SecurityInput=" + string(encoded) + ";\n" + string(script)
	ctx, cancel := context.WithTimeout(f.ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ego-browser", "nodejs")
	p08SecurityProcess(cmd)
	cmd.Env = candidate.ToolEnvironment()
	cmd.Stdin = strings.NewReader(source)
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr containerBound
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	e = cmd.Run()
	for stream, b := range map[string][]byte{"stdout": stdout.b, "stderr": stderr.b} {
		if os.WriteFile(filepath.Join(os.Getenv("SYT_P08_SECURITY_OUTPUT"), "browser."+stream), b, 0600) != nil {
			t.Fatal("browser raw observation write")
		}
	}
	marker := "P08_SECURITY_BROWSER "
	combined := string(stdout.b) + string(stderr.b)
	i := strings.Index(combined, marker)
	if e != nil || stdout.exceeded || stderr.exceeded || i < 0 {
		t.Fatal("actual browser security scan failed; no TLS bypass or new space attempted")
	}
	line := strings.Split(combined[i+len(marker):], "\n")[0]
	var proof struct {
		Schema      int    `json:"schema_version"`
		Space       int    `json:"space_id"`
		CandidateID string `json:"candidate_id"`
		Nonce       string `json:"nonce"`
		Origin      string `json:"origin"`
		DOM         bool   `json:"dom"`
		Storage     bool   `json:"storage"`
		API         bool   `json:"api"`
		Console     bool   `json:"console"`
		Rows        int    `json:"live_rows"`
	}
	if json.Unmarshal([]byte(line), &proof) != nil || proof.Schema != 1 || proof.Space != spaceID || proof.CandidateID != id || proof.Nonce != f.owner || proof.Origin != f.origin || !proof.DOM || !proof.Storage || !proof.API || !proof.Console || proof.Rows != 1 {
		t.Fatal("browser security proof binding")
	}
	if os.WriteFile(filepath.Join(os.Getenv("SYT_P08_SECURITY_OUTPUT"), "browser.json"), []byte(line), 0600) != nil {
		t.Fatal("browser proof write")
	}
}

func p08DockerBinary(t *testing.T, f *containerFixture, name string) []byte {
	t.Helper()
	raw := f.must(nil, "cp", name+":/usr/local/bin/share-your-terminal-server", "-")
	tr := tar.NewReader(bytes.NewReader(raw))
	h, e := tr.Next()
	if e != nil || h.Typeflag != tar.TypeReg || filepath.Base(h.Name) != "share-your-terminal-server" || h.Size <= 0 || h.Size > 32<<20 {
		t.Fatal("loaded binary archive boundary")
	}
	b, e := io.ReadAll(io.LimitReader(tr, (32<<20)+1))
	if e != nil || int64(len(b)) != h.Size {
		t.Fatal("loaded binary truncated")
	}
	if _, e = tr.Next(); e != io.EOF {
		t.Fatal("extra loaded binary archive member")
	}
	return b
}

type p08Attach struct {
	cmd         *exec.Cmd
	done        chan error
	out, errout containerBound
	joined      bool
	t           *testing.T
	f           *containerFixture
	parent      string
	index       int
}

func p08AttachServer(t *testing.T, f *containerFixture, name, parent string, index int) *p08Attach {
	t.Helper()
	prior := p08DockerStartState(t, f, name)
	a := &p08Attach{t: t, f: f, parent: parent, index: index, done: make(chan error, 1)}
	a.cmd = exec.CommandContext(f.ctx, "docker", "start", "--attach", name)
	p08SecurityProcess(a.cmd)
	a.cmd.WaitDelay = 5 * time.Second
	a.cmd.Stdout = &a.out
	a.cmd.Stderr = &a.errout
	if a.cmd.Start() != nil {
		t.Fatal("actual server stdio capture start")
	}
	go func() { a.done <- a.cmd.Wait() }()
	t.Cleanup(func() {
		if !a.joined {
			p08SecurityKill(a.cmd)
			a.join()
		}
	})
	startCtx, cancel := context.WithTimeout(f.ctx, 25*time.Second)
	defer cancel()
	if e := p08AwaitDockerStart(startCtx, prior.StartedAt, func() p08DockerState { return p08DockerStartState(t, f, name) }, a.done); e != nil {
		t.Fatal(e)
	}
	return a
}
func (a *p08Attach) join() {
	a.t.Helper()
	if a.joined {
		return
	}
	select {
	case e := <-a.done:
		if e != nil {
			a.t.Error("attached server invocation failed")
		}
	case <-time.After(5 * time.Second):
		p08SecurityKill(a.cmd)
		<-a.done
		a.t.Error("server attach worker did not join within5s")
	}
	a.joined = true
	if a.out.exceeded || a.errout.exceeded {
		a.t.Error("server stdio exceeded bound")
	}
	a.f.rejectSecrets(a.out.b)
	a.f.rejectSecrets(a.errout.b)
	for stream, b := range map[string][]byte{"stdout": a.out.b, "stderr": a.errout.b} {
		name := fmt.Sprintf("docker-stdio-%d.%s", a.index, stream)
		if os.WriteFile(filepath.Join(a.parent, name), b, 0600) != nil {
			a.t.Error("actual server stream evidence missing")
		}
	}
}

// p08LossWire holds actual encrypted response bytes after a verified write has
// reached the frozen target. Closing the socket returns an error instead of the
// held ACK; no protocol field or production implementation is replaced.
type p08LossWire struct {
	net.Conn
	gate   atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func p08NewLossWire(endpoint string) (*p08LossWire, error) {
	c, e := net.DialTimeout("tcp", endpoint, 2*time.Second)
	if e != nil {
		return nil, e
	}
	return &p08LossWire{Conn: c, closed: make(chan struct{})}, nil
}
func (w *p08LossWire) Read(b []byte) (int, error) {
	n, e := w.Conn.Read(b)
	if w.gate.Load() {
		<-w.closed
		return 0, net.ErrClosed
	}
	return n, e
}
func (w *p08LossWire) Close() error { w.once.Do(func() { close(w.closed) }); return w.Conn.Close() }

// p08DockerState distinguishes a previous stopped invocation from this start.
type p08DockerState struct {
	Running   bool
	Status    string
	StartedAt string
}

func p08DockerStartState(t *testing.T, f *containerFixture, name string) p08DockerState {
	t.Helper()
	var state p08DockerState
	if json.Unmarshal(f.must(nil, "inspect", "--format", "{{json .State}}", name), &state) != nil || state.StartedAt == "" {
		t.Fatal("actual Docker start state unavailable")
	}
	return state
}
func p08AwaitDockerStart(ctx context.Context, prior string, inspect func() p08DockerState, attached chan error) error {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if ctx.Err() != nil {
			return errors.New("actual frozen start observation timed out")
		}
		select {
		case e := <-attached:
			attached <- e // Preserve the sole attach owner's eventual join result.
			return errors.New("attached server invocation ended before readiness")
		default:
		}
		state := inspect()
		if state.StartedAt != prior {
			if !state.Running || state.Status != "running" {
				return errors.New("new frozen server invocation exited before readiness")
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("actual frozen start observation timed out")
		case <-tick.C:
		}
	}
}
func TestP08SecurityDockerStartBoundary(t *testing.T) {
	old := p08DockerState{Status: "exited", StartedAt: "old"}
	running := p08DockerState{Running: true, Status: "running", StartedAt: "new"}
	calls := 0
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if p08AwaitDockerStart(ctx, "old", func() p08DockerState {
		calls++
		if calls == 1 {
			return old
		}
		return running
	}, make(chan error, 1)) != nil || calls != 2 {
		t.Fatal("previous exited generation must allow new running invocation")
	}
	for _, name := range []string{"new-exited", "attach-error", "attach-exit-zero", "timeout", "old-still-running"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			state := running
			done := make(chan error, 1)
			switch name {
			case "new-exited":
				state.Running = false
				state.Status = "exited"
			case "attach-error":
				done <- errors.New("synthetic attach error")
			case "attach-exit-zero":
				done <- nil
			case "timeout":
				cancel()
			case "old-still-running":
				state.StartedAt = "old"
			}
			if p08AwaitDockerStart(ctx, "old", func() p08DockerState {
				if name == "old-still-running" {
					cancel()
				}
				return state
			}, done) == nil {
				t.Fatal("invalid start accepted")
			}
			if (name == "attach-error" || name == "attach-exit-zero") && len(done) != 1 {
				t.Fatal("attach result lost before owner join")
			}
		})
	}
}
