package native_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08proof"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// p08HostInput is a producer-owned private explicit input. Product identities
// remain the frozen candidate's; the native executable is a separate harness.
type p08HostInput = p08proof.HostInput
type p08HostProof = p08proof.HostProof

type p08FrozenFixture struct {
	*p05Fixture
	service  *relay.Service
	endpoint string
	input    p08HostInput
	before   map[string]string
	modes    map[string]uint32
	version  string
}

func p08Read(t *testing.T, path string, limit int64) []byte {
	t.Helper()
	f, e := controller.OpenPrivateInput(path)
	if e != nil {
		t.Fatal("protected explicit P08 input required", e)
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		t.Fatal("P08 input bound")
	}
	return b
}
func p08JSON(t *testing.T, path string, out any) {
	t.Helper()
	if e := checkresult.DecodeP08Evidence(p08Read(t, path, 16<<20), out); e != nil {
		t.Fatal("closed P08 input", e)
	}
}
func p08FrozenHashes(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	out := map[string]string{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, e := entry.Info()
		if e != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 64<<20 {
			t.Fatal("frozen file boundary")
		}
		b, e := os.ReadFile(filepath.Join(dir, entry.Name()))
		if e != nil {
			t.Fatal(e)
		}
		out[entry.Name()] = p05Hash(b)
	}
	return out
}
func p08FrozenModes(t *testing.T, dir string) map[string]uint32 {
	t.Helper()
	out := map[string]uint32{}
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, e := entry.Info()
		if e != nil {
			t.Fatal(e)
		}
		out[entry.Name()] = uint32(info.Mode().Perm())
	}
	return out
}
func newP08FrozenFixture(t *testing.T) *p08FrozenFixture {
	t.Helper()
	var in p08HostInput
	p08JSON(t, os.Getenv("SYT_P08_NATIVE_HOST_INPUT"), &in)
	if len(in.NativeSHA256) != 64 || in.CandidateID == "" || len(in.BuildCommit) != 40 || in.Wave == "" || len(in.Nonce) < 32 || len(in.HarnessSHA256) != 64 || !filepath.IsAbs(in.CandidateDirectory) || !filepath.IsAbs(in.Proof) {
		t.Fatal("native host explicit bindings absent")
	}
	before := p08FrozenHashes(t, in.CandidateDirectory)
	if before["candidate.json"] != in.CandidateRecordSHA256 {
		t.Fatal("frozen candidate record changed")
	}
	var record struct {
		Candidate checkresult.P08Candidate  `json:"candidate"`
		Run       checkresult.P08ReleaseRun `json:"release_run"`
	}
	raw, e := os.ReadFile(filepath.Join(in.CandidateDirectory, "candidate.json"))
	if e != nil || json.Unmarshal(raw, &record) != nil || record.Candidate.Binding.CandidateID != in.CandidateID || record.Candidate.Binding.Commit != in.BuildCommit || !record.Candidate.Binding.Clean || record.Candidate.Toolchain != runtime.Version() {
		t.Fatal("candidate identity mismatch")
	}
	platform := runtime.GOOS + "-" + runtime.GOARCH
	var asset checkresult.P08Artifact
	for _, a := range record.Candidate.Artifacts {
		if a.OS == runtime.GOOS && a.Arch == runtime.GOARCH {
			asset = a
		}
	}
	if asset.ID == "" {
		t.Fatal("actual native candidate asset absent")
	}
	for name, hash := range record.Run.EvidenceRefs {
		if got, ok := before[name]; ok && got != hash {
			t.Fatal("frozen evidence bytes changed")
		}
	}
	for name, hash := range record.Run.ArtifactRefs {
		if got, present := before[name]; present && got != hash {
			t.Fatal("frozen archive/image bytes changed")
		}
	}
	parent, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	root := p05Directory(t, parent, "protected")
	f := &p05Fixture{t: t, root: root}
	f.client = filepath.Join(in.CandidateDirectory, "share-your-terminal-"+platform)
	if runtime.GOOS == "windows" {
		f.client += ".exe"
	}
	if before[filepath.Base(f.client)] != asset.BinarySHA256 || before["share-your-terminal-"+platform+".zip"] != asset.SHA256 || before[platform+".bootstrap."+map[bool]string{true: "ps1", false: "sh"}[runtime.GOOS == "windows"]] != asset.BootstrapSHA256 {
		t.Fatal("actual product binary mismatch")
	}
	pair, ca, key := p05TLS(t)
	f.ca = filepath.Join(root, "relay-cert")
	p05Write(t, f.ca, ca)
	keyPath := filepath.Join(root, "relay-key")
	p05Write(t, keyPath, key)
	d := config.Defaults()
	d.TLS.Mode = "direct"
	d.TLS.CertificateFile = f.ca
	d.TLS.PrivateKeyFile = keyPath
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	f.helper = p05PlatformKeys(t, &d, signing)
	// The gateway address is advertised in the platform's known_hosts, so it
	// is bound before the service is configured.
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	d.Server.SSHListen = listener.Addr().String()
	d.Server.SSHAdvertiseHost = "127.0.0.1"
	_, port, _ := net.SplitHostPort(d.Server.SSHListen)
	fmt.Sscan(port, &d.Server.SSHAdvertisePort)
	infra, cert, e := relay.LoadInfrastructure(d)
	if e != nil {
		t.Fatal(e)
	}
	service, e := relay.NewConfiguredService(d, infra)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewUnstartedServer(service)
	srv.TLS = service.HTTPServer(cert).TLSConfig
	srv.Config.ErrorLog = service.HTTPServer(cert).ErrorLog
	srv.StartTLS()
	f.origin = srv.URL
	ctx, cancel := context.WithCancel(t.Context())
	joined := make(chan error, 1)
	go func() { joined <- service.ServeSSH(ctx, listener) }()
	f.known, f.knownText = p05KnownHosts(t, f.origin, f.ca)
	d.Server.PublicURL = f.origin
	configRaw, e := config.Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	f.config = filepath.Join(root, "relay.toml")
	p05Write(t, f.config, configRaw)
	f.cache = p05Directory(t, root, "cache")
	f.serverProcess = &p05Process{joined: true}
	f.invitation = func(t *testing.T, name string) string {
		token, e := service.Authority().Issue()
		if e != nil {
			t.Fatal(e)
		}
		p := filepath.Join(root, name)
		p05Write(t, p, relay.InvitationText(token))
		return p
	}
	ext := "sh"
	if runtime.GOOS == "windows" {
		ext = "ps1"
	}
	f.script, _ = os.ReadFile(filepath.Join(in.CandidateDirectory, platform+".bootstrap."+ext))
	f.manifest, _ = os.ReadFile(filepath.Join(in.CandidateDirectory, platform+".manifest"))
	f.signature, _ = os.ReadFile(filepath.Join(in.CandidateDirectory, platform+".manifest.sig"))
	f.archive, _ = os.ReadFile(filepath.Join(in.CandidateDirectory, "share-your-terminal-"+platform+".zip"))
	if p05Hash(f.script) != asset.BootstrapSHA256 || p05Hash(f.archive) != asset.SHA256 || p05Hash(f.signature) != asset.ManifestSignatureSHA256 {
		t.Fatal("native script/archive/signature mismatch")
	}
	var policy struct {
		Publisher string `json:"publisher"`
		Mode      string `json:"mode"`
		PublicKey string `json:"public_key_pem"`
	}
	p08JSON(t, in.PublicPolicy, &policy)
	block, _ := pem.Decode([]byte(policy.PublicKey))
	if block == nil {
		t.Fatal("public policy unavailable")
	}
	pub, e := x509.ParsePKIXPublicKey(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		t.Fatal("publisher key type")
	}
	f.policy = release.PublisherPolicy{Publisher: policy.Publisher, Mode: release.PublisherMode(policy.Mode), PublicKey: rsaPub, ScriptSHA256: p05Hash(f.script)}
	want := release.Expectation{Version: record.Candidate.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Asset: "share-your-terminal-" + platform + ".zip"}
	if _, e := release.VerifyManifest(f.manifest, f.signature, f.policy, want); e != nil {
		t.Fatal("independent publisher verification", e)
	}
	u, e := url.Parse(in.BaseURL)
	if e != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" {
		t.Fatal("original private loopback origin required")
	}
	pubListener, e := net.Listen("tcp", u.Host)
	if e != nil {
		t.Fatal("original frozen publisher port unavailable", e)
	}
	f.publisher = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		switch r.URL.Path {
		case u.Path + "/" + platform + ".bootstrap." + ext:
			f.bootstrapRequests.Add(1)
			body = f.script
			if f.malicious.Load() {
				body = []byte(p05Malicious(filepath.Join(root, "malicious-executed")))
			}
		case u.Path + "/manifest":
			f.manifestRequests.Add(1)
			body = f.manifest
		case u.Path + "/signature":
			f.signatureRequests.Add(1)
			body = append([]byte(nil), f.signature...)
			if f.badSignature.Load() {
				body[0] ^= 1
			}
		case u.Path + "/share-your-terminal-" + platform + ".zip":
			f.downloads.Add(1)
			body = f.archive
		default:
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = w.Write(body)
	}))
	f.publisher.Listener.Close()
	f.publisher.Listener = pubListener
	f.publisher.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	f.publisher.StartTLS()
	f.publisher.URL = in.BaseURL
	f.publisherCA = filepath.Join(root, "publisher-ca")
	p05Write(t, f.publisherCA, ca)
	f.publisherCertificate = pair.Certificate[0]
	f.bootstrapURL = in.BaseURL + "/" + platform + ".bootstrap." + ext
	f.trustedLauncher, e = release.TrustedLauncher(f.script, f.bootstrapURL, f.policy, runtime.GOOS)
	if e != nil {
		t.Fatal(e)
	}
	original, _ := os.ReadFile(filepath.Join(in.CandidateDirectory, platform+".launcher.txt"))
	if strings.TrimSpace(string(original)) != f.trustedLauncher {
		t.Fatal("original frozen launcher differs")
	}
	t.Cleanup(func() {
		f.publisher.Close()
		cancel()
		service.Close()
		select {
		case e := <-joined:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(5 * time.Second):
			t.Error("relay harness join exceeded5s")
		}
		srv.Close()
	})
	return &p08FrozenFixture{p05Fixture: f, service: service, endpoint: listener.Addr().String(), input: in, before: before, modes: p08FrozenModes(t, in.CandidateDirectory), version: record.Candidate.Version}
}

// TestP08NativeHost runs only under the protected producer. Its child inventory
// is consumed from raw test2json by TestP08NativeMatrix, never inferred from PASS.
func TestP08NativeHost(t *testing.T) {
	if os.Getenv("SYT_P08_NATIVE_HOST_RUN") != "1" {
		if os.Getenv("SYT_P08_NATIVE_HOST_INPUT") != "" {
			t.Fatal("explicit native run switch absent")
		}
		return
	}
	start := time.Now()
	beforeSecurity := p08NativeSecurity(t)
	f := newP08FrozenFixture(t)
	cases := map[string]string{}
	run := func(name string, fn func(*testing.T)) {
		if t.Run(name, fn) {
			cases[name] = "pass"
		}
	}
	for _, shell := range p05Shells(t) {
		shell := shell
		label := filepath.Base(shell)

		run("terminal-consent-"+label, func(t *testing.T) { p05TerminalConsent(t, f.p05Fixture, shell) })
		run("explicit-yes-cache-"+label, func(t *testing.T) {
			proc := p05Start(t, f.launcher("cached", f.cache, shell, f.hostArgs(true)...))
			endpoint := p05Endpoint(t, &proc.out)
			p05ActiveClean(t, f.p05Fixture)
			code, out, errout := f.runController(endpoint, p05ExactCommand())
			if code != 19 || string(out) != "P05-OUT" || string(errout) != "P05-ERR" {
				t.Fatal("explicit yes did not preserve exact SSH output")
			}
			p05Graceful(t, proc)
			f.p05Retired(t, endpoint)
			p05OnlyCommand(t, proc.out.bytes(), endpoint)
			p05NoRuns(t, f.cache)
		})
		run("bootstrap-version-"+label, func(t *testing.T) {
			cmd := f.launcher("ephemeral", f.cache, shell, "version")
			var out, errout bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &errout
			if cmd.Run() != nil || out.String() != "share-your-terminal "+f.version+"\n" || errout.Len() != 0 {
				t.Fatal("actual frozen CLI version exact output")
			}
			if f.downloads.Load() == 0 {
				t.Fatal("actual candidate archive not downloaded")
			}
		})
		run("bootstrap-no-tty-"+label, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			original := f.launcher("ephemeral", f.cache, shell, "host", "--lang", "en")
			cmd := exec.CommandContext(ctx, original.Args[0], original.Args[1:]...)
			cmd.Env, cmd.Dir = original.Env, original.Dir
			marker := filepath.Join(f.root, "notty-"+label)
			p05Write(t, marker, []byte("0"))
			p05NoTTY(cmd, marker)
			cmd.Stdin = strings.NewReader("yes\n")
			var out, errout bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &errout
			code := p05Exit(p05RunNoTTY(t, ctx, cmd, f.client, marker+".child"))
			if code != 3 || out.Len() != 0 || errout.String() != p05NoTTYRefusal {
				t.Fatalf("frozen no-tty refusal exit=%d stdout_bytes=%d stderr_exact=%t", code, out.Len(), errout.String() == p05NoTTYRefusal)
			}
		})
		run("bootstrap-tamper-"+label, func(t *testing.T) {
			f.malicious.Store(true)
			defer f.malicious.Store(false)
			if f.launcher("ephemeral", f.cache, shell, "version").Run() == nil {
				t.Fatal("tampered script executed")
			}
			if _, e := os.Stat(filepath.Join(f.root, "malicious-executed")); !os.IsNotExist(e) {
				t.Fatal("malicious marker appeared")
			}
			f.malicious.Store(false)
			f.badSignature.Store(true)
			defer f.badSignature.Store(false)
			if f.launcher("ephemeral", f.cache, shell, "version").Run() == nil {
				t.Fatal("wrong manifest signer accepted")
			}
			f.badSignature.Store(false)
			wrong := f.policy
			wrong.Publisher += "-wrong"
			want := release.Expectation{Version: f.version, OS: runtime.GOOS, Arch: runtime.GOARCH, Asset: "share-your-terminal-" + runtime.GOOS + "-" + runtime.GOARCH + ".zip"}
			if _, e := release.VerifyManifest(f.manifest, f.signature, wrong, want); e == nil {
				t.Fatal("wrong publisher accepted")
			}
			original := f.archive
			altered := append([]byte(nil), original...)
			altered[len(altered)/2] ^= 1
			f.archive = altered
			defer func() { f.archive = original }()
			if f.launcher("ephemeral", f.cache, shell, "version").Run() == nil {
				t.Fatal("tampered archive executed")
			}
			f.archive = original
		})
	}
	parentTest := t
	var toolResults []p08proof.ToolResult
	run("os-trust-rejection", func(t *testing.T) { toolResults = p08OSSigning(t, f.client) })
	var host *p06NativeHost
	run("consent-tui", func(t *testing.T) {
		host = p06BootstrapHostFixture(parentTest, false, f.p05Fixture)
		if !strings.Contains(host.console.text(), "Share Your Terminal") {
			t.Fatal("frozen target TUI absent")
		}
	})
	if host == nil {
		t.Fatal("frozen target not admitted")
	}
	run("exec-streams-concurrency", func(t *testing.T) {
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				command := "printf '\\000\\377o';printf '\\000\\376e' >&2;exit 37"
				if runtime.GOOS == "windows" {
					command = "$o=[Console]::OpenStandardOutput();$o.Write([byte[]](0,255,111),0,3);$e=[Console]::OpenStandardError();$e.Write([byte[]](0,254,101),0,3);exit 37"
				}
				code, out, errout := f.runController(host.endpoint, command)
				if code != 37 || !bytes.Equal(out, []byte{0, 255, 'o'}) || !bytes.Equal(errout, []byte{0, 254, 'e'}) {
					t.Error("frozen exec binary stream/status mismatch")
				}
			}()
		}
		wg.Wait()
	})
	run("auth-reverse-denied", func(t *testing.T) {
		// An unregistered key is refused at the gateway, and a registered
		// gateway login cannot carry an unregistered key into the target.
		stranger := helperfixture.NewHelper(t, "p08-unregistered")
		bad := f.helperConfig(host.endpoint, 3*time.Second)
		bad.Signer = stranger.Signer
		if c, e := helperclient.Dial(t.Context(), bad); e == nil {
			c.Close()
			t.Fatal("unregistered helper key accepted by the gateway")
		} else if !helperclient.FailedAt(e, helperclient.StageGateway) {
			t.Fatal("unregistered helper key was not refused at the gateway", e)
		}
		inner := f.helperConfig(host.endpoint, 3*time.Second)
		inner.InnerSigner = stranger.Signer
		if c, e := helperclient.Dial(t.Context(), inner); e == nil {
			c.Close()
			t.Fatal("wrong inner session key accepted")
		} else if !helperclient.FailedAt(e, helperclient.StageInner) {
			t.Fatal("wrong inner key was not refused by the target", e)
		}
		c := p08Inner(t, f, host.endpoint)
		for _, kind := range []string{"direct-tcpip", "forwarded-tcpip", "auth-agent@openssh.com", "x11", "local-rpc"} {
			if ch, _, e := c.OpenChannel(kind, nil); e == nil {
				ch.Close()
				t.Fatal("reverse channel accepted")
			}
		}
	})
	run("sftp-unicode-zero-gib", func(t *testing.T) {
		c := p08Inner(t, f, host.endpoint)
		s, e := sftp.NewClient(c)
		if e != nil {
			t.Fatal(e)
		}
		defer s.Close()
		for _, size := range []int64{0, 1 << 30} {
			name := filepath.Join(f.root, fmt.Sprintf("合成 Unicode %d.bin", size))
			p08SFTPRoundtrip(t, s, name, size)
		}
	})

	run("sftp-cancel-permission-reparse", func(t *testing.T) {
		c := p08Inner(t, f, host.endpoint)
		s, e := sftp.NewClient(c)
		if e != nil {
			t.Fatal(e)
		}
		partial := filepath.Join(f.root, "partial-synthetic.bin")
		w, e := s.Create(filepath.ToSlash(partial))
		if e != nil {
			t.Fatal(e)
		}
		chunk := bytes.Repeat([]byte("p08-partial"), 8192)
		if _, e = w.Write(chunk); e != nil {
			t.Fatal(e)
		}
		s.Close()
		c.Close()
		c = p08Inner(t, f, host.endpoint)
		s, e = sftp.NewClient(c)
		if e != nil {
			t.Fatal(e)
		}
		defer s.Close()
		stat, e := s.Stat(filepath.ToSlash(partial))
		if e != nil || stat.Size() != int64(len(chunk)) {
			t.Fatal("cancelled SFTP partial bytes changed or replayed")
		}
		if e = s.Remove(filepath.ToSlash(partial)); e != nil {
			t.Fatal(e)
		}
		denied := filepath.Join(f.root, "denied-directory")
		p08DeniedDirectory(t, denied)
		if w, e := s.Create(filepath.ToSlash(filepath.Join(denied, "forbidden"))); e == nil {
			w.Close()
			t.Fatal("SFTP ignored native write permission")
		}
	})
	run("terminal-profiles-pty", func(t *testing.T) {

		command := "printf 'P08-SAFE\\033]52;c;U1lULVNZTlRIRVRJQw==\\007\\033]0;P08-TITLE\\007END';exit 37"
		if runtime.GOOS == "windows" {
			command = "[Console]::Write('P08-SAFE'+([char]27)+']52;c;U1lULVNZTlRIRVRJQw=='+([char]7)+([char]27)+']0;P08-TITLE'+([char]7)+'END');exit 37"
		}
		code, raw, errout := f.runController(host.endpoint, command)
		if code != 37 || len(errout) != 0 || !bytes.Contains(raw, []byte("\x1b]52;c;")) || !bytes.Contains(raw, []byte("P08-SAFE")) || !bytes.HasSuffix(raw, []byte("END")) {
			t.Fatal("frozen raw stream changed hostile control bytes")
		}
		p06OpenSSHPTY(t, f.p05Fixture, host.endpoint)
		p08RemoteResize(t, f, host.endpoint)
	})
	run("metrics-boundary", func(t *testing.T) {
		TestP06MetricsBoundary(t)
		totals := func() (uint64, uint64, bool) {
			matches := regexp.MustCompile(`total rx ([0-9]+) B · tx ([0-9]+) B`).FindAllStringSubmatch(host.console.text(), -1)
			if len(matches) == 0 {
				return 0, 0, false
			}
			m := matches[len(matches)-1]
			rx, e1 := strconv.ParseUint(m[1], 10, 64)
			tx, e2 := strconv.ParseUint(m[2], 10, 64)
			return rx, tx, e1 == nil && e2 == nil
		}
		pause := func() {
			timer := time.NewTimer(4 * time.Second)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-t.Context().Done():
				t.Fatal("native metric sample budget")
			}
		}
		pause()
		beforeRX, beforeTX, ok := totals()
		if !ok || beforeRX < 1<<30 || beforeTX < 1<<30 {
			t.Fatal("actual frozen target transfer totals absent")
		}
		unrelated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			block := make([]byte, 64<<10)
			for range 128 {
				if _, e := w.Write(block); e != nil {
					return
				}
			}
		}))
		defer unrelated.Close()
		response, e := http.Get(unrelated.URL)
		if e != nil {
			t.Fatal(e)
		}
		n, e := io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if e != nil || n != 8<<20 {
			t.Fatal("unrelated synthetic network transfer incomplete")
		}
		pause()
		afterRX, afterTX, ok := totals()
		if !ok || beforeRX != afterRX || beforeTX != afterTX {
			t.Fatal("unrelated machine network traffic entered session counters")
		}
		if !strings.Contains(host.console.text(), "\x1b[48;2;17;23;24m") {
			t.Fatal("actual target dark frame absent")
		}
		t.Logf("P08_NATIVE_METRICS period_ms=2000 rx=%d tx=%d unrelated_bytes=%d unchanged=true boundary=inner-SSH", afterRX, afterTX, n)
	})
	run("stop-cleanup", func(t *testing.T) {
		c := f.connect(t, host.endpoint)
		defer c.Close()
		marker := filepath.Join(f.root, "p08-stop-effect")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		read, write := io.Pipe()
		defer read.Close()
		defer write.Close()
		long, e := c.Start(p05LongCommand(marker), read)
		if e != nil {
			t.Fatal(e)
		}
		done := make(chan helperclient.Result, 1)
		go func() {
			r, _ := long.Wait(ctx)
			done <- r
		}()
		p05Await(t, func() bool { return strings.Contains(string(long.Stdout()), "READY") })
		check := host.admissionProof(t, c)
		start := time.Now()
		host.stopChecked(t, "\x1b[21~", check)
		select {
		case result := <-done:
			if result.HasExit && result.Exit == 0 {
				t.Fatal("stopped active command fabricated success")
			}
		case <-time.After(max(0, 5*time.Second-time.Since(start))):
			t.Fatal("active managed command cleanup exceeded5s")
		}
		effect, e := os.ReadFile(marker)
		if e != nil || string(effect) != "x" {
			t.Fatal("stop-side effect missing or replayed")
		}

	})
	afterSecurity := p08NativeSecurity(t)
	after := p08FrozenHashes(t, f.input.CandidateDirectory)
	a, _ := json.Marshal(f.before)
	b, _ := json.Marshal(after)
	if !bytes.Equal(a, b) {
		t.Fatal("frozen asset mutation during native acceptance")
	}

	native, e := os.ReadFile(os.Args[0])
	post := p08proof.PostRead{Status: "verified", Observed: time.Now().UTC().Format(time.RFC3339Nano)}
	if e != nil {
		var errno syscall.Errno
		if runtime.GOOS != "windows" || !errors.As(e, &errno) || (errno != 225 && errno != 226) {
			t.Fatal("final native image read unavailable", e)
		}
		post.Status = "blocked-av"
		post.Error = uint32(errno)
		t.Log("NATIVE_HARNESS_POSTREAD_BLOCKED_AV: external prelaunch identity requires independent Defender closure; default protection acceptance pending")
	} else {
		post.SHA256 = p05Hash(native)
		if post.SHA256 != f.input.NativeSHA256 {
			t.Fatal("final native image differs from external prelaunch identity")
		}
	}

	proof := p08HostProof{Command: append([]string(nil), os.Args[1:]...), ToolResults: toolResults, Schema: 1, Input: f.input, NativeSHA256: f.input.NativeSHA256, NativeIdentitySource: "external-prelaunch", NativePID: os.Getpid(), PostRead: post, Started: start.UTC().Format(time.RFC3339Nano), Finished: time.Now().UTC().Format(time.RFC3339Nano), Observation: checkresult.P08NativeObservation{Machine: f.input.Machine, OS: runtime.GOOS, OSVersion: beforeSecurity.OSVersion, Elevated: beforeSecurity.Elevated, Arch: runtime.GOARCH, Go: runtime.Version(), Shell: p05ShellVersion(t, p05Shells(t)[0]).Version, DesktopConsole: false, ArtifactSHA256: f.before[filepath.Base(f.client)], Cases: cases, Limitations: []string{"native automated SSH/PTY capture; desktop manual validation pending", "test publisher; production OS trust pending", "relay is accepted-source in-process native harness"}}, FrozenBefore: f.before, FrozenAfter: after, ModesBefore: f.modes, ModesAfter: p08FrozenModes(t, f.input.CandidateDirectory), Relay: "in-process accepted-source", SecurityBefore: beforeSecurity, SecurityAfter: afterSecurity}
	if !t.Failed() {
		raw, e := json.Marshal(proof)
		if e != nil {
			t.Fatal(e)
		}
		p05Write(t, f.input.Proof, raw)
	}
}

func p08SFTPRoundtrip(t *testing.T, s *sftp.Client, name string, size int64) {
	t.Helper()
	f, e := s.Create(name)
	if e != nil {
		t.Fatal(e)
	}
	block := bytes.Repeat([]byte{0, 255, 'S', 'Y', 'T', 10}, (1<<20)/6)
	left := size
	for left > 0 {
		n := min(left, int64(len(block)))
		if _, e = f.Write(block[:n]); e != nil {
			t.Fatal("actual SFTP write", e)
		}
		left -= n
	}
	if f.Close() != nil {
		t.Fatal("SFTP close")
	}
	r, e := s.Open(name)
	if e != nil {
		t.Fatal(e)
	}
	left = size
	buf := make([]byte, len(block))
	for left > 0 {
		n := min(left, int64(len(buf)))
		if _, e := io.ReadFull(r, buf[:n]); e != nil || !bytes.Equal(buf[:n], block[:n]) {
			t.Fatal("actual SFTP download exact payload")
		}
		left -= n
	}
	one := make([]byte, 1)
	if n, e := r.Read(one); n != 0 || e != io.EOF {
		t.Fatal("SFTP trailing bytes")
	}
	r.Close()
	if e := s.Remove(name); e != nil {
		t.Fatal(e)
	}
}

// p08Inner is the inner SSH client of one registered-helper connection made
// exactly like `ssh -J`; the whole connection is closed with the test.
func p08Inner(t *testing.T, f *p08FrozenFixture, e helperclient.Endpoint) *ssh.Client {
	t.Helper()
	c := f.connect(t, e)
	t.Cleanup(c.Close)
	return c.Inner()
}

func p08RemoteResize(t *testing.T, f *p08FrozenFixture, endpoint helperclient.Endpoint) {
	t.Helper()
	c := p08Inner(t, f, endpoint)
	session, e := c.NewSession()
	if e != nil {
		t.Fatal(e)
	}
	defer session.Close()
	if e = session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); e != nil {
		t.Fatal("actual SSH PTY request", e)
	}
	input, e := session.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	var out p05Buffer
	session.Stdout = &out
	session.Stderr = &out
	command := "printf READY;while [ \"$(stty size)\" != '50 132' ];do read line;done;stty size;exit 37"
	if runtime.GOOS == "windows" {
		command = "[Console]::Write('READY');while([Console]::WindowWidth -ne 132 -or [Console]::WindowHeight -ne 50){$null=[Console]::ReadLine()};[Console]::Write('50 132');exit 37"
	}
	if e = session.Start(command); e != nil {
		t.Fatal(e)
	}
	p05Await(t, func() bool { return bytes.Contains(out.bytes(), []byte("READY")) })
	if e = session.WindowChange(50, 132); e != nil {
		t.Fatal("actual remote PTY resize", e)
	}
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case e := <-done:
			exit, ok := e.(*ssh.ExitError)
			if !ok || exit.ExitStatus() != 37 || !bytes.Contains(out.bytes(), []byte("50 132")) {
				t.Fatal("actual native remote resize/status mismatch")
			}
			return
		case <-ticker.C:
			_, _ = io.WriteString(input, "\r\n")
		case <-deadline.C:
			session.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("PTY cleanup did not join")
			}
			t.Fatal("native PTY resize not observed")
		}
	}
}
