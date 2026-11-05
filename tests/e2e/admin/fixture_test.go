package admin_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/platform"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// This fixture runs the current compiled cmd/syt-server, not a parallel web demo.
// All secrets stay in a protected directory and an owner-only local IPC channel.
type productionFixture struct {
	t                                                                                     *testing.T
	ctx                                                                                   context.Context
	cancel                                                                                context.CancelFunc
	root, dir, binary, origin, issuer, bootstrap, password, nonce, sourceHash, binaryHash string
	document                                                                              config.Document
	client                                                                                *http.Client
	cookie                                                                                *http.Cookie
	csrf                                                                                  string
	child                                                                                 *exec.Cmd
	childDone                                                                             chan struct{}
	childErr                                                                              error
	output                                                                                *boundedBuffer
	control                                                                               *http.Server
	controlDone                                                                           chan struct{}
	controlPath                                                                           string
	secrets                                                                               []string
	target                                                                                *websocket.Conn
	tuple                                                                                 protocol.Tuple
	routeKey, hostKey                                                                     ed25519.PrivateKey
	sessionID                                                                             string
	helperSigner                                                                          ssh.Signer
	ticket                                                                                []byte
	generation                                                                            uint64
	helper                                                                                *ssh.Client
	stream                                                                                net.Conn
	streamID                                                                              uint64
	closeOnce                                                                             sync.Once
	assetHashes                                                                           map[string]string
	assetSizes                                                                            map[string]int
}
type boundedBuffer struct {
	mu       sync.Mutex
	data     []byte
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	room := (32 << 10) - len(b.data)
	if room < 0 {
		room = 0
	}
	if len(p) > room {
		b.overflow = true
		p = p[:room]
	}
	b.data = append(b.data, p...)
	return n, nil
}
func (b *boundedBuffer) empty() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.data) == 0 && !b.overflow
}
func digestBytes(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func sourceDigest(root string) (string, error) {
	var names []string
	for _, dir := range []string{"cmd/syt-server", "internal", "tests/e2e/admin"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && (strings.HasSuffix(path, ".go") || strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".mjs") || strings.HasSuffix(path, ".css") || strings.HasSuffix(path, ".html")) {
				names = append(names, path)
			}
			return nil
		})
		if err != nil {
			return "", err
		}
	}
	for _, name := range []string{"go.mod", "go.sum", "package.json", "package-lock.json"} {
		names = append(names, filepath.Join(root, name))
	}
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		raw, e := os.ReadFile(name)
		if e != nil {
			return "", e
		}
		relative, _ := filepath.Rel(root, name)
		fmt.Fprintln(h, relative)
		h.Write(raw)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// distAssets maps every served admin route to its committed build file:
// "/" is dist/index.html and each regular file in dist/assets is
// /assets/<name>. Hashed bundle names come from the checkout, never from the
// server under test, so a missing or extra route is detectable.
func distAssets(root string) (map[string]string, error) {
	dist := filepath.Join(root, "internal", "admin", "assets", "dist")
	out := map[string]string{"/": filepath.Join(dist, "index.html")}
	entries, err := os.ReadDir(filepath.Join(dist, "assets"))
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			return nil, fmt.Errorf("non-regular dist asset")
		}
		out["/assets/"+entry.Name()] = filepath.Join(dist, "assets", entry.Name())
	}
	if len(out) < 3 {
		return nil, fmt.Errorf("dist bundle incomplete")
	}
	return out, nil
}
func reserveAddress(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal("fixture listen")
	}
	address := l.Addr().String()
	l.Close()
	return address
}
func newProductionFixture(t *testing.T) *productionFixture {
	return newProductionFixtureIdentity(t, "")
}
func newProductionFixtureIdentity(t *testing.T, identityDir string) *productionFixture {
	t.Helper()
	root, e := filepath.Abs("../../..")
	if e != nil {
		t.Fatal(e)
	}
	base, e := os.MkdirTemp("", "syt-admin-")
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(base, "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal("private fixture directory")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	f := &productionFixture{t: t, root: root, dir: dir, ctx: ctx, cancel: cancel, output: &boundedBuffer{}, childDone: make(chan struct{}), controlDone: make(chan struct{})}
	t.Cleanup(f.close)
	f.sourceHash, e = sourceDigest(root)
	if e != nil {
		t.Fatal("source digest")
	}
	f.binary = filepath.Join(dir, "syt-server")
	if runtime.GOOS == "windows" {
		f.binary += ".exe"
	}
	buildCtx, stop := context.WithTimeout(ctx, 90*time.Second)
	defer stop()
	build := exec.CommandContext(buildCtx, "go", "build", "-o", f.binary, "./cmd/syt-server")
	build.Dir = root
	build.Stdout = f.output
	build.Stderr = f.output
	if build.Run() != nil {
		t.Fatal("production server build failed")
	}
	raw, e := os.ReadFile(f.binary)
	if e != nil {
		t.Fatal("binary digest")
	}
	f.binaryHash = digestBytes(raw)
	nonce := make([]byte, 24)
	rand.Read(nonce)
	f.nonce = hex.EncodeToString(nonce)
	d := config.Defaults()
	d.Server.HTTPListen = reserveAddress(t)
	d.Server.SSHListen = reserveAddress(t)
	d.Server.PublicURL = "https://" + d.Server.HTTPListen
	d.TLS.Mode = "direct"
	d.TLS.TrustedProxyCIDRs = nil
	d.TLS.CertificateFile = filepath.Join(dir, "tls.pem")
	d.TLS.PrivateKeyFile = filepath.Join(dir, "tls.key")
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	_, hostCA, _ := ed25519.GenerateKey(rand.Reader)
	d.Server.RoutingTicketSigningKey = base64.StdEncoding.EncodeToString(signing)
	d.Server.GatewayHostPrivateKey = base64.StdEncoding.EncodeToString(gateway)
	d.Infrastructure.HostCAPrivateKey = base64.StdEncoding.EncodeToString(hostCA)
	// One registered helper key is the only way through the SSH gateway. The
	// private half stays in this process; the platform receives the public key.
	_, helperKey, _ := ed25519.GenerateKey(rand.Reader)
	if f.helperSigner, e = ssh.NewSignerFromKey(helperKey); e != nil {
		t.Fatal("fixture helper key")
	}
	d.Helpers = []config.Helper{{Name: "e2e-helper", PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(f.helperSigner.PublicKey()))), Enabled: true, AddedAt: time.Now().UTC().Truncate(time.Second)}}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal("fixture TLS key")
	}
	pub := &key.PublicKey
	certificate := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, certificate, certificate, pub, key)
	if e != nil {
		t.Fatal("fixture certificate")
	}
	private, _ := x509.MarshalPKCS8PrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	if identityDir != "" {
		if _, err := os.Lstat(identityDir); os.IsNotExist(err) {
			if controller.PrivateDirectory(identityDir) != nil {
				t.Fatal("synthetic identity directory")
			}
			metadata, _ := json.Marshal(map[string]any{"origin": d.Server.PublicURL, "synthetic_only": true})
			if controller.WritePrivate(filepath.Join(identityDir, "tls.pem"), certPEM) != nil || controller.WritePrivate(filepath.Join(identityDir, "tls.key"), keyPEM) != nil || controller.WritePrivate(filepath.Join(identityDir, "origin.json"), metadata) != nil {
				t.Fatal("private synthetic identity")
			}
		}
		var err error
		certPEM, err = controller.ReadPrivate(filepath.Join(identityDir, "tls.pem"), 64<<10)
		if err != nil {
			t.Fatal("protected synthetic certificate")
		}
		keyPEM, err = controller.ReadPrivate(filepath.Join(identityDir, "tls.key"), 64<<10)
		if err != nil {
			t.Fatal("protected synthetic TLS key")
		}
		metadata, err := controller.ReadPrivate(filepath.Join(identityDir, "origin.json"), 4096)
		if err != nil {
			t.Fatal("protected synthetic origin")
		}
		var identity struct {
			Origin        string `json:"origin"`
			SyntheticOnly bool   `json:"synthetic_only"`
		}
		decoder := json.NewDecoder(bytes.NewReader(metadata))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&identity) != nil || !identity.SyntheticOnly {
			t.Fatal("synthetic identity metadata")
		}
		origin, err := url.Parse(identity.Origin)
		if err != nil || origin.Scheme != "https" || origin.Hostname() != "127.0.0.1" || origin.Port() == "" || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || origin.User != nil {
			t.Fatal("synthetic loopback origin")
		}
		d.Server.HTTPListen = origin.Host
		d.Server.PublicURL = identity.Origin
		if _, err = tls.X509KeyPair(certPEM, keyPEM); err != nil {
			t.Fatal("synthetic TLS identity mismatch")
		}
	}
	if controller.WritePrivate(d.TLS.CertificateFile, certPEM) != nil || controller.WritePrivate(d.TLS.PrivateKeyFile, keyPEM) != nil {
		t.Fatal("private TLS files")
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	f.client = &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, MaxConnsPerHost: 8}}
	f.assetHashes = map[string]string{}
	f.assetSizes = map[string]int{}
	assets, err := distAssets(root)
	if err != nil {
		t.Fatal("asset source")
	}
	for route, file := range assets {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal("asset source")
		}
		f.assetHashes[route] = digestBytes(raw)
		f.assetSizes[route] = len(raw)
	}
	f.origin = d.Server.PublicURL
	f.issuer = filepath.Join(dir, "issuer")
	f.bootstrap = filepath.Join(dir, "bootstrap")
	f.document = d
	raw, e = config.Encode(d)
	if e != nil {
		t.Fatal("fixture config")
	}
	configPath := filepath.Join(dir, "config.toml")
	if controller.WritePrivate(configPath, raw) != nil {
		t.Fatal("private config")
	}
	f.child = exec.CommandContext(ctx, f.binary, "serve", "--config", configPath, "--issuer", f.issuer, "--bootstrap", f.bootstrap)
	f.child.Dir = root
	f.child.WaitDelay = 3 * time.Second
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "SYT_") {
			f.child.Env = append(f.child.Env, v)
		}
	}
	f.child.Stdout = f.output
	f.child.Stderr = f.output
	if f.child.Start() != nil {
		t.Fatal("compiled server start")
	}
	go func() { f.childErr = f.child.Wait(); close(f.childDone) }()
	f.wait(func() bool {
		res, e := f.client.Get(f.origin + "/health")
		if e != nil {
			return false
		}
		defer res.Body.Close()
		return res.StatusCode == 200
	}, "compiled server readiness")
	f.password, e = admin.RequestClaim(ctx, f.bootstrap)
	if e != nil {
		t.Fatal("genuine local claim")
	}
	if _, e = admin.RequestClaim(ctx, f.bootstrap); e == nil {
		t.Fatal("one-shot claim repeated")
	}
	f.secrets = []string{d.Server.RoutingTicketSigningKey, d.Server.GatewayHostPrivateKey, d.Infrastructure.HostCAPrivateKey, base64.StdEncoding.EncodeToString(helperKey), base64.StdEncoding.EncodeToString(helperKey.Seed()), base64.StdEncoding.EncodeToString(private), f.password, "FORBIDDEN-command-rm-example", "/FORBIDDEN-private-file", "FORBIDDEN-user-content", "FORBIDDEN-host-pin"}
	res := f.request("POST", "/api/login", map[string]any{"password": f.password}, false)
	if res.StatusCode != 200 {
		res.Body.Close()
		t.Fatal("compiled login")
	}
	cookies := res.Cookies()
	if len(cookies) != 1 {
		t.Fatal("secure cookie missing")
	}
	f.cookie = cookies[0]
	var login struct {
		CSRF string `json:"csrf_token"`
	}
	if json.NewDecoder(res.Body).Decode(&login) != nil {
		t.Fatal("login JSON")
	}
	res.Body.Close()
	f.csrf = login.CSRF
	f.controlPath = filepath.Join(dir, "browser-control")
	l, e := net.Listen("unix", f.controlPath)
	if e != nil {
		t.Fatal("private browser control")
	}
	if os.Chmod(f.controlPath, 0600) != nil {
		t.Fatal("private control mode")
	}
	f.control = &http.Server{Handler: http.HandlerFunc(f.controlRequest), ReadHeaderTimeout: time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 3 * time.Second, MaxHeaderBytes: 4096}
	go func() { defer close(f.controlDone); _ = f.control.Serve(l) }()
	return f
}
func (f *productionFixture) close() {
	f.closeOnce.Do(func() {
		if f.target != nil {
			f.target.CloseNow()
		}
		if f.stream != nil {
			f.stream.Close()
		}
		if f.helper != nil {
			f.helper.Close()
		}
		if f.control != nil {
			f.control.Close()
			<-f.controlDone
		}
		early := false
		if f.child != nil && f.child.Process != nil {
			select {
			case <-f.childDone:
				early = true
			default:
			}
		}
		f.cancel()
		if f.child != nil && f.child.Process != nil {
			select {
			case <-f.childDone:
				classification := processExit(f.childErr)
				expected := !early && f.ctx.Err() == context.Canceled && classification == "signal-killed"
				if !expected {
					f.t.Errorf("compiled server cleanup exit=%s early=%t", classification, early)
				} else {
					f.t.Log("compiled server cleanup exit=expected-cancellation-signal-killed joined=true")
				}
			case <-time.After(5 * time.Second):
				f.t.Error("compiled server cleanup did not join")
			}
		}
		if f.client != nil {
			f.client.CloseIdleConnections()
		}
		if !f.output.empty() {
			f.t.Error("production fixture emitted diagnostic output")
		}
		os.RemoveAll(filepath.Dir(f.dir))
	})
}
func (f *productionFixture) wait(test func() bool, label string) {
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for !test() {
		select {
		case <-deadline.C:
			f.t.Fatal(label)
		case <-f.ctx.Done():
			f.t.Fatal("fixture cancelled")
		case <-ticker.C:
		}
	}
}
func (f *productionFixture) request(method, path string, body any, auth bool) *http.Response {
	f.t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	r, _ := http.NewRequestWithContext(f.ctx, method, f.origin+path, bytes.NewReader(raw))
	if method != "GET" {
		r.Header.Set("Origin", f.origin)
		r.Header.Set("Content-Type", "application/json")
		if auth {
			r.Header.Set("X-CSRF-Token", f.csrf)
		}
	}
	if auth && f.cookie != nil {
		r.AddCookie(f.cookie)
	}
	res, e := f.client.Do(r)
	if e != nil {
		f.t.Fatalf("bounded fixture HTTP route=%s error=%s", fixedRoute(path), safeHTTPError(e))
	}
	return res
}
func (f *productionFixture) status() []platform.AdminSessionDTO {
	res := f.request("GET", "/api/session-status", nil, true)
	defer res.Body.Close()
	if res.StatusCode != 200 {
		f.t.Fatal("compiled status unavailable")
	}
	var rows []platform.AdminSessionDTO
	raw, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	if e != nil || len(raw) > 65536 || json.Unmarshal(raw, &rows) != nil {
		f.t.Fatal("bounded status JSON")
	}
	f.assertPrivate(raw)
	return rows
}
func (f *productionFixture) assertPrivate(raw []byte) {
	for _, secret := range f.secrets {
		if secret != "" && bytes.Contains(raw, []byte(secret)) {
			f.t.Fatal("forbidden synthetic value exposed")
		}
	}
}
func (f *productionFixture) send(kind byte, stream uint64, payload []byte) error {
	raw, e := protocol.Encode(protocol.Frame{Type: kind, Stream: stream, Payload: payload})
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
	defer cancel()
	return f.target.Write(ctx, websocket.MessageBinary, raw)
}
func (f *productionFixture) read() (protocol.Frame, error) {
	ctx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
	defer cancel()
	_, raw, e := f.target.Read(ctx)
	if e != nil {
		return protocol.Frame{}, e
	}
	return protocol.Decode(raw)
}

// answerPing handles only a valid post-authentication heartbeat. Handshake reads
// remain exact; this helper never advances authentication or route ownership.
func (f *productionFixture) answerPing(ctx context.Context, frame protocol.Frame) error {
	if frame.Type != protocol.PING || frame.Stream != 0 || len(frame.Payload) != 8 {
		return fmt.Errorf("invalid fixture heartbeat")
	}
	raw, err := protocol.Encode(protocol.Frame{Type: protocol.PONG, Payload: frame.Payload})
	if err != nil {
		return fmt.Errorf("fixture heartbeat encoding failed")
	}
	if f.target.Write(ctx, websocket.MessageBinary, raw) != nil {
		return fmt.Errorf("fixture heartbeat response failed")
	}
	return nil
}
func (f *productionFixture) readTrafficFrame(ctx context.Context) (protocol.Frame, error) {
	for count := 0; count < 8; count++ {
		_, raw, err := f.target.Read(ctx)
		if err != nil {
			return protocol.Frame{}, fmt.Errorf("fixture traffic read failed")
		}
		frame, err := protocol.Decode(raw)
		if err != nil {
			return protocol.Frame{}, fmt.Errorf("fixture traffic frame invalid")
		}
		if frame.Type == protocol.HELPERKEYS && frame.Stream == 0 {
			// The relay pushes the enabled helper list to every target.
			if _, err = protocol.ParseHelperKeys(frame.Payload); err != nil {
				return protocol.Frame{}, fmt.Errorf("fixture traffic frame invalid")
			}
			continue
		}
		if frame.Type == protocol.PING {
			if err = f.answerPing(ctx, frame); err != nil {
				return protocol.Frame{}, err
			}
			continue
		}
		return frame, nil
	}
	return protocol.Frame{}, fmt.Errorf("fixture heartbeat budget exceeded")
}
func (f *productionFixture) connectTarget(recovering bool) error {
	ctx, cancel := context.WithTimeout(f.ctx, 4*time.Second)
	defer cancel()
	c, res, e := websocket.Dial(ctx, "wss"+f.origin[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: f.client, Subprotocols: []string{protocol.Subprotocol}})
	if res != nil && e != nil {
		res.Body.Close()
	}
	if e != nil {
		return fmt.Errorf("target transport unavailable")
	}
	f.target = c
	action := byte(protocol.Register)
	if recovering {
		action = protocol.Recover
	} else {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		f.routeKey = key
		hostPub, hostKey, _ := ed25519.GenerateKey(rand.Reader)
		f.hostKey = hostKey
		rand.Read(f.tuple.RouteID[:])
		rand.Read(f.tuple.ProcessNonce[:])
		copy(f.tuple.RoutePublic[:], pub)
		copy(f.tuple.HostPublic[:], hostPub)
		for _, b := range [][]byte{f.tuple.RouteID[:], f.tuple.RoutePublic[:], f.tuple.HostPublic[:], f.tuple.ProcessNonce[:], key, hostKey} {
			f.secrets = append(f.secrets, hex.EncodeToString(b), base64.StdEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b))
		}
	}
	hello, _ := protocol.Hello(action)
	if f.send(protocol.HELLO, 0, hello) != nil {
		return fmt.Errorf("hello failed")
	}
	frame, e := f.read()
	if e != nil || frame.Type != protocol.CHALLENGE {
		return fmt.Errorf("challenge failed")
	}
	challenge, e := protocol.ParseChallenge(frame.Payload)
	if e != nil {
		return fmt.Errorf("challenge invalid")
	}
	if recovering {
		var signature [64]byte
		copy(signature[:], ed25519.Sign(f.routeKey, protocol.RecoverTranscript(challenge, f.ticket)))
		payload, err := protocol.EncodeRecover(f.ticket, signature)
		if err != nil {
			return fmt.Errorf("recovery encoding failed")
		}
		e = f.send(protocol.AUTH, 0, payload)
	} else {
		invite, err := relay.RequestInvitation(ctx, f.issuer)
		if err != nil {
			return fmt.Errorf("local invitation failed")
		}
		f.secrets = append(f.secrets, base64.RawURLEncoding.EncodeToString(invite[:]))
		proof := protocol.RegisterAuth{Invitation: invite, Tuple: f.tuple}
		copy(proof.Signature[:], ed25519.Sign(f.routeKey, protocol.RegisterTranscript(challenge, f.tuple)))
		e = f.send(protocol.AUTH, 0, protocol.EncodeRegister(proof))
	}
	if e != nil {
		return fmt.Errorf("proof failed")
	}
	frame, e = f.read()
	if e != nil || frame.Type != protocol.ACCEPT {
		return fmt.Errorf("registration failed")
	}
	accepted, e := protocol.ParseAccept(frame.Payload)
	if e != nil {
		return fmt.Errorf("accept invalid")
	}
	f.ticket = accepted.Ticket
	f.generation = accepted.Generation
	// The routable session ID is shown only on the target's own screen; the
	// admin API and UI must never carry it, so it is a privacy sentinel.
	if accepted.SessionID != "" && accepted.SessionID != f.sessionID {
		f.sessionID = accepted.SessionID
		f.secrets = append(f.secrets, f.sessionID)
	}
	if len(accepted.HostCertificate) != 0 {
		f.secrets = append(f.secrets, base64.StdEncoding.EncodeToString(accepted.HostCertificate))
	}
	f.secrets = append(f.secrets, base64.StdEncoding.EncodeToString(f.ticket), base64.RawURLEncoding.EncodeToString(f.ticket))
	meta, _ := protocol.EncodeMetadata(protocol.Metadata{OS: 1, Arch: 2, Version: "dev+admin-fixture"})
	if f.send(protocol.METADATA, 0, meta) != nil {
		return fmt.Errorf("metadata failed")
	}
	status, _ := protocol.EncodeStatus(protocol.TargetStatus{Sequence: 1, Channels: 7})
	return f.send(protocol.STATUS, 0, status)
}
func (f *productionFixture) traffic() error {
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	// A helper reaches the target exactly as `ssh -J` does: the registered key
	// authenticates to the platform SSH gateway, whose host key is pinned, and
	// a direct-tcpip channel names SESSION-ID:22. No WSS controller path exists.
	var dialer net.Dialer
	conn, e := dialer.DialContext(ctx, "tcp", f.document.Server.SSHListen)
	if e != nil {
		return fmt.Errorf("controller transport failed")
	}
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		conn.Close()
		return fmt.Errorf("controller action deadline failed")
	}
	// The fixture owns transport lifetime: the deadline bounds this action
	// only, and the established helper connection outlives it.
	defer conn.SetDeadline(time.Time{})
	gatewayRaw, _ := base64.StdEncoding.DecodeString(f.document.Server.GatewayHostPrivateKey)
	gatewaySigner, _ := ssh.NewSignerFromKey(ed25519.PrivateKey(gatewayRaw))
	clientConn, chans, reqs, e := ssh.NewClientConn(conn, f.document.Server.SSHListen, &ssh.ClientConfig{User: "helper", Auth: []ssh.AuthMethod{ssh.PublicKeys(f.helperSigner)}, HostKeyCallback: ssh.FixedHostKey(gatewaySigner.PublicKey()), HostKeyAlgorithms: []string{gatewaySigner.PublicKey().Type()}, Timeout: 3 * time.Second})
	if e != nil {
		conn.Close()
		return fmt.Errorf("controller SSH failed")
	}
	f.helper = ssh.NewClient(clientConn, chans, reqs)
	result := make(chan error, 1)
	go func() {
		stream, e := f.helper.Dial("tcp", net.JoinHostPort(f.sessionID, "22"))
		f.stream = stream
		result <- e
	}()
	frame, e := f.readTrafficFrame(ctx)
	if e != nil || frame.Type != protocol.OPEN {
		return fmt.Errorf("real stream open failed")
	}
	f.streamID = frame.Stream
	if f.send(protocol.OPENOK, frame.Stream, nil) != nil {
		return fmt.Errorf("open acknowledgement failed")
	}
	if e = <-result; e != nil {
		return fmt.Errorf("controller stream failed")
	}
	payload := []byte("FORBIDDEN-command-rm-example /FORBIDDEN-private-file FORBIDDEN-user-content FORBIDDEN-host-pin")
	go func() { _, e := f.stream.Write(payload); result <- e }()
	frame, e = f.readTrafficFrame(ctx)
	if e != nil || frame.Type != protocol.DATA || !bytes.Equal(frame.Payload, payload) {
		return fmt.Errorf("controller DATA failed")
	}
	if e = <-result; e != nil {
		return fmt.Errorf("controller write failed")
	}
	if f.send(protocol.DATA, f.streamID, payload) != nil {
		return fmt.Errorf("target DATA failed")
	}
	received := make([]byte, len(payload))
	if _, e = io.ReadFull(f.stream, received); e != nil || !bytes.Equal(received, payload) {
		return fmt.Errorf("target DATA observation failed")
	}
	return nil
}
func (f *productionFixture) controlRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.RawQuery != "" {
		w.WriteHeader(403)
		return
	}
	switch r.URL.Path {
	case "/boundaries":
		results := map[string]bool{}
		for _, check := range []struct {
			name, path, origin string
			forward            bool
			want               int
		}{{"cross_origin", "/api/session-status", "https://wrong.example", false, 403}, {"forwarded", "/api/session-status", "", true, 403}, {"unknown", "/not-an-asset", "", false, 403}} {
			r, _ := http.NewRequestWithContext(f.ctx, "GET", f.origin+check.path, nil)
			r.AddCookie(f.cookie)
			if check.origin != "" {
				r.Header.Set("Origin", check.origin)
			}
			if check.forward {
				r.Header.Set("X-Forwarded-For", "192.0.2.20")
			}
			res, err := f.client.Do(r)
			if err == nil {
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
				results[check.name] = res.StatusCode == check.want
			}
		}
		ctx, cancel := context.WithTimeout(f.ctx, time.Second)
		defer cancel()
		c, res, err := websocket.Dial(ctx, "wss"+f.origin[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: f.client, Subprotocols: []string{protocol.Subprotocol}, HTTPHeader: http.Header{"Origin": []string{f.origin}}})
		results["wss_origin"] = err != nil && res != nil && res.StatusCode == 403
		if c != nil {
			c.CloseNow()
		}
		if res != nil && res.Body != nil {
			res.Body.Close()
		}
		json.NewEncoder(w).Encode(results)
	case "/setup":
		json.NewEncoder(w).Encode(map[string]any{"origin": f.origin, "password": f.password, "nonce": f.nonce, "source_hash": f.sourceHash, "binary_hash": f.binaryHash, "pid": f.child.Process.Pid, "secrets": f.secrets, "asset_hashes": f.assetHashes})
	case "/activate":
		if e := f.connectTarget(false); e != nil {
			w.WriteHeader(503)
			json.NewEncoder(w).Encode(map[string]string{"error": e.Error()})
			return
		}
		f.wait(func() bool { rows := f.status(); return len(rows) == 1 && rows[0].TargetChannels != nil }, "dynamic target status")
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	case "/traffic":
		if e := f.traffic(); e != nil {
			w.WriteHeader(503)
			json.NewEncoder(w).Encode(map[string]string{"error": e.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	case "/disconnect":
		if f.stream != nil {
			f.stream.Close()
		}
		if f.helper != nil {
			f.helper.Close()
		}
		if f.target != nil {
			f.target.CloseNow()
		}
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	case "/reconnect":
		if e := f.connectTarget(true); e != nil {
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	case "/sentinels":
		json.NewEncoder(w).Encode(map[string]any{"secrets": f.secrets})
	default:
		w.WriteHeader(404)
	}
}

func (f *productionFixture) restart() {
	f.t.Helper()
	if f.target != nil {
		f.target.CloseNow()
		f.target = nil
	}
	if f.stream != nil {
		f.stream.Close()
		f.stream = nil
	}
	if f.helper != nil {
		f.helper.Close()
		f.helper = nil
	}
	args, environment := append([]string(nil), f.child.Args[1:]...), append([]string(nil), f.child.Env...)
	if f.child.Process.Signal(os.Interrupt) != nil {
		f.t.Fatal("owned restart signal failed")
	}
	select {
	case <-f.childDone:
		if f.childErr != nil {
			f.t.Fatal("owned restart exit=" + processExit(f.childErr))
		}
	case <-time.After(5 * time.Second):
		f.t.Fatal("owned restart did not join")
	}
	for _, endpoint := range []string{f.issuer, f.bootstrap} {
		if _, err := os.Lstat(endpoint); !os.IsNotExist(err) {
			f.t.Fatal("owned local endpoint did not clean up")
		}
	}
	f.child = exec.CommandContext(f.ctx, f.binary, args...)
	f.child.Env = environment
	f.child.Dir = f.root
	f.child.WaitDelay = 3 * time.Second
	f.child.Stdout = f.output
	f.child.Stderr = f.output
	f.childDone = make(chan struct{})
	f.childErr = nil
	if f.child.Start() != nil {
		f.t.Fatal("compiled restart failed")
	}
	go func() { f.childErr = f.child.Wait(); close(f.childDone) }()
	f.wait(func() bool {
		res, err := f.client.Get(f.origin + "/health")
		if err != nil {
			return false
		}
		defer res.Body.Close()
		return res.StatusCode == 200
	}, "compiled restart readiness")
	response := f.request("GET", "/api/session-status", nil, true)
	response.Body.Close()
	if response.StatusCode != 401 {
		f.t.Fatal("process-local login restored after restart")
	}
	response = f.request("POST", "/api/login", map[string]any{"password": f.password}, false)
	if response.StatusCode != 200 {
		response.Body.Close()
		f.t.Fatal("claimed account did not survive restart")
	}
	f.cookie = response.Cookies()[0]
	var login struct {
		CSRF string `json:"csrf_token"`
	}
	if json.NewDecoder(response.Body).Decode(&login) != nil {
		f.t.Fatal("restart login response")
	}
	response.Body.Close()
	f.csrf = login.CSRF
	if _, err := admin.RequestClaim(f.ctx, f.bootstrap); err == nil {
		f.t.Fatal("claimed password re-exposed after restart")
	}
}

// Diagnostics are closed categories. Never format the underlying error: URL,
// header and body data may be attached to a net/http error chain.
func safeHTTPError(err error) string {
	if err == nil {
		return "none"
	}
	category := "other"
	switch {
	case errors.Is(err, context.Canceled):
		category = "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		category = "deadline"
	case errors.Is(err, io.ErrUnexpectedEOF):
		category = "unexpected-eof"
	case errors.Is(err, io.EOF):
		category = "eof"
	case errors.Is(err, net.ErrClosed):
		category = "closed"
	}
	var ne net.Error
	timeout := errors.As(err, &ne) && ne.Timeout()
	return fmt.Sprintf("%s(timeout=%t,canceled=%t,deadline=%t)", category, timeout, errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded))
}

// fixedRoute echoes only known route shapes into diagnostics. Build asset
// names are public content hashes; anything carrying a query, escape or other
// request data collapses to a constant.
func fixedRoute(path string) string {
	switch path {
	case "/", "/api/login", "/api/session-status", "/api/logout", "/api/config", "/api/config/check", "/api/config/recover", "/api/password":
		return path
	}
	if name, ok := strings.CutPrefix(path, "/assets/"); ok && assetName.MatchString(name) {
		return path
	}
	return "rejected-route"
}

var assetName = regexp.MustCompile(`^[A-Za-z0-9_-]+\.(js|css)$`)

func processExit(err error) string {
	if err == nil {
		return "exit-0"
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			if status.Signal() == syscall.SIGKILL {
				return "signal-killed"
			}
			return "signal-other"
		}
		return fmt.Sprintf("exit-%d", exit.ExitCode())
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		return "wait-delay"
	}
	return "wait-error"
}
