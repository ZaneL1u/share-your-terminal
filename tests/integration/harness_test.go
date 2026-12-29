package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

type fixture struct {
	t            *testing.T
	dir          string
	document     config.Document
	service      *relay.Service
	server       *httptest.Server
	native       net.Listener
	nativeCancel context.CancelFunc
	nativeDone   chan error
	// helper is the fixture's one registered, enabled helper key; known is
	// the helper known_hosts for the current gateway listener.
	helper                                        *helperfixture.Helper
	known                                         helperclient.KnownHosts
	knownText                                     []byte
	clock                                         lifecycle.Clock
	nativeRead, nativeWritten                     atomic.Uint64
	bodyFailed                                    bool
	bodyObservationAvailable                      bool
	teardownStage                                 string
	serviceResultAvailable, serviceOK, httpJoined bool
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	var f *fixture
	if t.Name() == "TestP03ProcessCleanup/target-stop/pty" || t.Name() == "TestP03ProcessCleanup/connection-drop/pty" {
		t.Cleanup(func() {
			stage := "unavailable"
			available, ok, httpJoined, late, lateAvailable := false, false, false, false, false
			if f != nil {
				stage = f.teardownStage
				available = f.serviceResultAvailable
				ok = f.serviceOK
				httpJoined = f.httpJoined
				lateAvailable = f.bodyObservationAvailable && !f.bodyFailed
				late = lateAvailable && t.Failed()
			}
			t.Logf("P03_TEARDOWN stage=%s service_result_available=%t service_ok=%t http_joined=%t cleanup_failed_available=%t cleanup_failed=%t", stage, available, ok, httpJoined, lateAvailable, late)
		})
	}
	dir := filepath.Join(t.TempDir(), "protected")
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-local-test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	d := config.Defaults()
	d.TLS.Mode = "direct"
	d.TLS.CertificateFile = filepath.Join(dir, "tls-cert")
	d.TLS.PrivateKeyFile = filepath.Join(dir, "tls-key")
	d.Server.RoutingTicketSigningKey = base64.StdEncoding.EncodeToString(signing)
	d.Server.GatewayHostPrivateKey = base64.StdEncoding.EncodeToString(gateway)
	d.Limits.MaxRegistrationAttemptsPerMinutePerSource = 1000
	if d.Infrastructure.HostCAPrivateKey, e = config.NewHostCAPrivateKey(rand.Reader); e != nil {
		t.Fatal(e)
	}
	// These fixtures exercise the invitation mode (FR-059 keeps it as an
	// administrator switch); registration without one is covered by P09.
	d.Registration.RequireInvitation = true
	helper := helperfixture.NewHelper(t, "fixture-helper")
	d.Helpers = []config.Helper{{Name: helper.Name, PublicKey: helper.AuthorizedKey, Enabled: true, AddedAt: time.Now().UTC().Truncate(time.Second)}}
	if e = controller.WritePrivate(d.TLS.CertificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); e != nil {
		t.Fatal(e)
	}
	if e = controller.WritePrivate(d.TLS.PrivateKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})); e != nil {
		t.Fatal(e)
	}
	// Persist the synthetic infrastructure exactly once; restart reloads this same
	// protected configuration through P01 rather than regenerating identities.
	raw, e := config.Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	if e = controller.WritePrivate(filepath.Join(dir, "server.toml"), raw); e != nil {
		t.Fatal(e)
	}
	f = &fixture{t: t, dir: dir, document: d, helper: helper, teardownStage: "registered"}
	f.start()
	t.Cleanup(f.close)
	return f
}
func (f *fixture) start() {
	f.t.Helper()
	snapshot, e := config.Command(true, map[string]string{"config": filepath.Join(f.dir, "server.toml")}, nil, func(string) (string, bool) { return "", false })
	if e != nil {
		f.t.Fatal(e)
	}
	d := snapshot.Values()
	d.Limits = f.document.Limits
	d.Session = f.document.Session
	d.Helpers = f.document.Helpers
	d.Registration = f.document.Registration
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		f.t.Fatal(e)
	}
	// The gateway advertises its actual loopback listener, so the published
	// known_hosts names exactly the address helpers dial.
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	n, _ := strconv.ParseUint(port, 10, 16)
	d.Server.SSHAdvertiseHost, d.Server.SSHAdvertisePort = host, uint16(n)
	i, cert, e := relay.LoadInfrastructure(d)
	if e != nil {
		f.t.Fatal(e)
	}
	s, e := relay.NewServiceWithClock(d, i, f.clock)
	if e != nil {
		f.t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(s)
	server.TLS = s.HTTPServer(cert).TLSConfig
	server.Config.ErrorLog = s.HTTPServer(cert).ErrorLog
	httpConfig := s.HTTPServer(cert)
	server.Config.ConnState = httpConfig.ConnState
	server.Config.ReadHeaderTimeout = httpConfig.ReadHeaderTimeout
	server.Config.ReadTimeout = httpConfig.ReadTimeout
	server.Config.WriteTimeout = httpConfig.WriteTimeout
	server.Config.IdleTimeout = httpConfig.IdleTimeout
	server.Config.TLSNextProto = httpConfig.TLSNextProto
	server.StartTLS()
	raw, e := i.KnownHosts(host, uint16(n))
	if e != nil {
		f.t.Fatal(e)
	}
	f.knownText = raw
	if f.known, e = helperclient.ParseKnownHosts(raw); e != nil {
		f.t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.native = listener
	f.nativeCancel = cancel
	f.nativeDone = make(chan error, 1)
	go func() {
		f.nativeDone <- s.ServeSSH(ctx, &countedListener{Listener: listener, read: &f.nativeRead, written: &f.nativeWritten})
	}()
	f.service = s
	f.server = server
}
func (f *fixture) close() {
	if f.service != nil {
		f.teardownStage = "service-join"
		f.nativeCancel()
		f.service.Close()
		e := <-f.nativeDone
		f.serviceResultAvailable = true
		f.serviceOK = e == nil
		if e != nil {
			if f.t.Name() == "TestP03ProcessCleanup/target-stop/pty" || f.t.Name() == "TestP03ProcessCleanup/connection-drop/pty" {
				f.t.Error("fixture service join failed")
			} else {
				f.t.Error(e)
			}
		}
		f.teardownStage = "http-join"
		f.server.Close()
		f.httpJoined = true
		f.teardownStage = "complete"
		f.service = nil
	}
}
func (f *fixture) restart() { f.close(); f.start() }
func (f *fixture) invite() [32]byte {
	f.t.Helper()
	token, e := f.service.Authority().Issue()
	if e != nil {
		f.t.Fatal(e)
	}
	return token
}
func target(t *testing.T) (*session.Identity, *lifecycle.Session) {
	t.Helper()
	g, e := consent.Request(context.Background(), true, nil)
	if e != nil {
		t.Fatal(e)
	}
	s, e := lifecycle.Admit(context.Background(), g)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Stop)
	i, e := session.New(s)
	if e != nil {
		t.Fatal(e)
	}
	return i, s
}
func (f *fixture) connect(action byte) (*websocket.Conn, protocol.Challenge) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, _, e := websocket.Dial(ctx, "wss"+f.server.URL[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: f.server.Client(), Subprotocols: []string{protocol.Subprotocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		f.t.Fatal(e)
	}
	hello, _ := protocol.Hello(action)
	sendFrame(f.t, c, protocol.HELLO, hello)
	frame, e := readFrame(c)
	if e != nil || frame.Type != protocol.CHALLENGE {
		f.t.Fatal("no challenge", e)
	}
	challenge, e := protocol.ParseChallenge(frame.Payload)
	if e != nil {
		f.t.Fatal(e)
	}
	return c, challenge
}
func sendFrame(t *testing.T, c *websocket.Conn, kind byte, payload []byte) {
	t.Helper()
	b, e := protocol.Encode(protocol.Frame{Type: kind, Payload: payload})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if e = c.Write(ctx, websocket.MessageBinary, b); e != nil {
		t.Fatal(e)
	}
}
func readFrame(c *websocket.Conn) (protocol.Frame, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	kind, b, e := c.Read(ctx)
	if e != nil {
		return protocol.Frame{}, e
	}
	if kind != websocket.MessageBinary {
		return protocol.Frame{}, protocol.ErrProtocol
	}
	return protocol.Decode(b)
}
func waitOffline(t *testing.T, a *relay.Authority) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		_, _, online, _ := a.Counts()
		if online == 0 {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("owner not released")
		case <-ticker.C:
		}
	}
}

// countedListener exposes aggregate native-gateway transport progress in tests.
// It neither inspects nor retains payloads or routable identity fields.
type countedListener struct {
	net.Listener
	read, written *atomic.Uint64
}

func (l *countedListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return &countedConn{Conn: c, read: l.read, written: l.written}, nil
}

type countedConn struct {
	net.Conn
	read, written *atomic.Uint64
}

func (c *countedConn) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	c.read.Add(uint64(n))
	return n, e
}
func (c *countedConn) Write(p []byte) (int, error) {
	n, e := c.Conn.Write(p)
	c.written.Add(uint64(n))
	return n, e
}

// helperRoute is what a helper needs to reach one fixture target: its session
// ID (read from the platform host certificate the target presents, exactly
// the principal the helper verifies) and the fixture's registered helper key.
// It replaces the removed per-session controller bundle.
type helperRoute struct {
	SessionID string
	f         *fixture
}

// sessionIDOf returns the session ID the platform certified for id.
func sessionIDOf(t testing.TB, id *session.Identity) string {
	t.Helper()
	signer, e := id.HostSigner()
	if e != nil {
		t.Fatal(e)
	}
	c, ok := signer.PublicKey().(*ssh.Certificate)
	if !ok || len(c.ValidPrincipals) == 0 || !helperclient.ValidSessionID(c.ValidPrincipals[0]) {
		t.Fatal("target presents no platform host certificate")
	}
	if len(c.ValidPrincipals) == 1 {
		return c.ValidPrincipals[0]
	}
	if len(c.ValidPrincipals) != 2 || c.ValidPrincipals[1] != "share-your-terminal-"+strings.TrimPrefix(c.ValidPrincipals[0], "syt-") {
		t.Fatal("unexpected host principal")
	}
	return c.ValidPrincipals[1]
}

// route is the helper route to a registered fixture target.
func (f *fixture) route(t testing.TB, id *session.Identity) helperRoute {
	t.Helper()
	return helperRoute{SessionID: sessionIDOf(t, id), f: f}
}

// config is the helper client configuration for the fixture's current
// gateway listener, as `ssh -J 127.0.0.1:PORT SESSION-ID` with the published
// known_hosts and the registered helper key.
func (r helperRoute) config() helperclient.Config {
	address := r.f.native.Addr().String()
	return helperclient.Config{Endpoint: helperclient.Endpoint{Jump: address, Gateway: address, SessionID: r.SessionID}, Known: r.f.known, Signer: r.f.helper.Signer, Timeout: 3 * time.Second}
}

// dial connects the registered helper to the route over the native gateway.
func (r helperRoute) dial(t testing.TB) *helperclient.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, e := helperclient.Dial(ctx, r.config())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	return c
}

// gatewayClient authenticates signer to the native gateway with the gateway
// host key pinned from the published known_hosts. Helpers reach the gateway
// only over SSH; the retired /v1/controller WSS ingress is refused.
func gatewayClient(t testing.TB, f *fixture, r helperRoute, signer ssh.Signer) (*helperclient.Gateway, error) {
	t.Helper()
	cfg := r.config()
	cfg.GatewayAuth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return helperclient.DialGateway(ctx, cfg)
}

// innerClient opens SESSION-ID:22 through g and authenticates signer to the
// target, accepting only the platform host certificate for the session ID.
func innerClient(t testing.TB, g *helperclient.Gateway, r helperRoute, signer ssh.Signer) (*ssh.Client, error) {
	t.Helper()
	cfg := r.config()
	cfg.InnerAuth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, e := helperclient.DialThrough(ctx, g, cfg)
	if e != nil {
		return nil, e
	}
	return c.Inner(), nil
}

// openSSH prepares the system OpenSSH client tools for the fixture's helper
// key with the current gateway's published known_hosts lines only.
func (f *fixture) openSSH(t testing.TB) *helperfixture.OpenSSH {
	t.Helper()
	return helperfixture.NewOpenSSH(t, f.knownText, f.helper)
}

// innerOver runs the inner SSH handshake for r over an already open
// direct-tcpip stream (for byte-counting or interruptible transports) with
// exactly the helper's verification: platform host certificate for the
// session ID, and signer as the login key.
func (r helperRoute) innerOver(stream net.Conn, signer ssh.Signer) (*ssh.Client, error) {
	cfg := r.config()
	cfg.InnerAuth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	client, principal, e := cfg.InnerConfig()
	if e != nil {
		return nil, e
	}
	c, chs, reqs, e := ssh.NewClientConn(stream, net.JoinHostPort(principal, "22"), client)
	if e != nil {
		return nil, e
	}
	return ssh.NewClient(c, chs, reqs), nil
}

// readAccepted reads a raw registration's ACCEPT and the helper key list the
// relay pushes right after it, and returns the ACCEPT. A target is online
// only once it has that first list.
func readAccepted(t testing.TB, c *websocket.Conn) protocol.Accept {
	t.Helper()
	frame, e := readFrame(c)
	if e != nil || frame.Type != protocol.ACCEPT {
		t.Fatal("registration not accepted", e)
	}
	a, e := protocol.ParseAccept(frame.Payload)
	if e != nil {
		t.Fatal(e)
	}
	keys, e := readFrame(c)
	if e != nil || keys.Type != protocol.HELPERKEYS {
		t.Fatal("no helper key list after ACCEPT", e)
	}
	return a
}

// startCompiledHost launches the compiled `share-your-terminal host` against f exactly as a
// consenting user would in headless mode (with a protected invitation file,
// because these fixtures require one) and waits for its one stdout line.
func (f *fixture) startCompiledHost(t *testing.T, bin string, env []string, args ...string) (*compiledProcess, helperclient.Endpoint) {
	t.Helper()
	inv := filepath.Join(f.dir, "host-invitation-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	if e := controller.WritePrivate(inv, relay.InvitationText(f.invite())); e != nil {
		t.Fatal(e)
	}
	argv := append([]string{"host", "--yes", "--show-tui=false", "--lang", "en", "--relay", f.server.URL, "--invitation-file", inv, "--tls-ca-file", f.document.TLS.CertificateFile}, args...)
	host := startCompiledEnvironment(t, bin, env, argv...)
	endpoint := host.awaitHelperLine(t, 20*time.Second)
	if endpoint.Gateway != f.native.Addr().String() {
		t.Fatalf("printed gateway %s is not the fixture gateway", endpoint.Gateway)
	}
	return host, endpoint
}

// endpointRoute is the helper route for a line a compiled host printed.
func (f *fixture) endpointRoute(e helperclient.Endpoint) helperRoute {
	return helperRoute{SessionID: e.SessionID, f: f}
}

// p02UnregisteredSigner is a fresh helper key the platform never registered.
func p02UnregisteredSigner(t testing.TB) ssh.Signer {
	t.Helper()
	return helperfixture.NewHelper(t, "unregistered").Signer
}
