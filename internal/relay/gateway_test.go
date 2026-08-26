package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// testHelper is one helper's long-term key as the platform registers it.
type testHelper struct {
	name   string
	signer ssh.Signer
	public string
}

func newTestHelper(t *testing.T, name string) testHelper {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, e := ssh.NewSignerFromKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return testHelper{name: name, signer: signer, public: strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(signer.PublicKey())), "\n")}
}

func (h testHelper) entry(enabled bool) config.Helper {
	return config.Helper{Name: h.name, PublicKey: h.public, Enabled: enabled, AddedAt: time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)}
}

func (h testHelper) digest() [32]byte {
	return protocol.HelperKeyDigest(h.signer.PublicKey().Marshal())
}

type gatewayFixture struct {
	t       *testing.T
	service *Service
	server  *httptest.Server
	address string
	host    ssh.PublicKey
	doc     config.Document
	gateway ed25519.PrivateKey
	ca      ed25519.PrivateKey
}

func gatewayDocument(helpers ...config.Helper) config.Document {
	d := config.Defaults()
	d.Limits.MaxLoginAttemptsPerMinutePerSource = 1000
	d.Limits.MaxRegistrationAttemptsPerMinutePerSource = 1000
	d.Helpers = helpers
	return d
}

func newGatewayFixture(t *testing.T, d config.Document) *gatewayFixture {
	t.Helper()
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	service, e := NewService(d, Infrastructure{Signing: s, Gateway: g, HostCA: ca})
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewTLSServer(service)
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- service.ServeSSH(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		service.Close()
		server.Close()
		<-done
	})
	host, _ := ssh.NewPublicKey(g.Public())
	return &gatewayFixture{t: t, service: service, server: server, address: l.Addr().String(), host: host, doc: d, gateway: g, ca: ca}
}

// testTarget is a hand-driven target: real WSS registration and a real mux
// that echoes every relay-opened stream.
type testTarget struct {
	mux       *protocol.Mux
	accepted  protocol.Accept
	tuple     protocol.Tuple
	lists     chan protocol.HelperKeys
	cancel    context.CancelFunc
	conn      *websocket.Conn
	opened    atomic.Int64
	sessionID string
}

func (f *gatewayFixture) dialTarget(ctx context.Context) *websocket.Conn {
	f.t.Helper()
	c, r, e := websocket.Dial(ctx, "wss"+f.server.URL[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: f.server.Client(), Subprotocols: []string{protocol.Subprotocol}})
	if r != nil && r.Body != nil {
		r.Body.Close()
	}
	if e != nil {
		f.t.Fatal(e)
	}
	return c
}

// handshake registers a fresh route and returns the raw transport after ACCEPT.
func (f *gatewayFixture) handshake(ctx context.Context) (*websocket.Conn, protocol.Accept, protocol.Tuple) {
	f.t.Helper()
	invite, e := f.service.Authority().Issue()
	if e != nil {
		f.t.Fatal(e)
	}
	c := f.dialTarget(ctx)
	hello, _ := protocol.Hello(protocol.Register)
	if e := writeFrame(ctx, c, protocol.HELLO, hello); e != nil {
		f.t.Fatal(e)
	}
	frame, e := readFrame(ctx, c)
	if e != nil || frame.Type != protocol.CHALLENGE {
		f.t.Fatal("challenge", e)
	}
	challenge, e := protocol.ParseChallenge(frame.Payload)
	if e != nil {
		f.t.Fatal(e)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	var tuple protocol.Tuple
	rand.Read(tuple.RouteID[:])
	rand.Read(tuple.ProcessNonce[:])
	copy(tuple.RoutePublic[:], pub)
	hostPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	copy(tuple.HostPublic[:], hostPublic)
	auth := protocol.RegisterAuth{Invitation: invite, Tuple: tuple}
	copy(auth.Signature[:], ed25519.Sign(key, protocol.RegisterTranscript(challenge, tuple)))
	if e := writeFrame(ctx, c, protocol.AUTH, protocol.EncodeRegister(auth)); e != nil {
		f.t.Fatal(e)
	}
	frame, e = readFrame(ctx, c)
	if e != nil || frame.Type != protocol.ACCEPT {
		f.t.Fatal("accept", e)
	}
	accepted, e := protocol.ParseAccept(frame.Payload)
	if e != nil {
		f.t.Fatal(e)
	}
	return c, accepted, tuple
}

func (f *gatewayFixture) target() *testTarget {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	c, accepted, tuple := f.handshake(ctx)
	tt := &testTarget{accepted: accepted, tuple: tuple, lists: make(chan protocol.HelperKeys, 16), cancel: cancel, conn: c, sessionID: accepted.SessionID}
	m, e := protocol.NewMux(ctx, c, protocol.MuxOptions{MaxStreams: int(f.doc.Limits.MaxConnectionsPerSession), Heartbeat: f.doc.Session.HeartbeatInterval.Duration(), Failure: f.doc.Session.TransportFailureTimeout.Duration(), Pool: protocol.NewPool(64 << 20), ReceiveHelperKeys: func(h protocol.HelperKeys) error {
		select {
		case tt.lists <- h:
		default:
		}
		return nil
	}})
	if e != nil {
		f.t.Fatal(e)
	}
	tt.mux = m
	go m.Run()
	go func() {
		for {
			s, e := m.Accept(ctx)
			if e != nil {
				return
			}
			tt.opened.Add(1)
			go func() {
				defer s.Close()
				_, _ = io.Copy(s, s)
				_ = s.CloseWrite()
			}()
		}
	}()
	f.t.Cleanup(func() { cancel(); m.Close() })
	return tt
}

func (tt *testTarget) stop() {
	tt.cancel()
	tt.mux.Close()
	<-tt.mux.Done()
}

func (tt *testTarget) nextList(t *testing.T) protocol.HelperKeys {
	t.Helper()
	select {
	case h := <-tt.lists:
		return h
	case <-time.After(5 * time.Second):
		t.Fatal("no HELPERKEYS list")
	}
	return protocol.HelperKeys{}
}

func (f *gatewayFixture) dial(signer ssh.Signer, user string) (*ssh.Client, error) {
	return ssh.Dial("tcp", f.address, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(f.host), Timeout: 5 * time.Second})
}

func (f *gatewayFixture) mustDial(signer ssh.Signer, user string) *ssh.Client {
	f.t.Helper()
	c, e := f.dial(signer, user)
	if e != nil {
		f.t.Fatal("helper key refused: ", e)
	}
	f.t.Cleanup(func() { c.Close() })
	return c
}

func echo(t *testing.T, c net.Conn, text string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e := io.WriteString(c, text); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, len(text))
	if _, e := io.ReadFull(c, b); e != nil || string(b) != text {
		t.Fatalf("echo %q: %v", b, e)
	}
}

// waitClosed waits for an SSH client connection to end and returns how long it took.
func waitClosed(t *testing.T, c *ssh.Client, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	done := make(chan struct{})
	go func() { _ = c.Wait(); close(done) }()
	select {
	case <-done:
		return time.Since(start)
	case <-time.After(within):
		t.Fatalf("gateway connection still open after %v", within)
	}
	return 0
}

func TestP09GatewayAuthenticatesOnlyEnabledHelperKeys(t *testing.T) {
	alice, disabled, stranger := newTestHelper(t, "alice"), newTestHelper(t, "disabled"), newTestHelper(t, "stranger")
	f := newGatewayFixture(t, gatewayDocument(alice.entry(true), disabled.entry(false)))
	tt := f.target()
	// Any username is accepted for an enabled key, and the session ID alone routes.
	for _, user := range []string{"alice", "root", "tunnel", "x"} {
		c := f.mustDial(alice.signer, user)
		conn, e := c.Dial("tcp", net.JoinHostPort(tt.sessionID, "22"))
		if e != nil {
			t.Fatal(user, e)
		}
		echo(t, conn, "hello "+user)
		conn.Close()
		c.Close()
	}
	// Unregistered and disabled keys, and every platform/route key, are refused.
	refused := map[string]ssh.Signer{"unregistered": stranger.signer, "disabled": disabled.signer}
	gatewaySigner, _ := ssh.NewSignerFromKey(f.gateway)
	refused["gateway host key"] = gatewaySigner
	signingSigner, _ := ssh.NewSignerFromKey(f.service.Authority().infrastructure.Signing)
	refused["ticket signing key"] = signingSigner
	for name, signer := range refused {
		for _, user := range []string{"tunnel", "alice", tt.sessionID} {
			if c, e := f.dial(signer, user); e == nil {
				c.Close()
				t.Fatalf("%s authenticated as %q", name, user)
			}
		}
	}
	// Knowing the session ID (the whole connection command) is not authority.
	if c, e := f.dial(stranger.signer, tt.sessionID); e == nil {
		c.Close()
		t.Fatal("session ID authenticated")
	}
	// Permissions carry the fingerprint only, never a route or session ID.
	p, e := f.service.Authority().candidate(alice.signer.PublicKey())
	if e != nil || len(p.Extensions) != 1 || p.Extensions[helperExtension] != hex.EncodeToString(func() []byte { d := alice.digest(); return d[:] }()) {
		t.Fatalf("permissions %+v %v", p, e)
	}
	if _, e := f.service.Authority().candidate(nil); e == nil {
		t.Fatal("nil key accepted")
	}
	if n := f.service.Authority().HelperConnections(); n > 4 {
		t.Fatal("connection registry leaked", n)
	}
}

// OpenSSH offers every agent key in turn. The registered one may be several
// keys in, so earlier unregistered keys must not end the connection.
func TestP09GatewayAcceptsRegisteredKeyAfterOtherOffers(t *testing.T) {
	alice := newTestHelper(t, "alice")
	f := newGatewayFixture(t, gatewayDocument(alice.entry(true)))
	var signers []ssh.Signer
	for range gatewayAuthTries - 1 {
		signers = append(signers, newTestHelper(t, "other").signer)
	}
	signers = append(signers, alice.signer)
	c, e := ssh.Dial("tcp", f.address, &ssh.ClientConfig{User: "alice", Auth: []ssh.AuthMethod{ssh.PublicKeys(signers...)}, HostKeyCallback: ssh.FixedHostKey(f.host), Timeout: 5 * time.Second})
	if e != nil {
		t.Fatal("registered key after other offers refused:", e)
	}
	c.Close()
}

func TestP09GatewayRoutesOnlyToOnlineSessionIDs(t *testing.T) {
	alice := newTestHelper(t, "alice")
	f := newGatewayFixture(t, gatewayDocument(alice.entry(true)))
	first, second, gone := f.target(), f.target(), f.target()
	offline := gone.sessionID
	gone.stop()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, ok := f.service.Authority().sessionRoute(offline); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stopped target still online")
		}
		time.Sleep(10 * time.Millisecond)
	}
	c := f.mustDial(alice.signer, "alice")
	// One authenticated connection reaches any online session independently.
	for _, address := range []string{first.sessionID + ":22", strings.ToUpper(second.sessionID) + ":22", "SYT-" + first.sessionID[4:] + ":22"} {
		conn, e := c.Dial("tcp", address)
		if e != nil {
			t.Fatal(address, e)
		}
		echo(t, conn, "via "+address)
		conn.Close()
	}
	unknown := "syt-zzzzzzzzzz"
	if unknown == first.sessionID || unknown == second.sessionID {
		unknown = "syt-yyyyyyyyyy"
	}
	route := hex.EncodeToString(first.tuple.RouteID[:])
	var refusal string
	for _, address := range []string{
		offline + ":22", unknown + ":22",
		first.sessionID + ":23", first.sessionID + ":2222", first.sessionID + ":0", first.sessionID + ":443",
		route + ":22", "127.0.0.1:22", "localhost:22", "[::1]:22", "192.0.2.1:443", "relay.example:22",
		"syt-k7m2p9x4qi:22", "syt-:22", " " + first.sessionID[1:] + ":22", first.sessionID + "x:22",
		first.accepted.SessionID[:13] + ":22", strings.Repeat("a", 900) + ":22",
	} {
		conn, e := c.Dial("tcp", address)
		if e == nil {
			conn.Close()
			t.Fatalf("%q routed", address)
		}
		var open *ssh.OpenChannelError
		if !errors.As(e, &open) || open.Reason != ssh.Prohibited || open.Message != "refused" {
			t.Fatalf("%q: not the uniform refusal: %v", address, e)
		}
		if refusal == "" {
			refusal = e.Error()
		} else if e.Error() != refusal {
			t.Fatalf("%q refusal %q differs from %q", address, e.Error(), refusal)
		}
	}
	// The connection stays usable after refusals; refused channels reached no target.
	conn, e := c.Dial("tcp", first.sessionID+":22")
	if e != nil {
		t.Fatal(e)
	}
	echo(t, conn, "still routed")
	conn.Close()
	if first.opened.Load() != 3 || second.opened.Load() != 1 || gone.opened.Load() != 0 {
		t.Fatal("refused channels opened target streams", first.opened.Load(), second.opened.Load(), gone.opened.Load())
	}
}

func TestP09GatewayUnidirectional(t *testing.T) {
	alice := newTestHelper(t, "alice")
	f := newGatewayFixture(t, gatewayDocument(alice.entry(true)))
	tt := f.target()
	c := f.mustDial(alice.signer, "alice")
	// The platform never opens a channel toward a helper.
	reverse := atomic.Int64{}
	for _, kind := range []string{"forwarded-tcpip", "x11", "auth-agent@openssh.com", "session", "direct-tcpip"} {
		go func(ch <-chan ssh.NewChannel) {
			for n := range ch {
				reverse.Add(1)
				_ = n.Reject(ssh.Prohibited, "no")
			}
		}(c.HandleChannelOpen(kind))
	}
	for _, kind := range []string{"session", "x11", "auth-agent@openssh.com", "forwarded-tcpip", "tun@openssh.com", "direct-streamlocal@openssh.com"} {
		ch, reqs, e := c.OpenChannel(kind, nil)
		if e == nil {
			ch.Close()
			go ssh.DiscardRequests(reqs)
			t.Fatalf("%s channel opened on the gateway", kind)
		}
	}
	for _, request := range []string{"tcpip-forward", "streamlocal-forward@openssh.com", "cancel-tcpip-forward", "keepalive@openssh.com"} {
		ok, _, e := c.SendRequest(request, true, ssh.Marshal(struct {
			Host string
			Port uint32
		}{"0.0.0.0", 0}))
		if e != nil || ok {
			t.Fatalf("global request %s accepted: %v", request, e)
		}
	}
	// Requests on a routed direct-tcpip channel are refused too.
	conn, e := c.Dial("tcp", tt.sessionID+":22")
	if e != nil {
		t.Fatal(e)
	}
	echo(t, conn, "data only")
	conn.Close()
	// A target cannot open a stream toward the relay (and so to any helper):
	// a target-sent OPEN is a protocol violation that ends its transport.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw, accepted, _ := f.handshake(ctx)
	defer raw.CloseNow()
	open, e := protocol.Encode(protocol.Frame{Type: protocol.OPEN, Stream: 1, Payload: binary.BigEndian.AppendUint64(nil, 1)})
	if e != nil {
		t.Fatal(e)
	}
	if e := raw.Write(ctx, websocket.MessageBinary, open); e != nil {
		t.Fatal(e)
	}
	// Read so the relay's close handshake completes promptly.
	go func() {
		for {
			if _, _, e := raw.Read(ctx); e != nil {
				return
			}
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, ok := f.service.Authority().sessionRoute(accepted.SessionID); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("reverse OPEN did not end the target transport")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if reverse.Load() != 0 {
		t.Fatal("platform opened a channel toward the helper")
	}
}

func TestP09GatewayRevocationClosesLiveConnections(t *testing.T) {
	alice, bob := newTestHelper(t, "alice"), newTestHelper(t, "bob")
	d := gatewayDocument(alice.entry(true), bob.entry(true))
	d.Revision = 3
	f := newGatewayFixture(t, d)
	tt := f.target()
	initial := tt.nextList(t)
	if initial.Revision == 0 || len(initial.Keys) != 2 || initial.Keys[0].Fingerprint != alice.digest() || initial.Keys[1].Fingerprint != bob.digest() || initial.Keys[0].Name != "" {
		t.Fatalf("registration list %+v", initial)
	}
	a1, a2 := f.mustDial(alice.signer, "alice"), f.mustDial(alice.signer, "laptop")
	b1 := f.mustDial(bob.signer, "bob")
	live, e := a1.Dial("tcp", tt.sessionID+":22")
	if e != nil {
		t.Fatal(e)
	}
	echo(t, live, "before")
	if n := f.service.Authority().HelperConnections(); n != 3 {
		t.Fatal("registered connections", n)
	}
	// Disable alice: both of her connections close at once, bob is untouched.
	disabled := d
	disabled.Revision = 4
	disabled.Helpers = []config.Helper{alice.entry(false), bob.entry(true)}
	f.service.UpdateHelpers(disabled)
	for _, c := range []*ssh.Client{a1, a2} {
		if took := waitClosed(t, c, time.Second); took > time.Second {
			t.Fatal("revocation slower than 1s", took)
		}
	}
	_ = live.SetDeadline(time.Now().Add(time.Second))
	if _, e := live.Read(make([]byte, 1)); e == nil {
		t.Fatal("revoked channel still delivers data")
	}
	if c, e := f.dial(alice.signer, "alice"); e == nil {
		c.Close()
		t.Fatal("disabled key admitted again")
	}
	conn, e := b1.Dial("tcp", tt.sessionID+":22")
	if e != nil {
		t.Fatal("unrevoked helper lost access", e)
	}
	echo(t, conn, "bob")
	conn.Close()
	list := tt.nextList(t)
	if list.Revision != 4 || len(list.Keys) != 1 || list.Keys[0].Fingerprint != bob.digest() {
		t.Fatalf("disable list %+v", list)
	}
	// Re-enable alice, then delete bob entirely.
	f.service.UpdateHelpers(d)
	if list := tt.nextList(t); list.Revision <= 4 || len(list.Keys) != 2 {
		t.Fatalf("re-enable list %+v", list)
	}
	f.mustDial(alice.signer, "alice").Close()
	deleted := d
	deleted.Revision = 9
	deleted.Helpers = []config.Helper{alice.entry(true)}
	f.service.UpdateHelpers(deleted)
	waitClosed(t, b1, time.Second)
	if c, e := f.dial(bob.signer, "bob"); e == nil {
		c.Close()
		t.Fatal("deleted key admitted")
	}
	if list := tt.nextList(t); list.Revision != 9 || len(list.Keys) != 1 || list.Keys[0].Fingerprint != alice.digest() {
		t.Fatalf("delete list %+v", list)
	}
	// An unchanged helper set sends nothing; the show-helpers switch adds names.
	f.service.UpdateHelpers(deleted)
	shown := deleted
	shown.Target.ShowHelpers = true
	f.service.UpdateHelpers(shown)
	if list := tt.nextList(t); list.Revision != 10 || len(list.Keys) != 1 || list.Keys[0].Name != "alice" {
		t.Fatalf("named list %+v", list)
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.service.Authority().HelperConnections() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("closed connections still registered", f.service.Authority().HelperConnections())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A key revoked between its handshake and connection admission is refused:
// SetHelpers and admitHelper serialize on the same lock.
func TestP09GatewayRevocationRacesAdmission(t *testing.T) {
	alice := newTestHelper(t, "alice")
	a := testAuthority(t, 2)
	a.SetHelpers(gatewayDocument(alice.entry(true)))
	p, e := a.candidate(alice.signer.PublicKey())
	if e != nil {
		t.Fatal(e)
	}
	a.SetHelpers(gatewayDocument(alice.entry(false)))
	fp, ok := helperFingerprint(p)
	if !ok || fp != alice.digest() {
		t.Fatal("fingerprint extension")
	}
	if _, ok := a.admitHelper(fp, func() {}); ok {
		t.Fatal("revoked key admitted after its handshake")
	}
	a.SetHelpers(gatewayDocument(alice.entry(true)))
	var closed sync.WaitGroup
	closed.Add(1)
	release, ok := a.admitHelper(fp, closed.Done)
	if !ok {
		t.Fatal("enabled key not admitted")
	}
	defer release()
	a.SetHelpers(gatewayDocument())
	closed.Wait()
	if a.helperEnabled(fp) {
		t.Fatal("deleted key still enabled")
	}
	for _, bad := range []*ssh.Permissions{nil, {}, {Extensions: map[string]string{helperExtension: "zz"}}, {Extensions: map[string]string{"route": hex.EncodeToString(make([]byte, 32))}}} {
		if _, ok := helperFingerprint(bad); ok {
			t.Fatal("malformed permissions accepted", bad)
		}
	}
}

// FollowConfig applies a committed configuration within its poll interval.
func TestP09GatewayFollowsCommittedConfig(t *testing.T) {
	alice := newTestHelper(t, "alice")
	f := newGatewayFixture(t, gatewayDocument())
	load := func(d config.Document) config.Snapshot {
		b, e := config.Encode(d)
		if e != nil {
			t.Fatal(e)
		}
		s, e := config.Load(b, config.Overrides{})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	var current atomic.Value
	enabled := gatewayDocument(alice.entry(true))
	enabled.Revision = 1
	current.Store(load(enabled))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.service.FollowConfig(ctx, func() config.Snapshot { return current.Load().(config.Snapshot) })
	}()
	defer func() { cancel(); <-done }()
	var c *ssh.Client
	deadline := time.Now().Add(5 * time.Second)
	for {
		var e error
		if c, e = f.dial(alice.signer, "alice"); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("followed configuration never enabled the key")
		}
		time.Sleep(20 * time.Millisecond)
	}
	revoked := gatewayDocument(alice.entry(false))
	revoked.Revision = 2
	current.Store(load(revoked))
	waitClosed(t, c, time.Second)
}

// TestP09ApplyConfigIgnoresOlderRevision: a follower that read its snapshot
// just before an admin commit must not restore a key the commit revoked.
func TestP09ApplyConfigIgnoresOlderRevision(t *testing.T) {
	alice := newTestHelper(t, "alice")
	enabled := gatewayDocument(alice.entry(true))
	enabled.Revision = 5
	f := newGatewayFixture(t, gatewayDocument())
	f.service.ApplyConfig(enabled)
	c := f.mustDial(alice.signer, "alice")
	revoked := gatewayDocument(alice.entry(false))
	revoked.Revision = 6
	revoked.Registration.RequireInvitation = true
	f.service.ApplyConfig(revoked)
	waitClosed(t, c, time.Second)
	// The stale document is ignored entirely: helpers and registration policy.
	f.service.ApplyConfig(enabled)
	if c, e := f.dial(alice.signer, "alice"); e == nil {
		c.Close()
		t.Fatal("older configuration restored a revoked key")
	}
	if !f.service.Authority().RequireInvitation() {
		t.Fatal("older configuration restored registration policy")
	}
	// Equal and newer revisions still apply.
	reenabled := gatewayDocument(alice.entry(true))
	reenabled.Revision = 6
	f.service.ApplyConfig(reenabled)
	f.mustDial(alice.signer, "alice").Close()
	if f.service.Authority().RequireInvitation() {
		t.Fatal("equal revision not applied")
	}
}
