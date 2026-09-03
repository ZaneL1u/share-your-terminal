package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/coder/websocket"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestP02RegistrationLocalDiagnosticsExistingEpoch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peer := make(chan *protocol.Mux, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		m, e := protocol.NewMux(ctx, c, protocol.MuxOptions{Initiator: true, MaxStreams: 1, Heartbeat: time.Minute, Failure: 2 * time.Minute, Pool: protocol.NewPool(4 << 20)})
		if e != nil {
			t.Error(e)
			return
		}
		peer <- m
		m.Run()
	}))
	defer server.Close()
	c, _, e := websocket.Dial(ctx, "wss"+server.URL[5:], &websocket.DialOptions{HTTPClient: server.Client()})
	if e != nil {
		t.Fatal(e)
	}
	m, e := protocol.NewMux(ctx, c, protocol.MuxOptions{MaxStreams: 1, Heartbeat: time.Minute, Failure: 2 * time.Minute, Pool: protocol.NewPool(4 << 20)})
	if e != nil {
		t.Fatal(e)
	}
	go m.Run()
	other := <-peer
	defer other.Close()
	defer m.Close()
	reg := &Registration{mux: m}
	before := reg.LocalDiagnostics()
	if before.Closed || before.SelectedCause != protocol.CauseUnknown {
		t.Fatal(before)
	}
	m.Close()
	after := reg.LocalDiagnostics()
	if !after.Closed || after.FirstOrigin != protocol.OriginLocalClose || after.SelectedCause != protocol.CauseCancelled {
		t.Fatal(after)
	}
	for range 20 {
		if reg.LocalDiagnostics() != after {
			t.Fatal("epoch snapshot unstable")
		}
	}
	raw, _ := json.Marshal(reg.LocalDiagnostics())
	if strings.Contains(string(raw), "wss") || strings.Contains(string(raw), "ticket") {
		t.Fatal("registration routing material exposed")
	}
}

func TestP02TargetDiagnosticsFixedUnavailableStates(t *testing.T) {
	var fixed func(reflect.Type)
	fixed = func(typ reflect.Type) {
		switch typ.Kind() {
		case reflect.Struct:
			for i := range typ.NumField() {
				fixed(typ.Field(i).Type)
			}
		case reflect.Array:
			fixed(typ.Elem())
		case reflect.Bool, reflect.Uint8, reflect.Uint32, reflect.Uint64, reflect.Int64:
		default:
			t.Fatalf("unbounded or sensitive field type %v", typ)
		}
	}
	fixed(reflect.TypeFor[TargetLocalDiagnostics]())
	if reflect.TypeFor[TargetLocalDiagnostics]().Size() > 2048 {
		t.Fatal("snapshot unexpectedly large")
	}
	for _, mode := range []string{"created", "denied", "cancelled_before_start", "stop_before_start", "authorized_stop", "paused"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			owner, e := NewTarget(ctx, config.Defaults(), nil, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer owner.Stop()
			switch mode {
			case "denied":
				if owner.Authorize(false, func(context.Context) (consent.Decision, error) { return consent.No, nil }) == nil {
					t.Fatal("denial accepted")
				}
			case "cancelled_before_start":
				cancel()
				if owner.Authorize(true, nil) == nil {
					t.Fatal("cancel revived")
				}
			case "stop_before_start":
				owner.Stop()
			case "authorized_stop":
				if owner.Authorize(true, nil) != nil {
					t.Fatal("authorize")
				}
				owner.Stop()
			case "paused":
				owner.mu.Lock()
				owner.status.State = Reconnecting
				owner.status.Paused = true
				owner.status.Generation = 7
				owner.mu.Unlock()
			}
			d := owner.LocalDiagnostics()
			if d.Current.Available || d.Current.Active || d.Current.Transport != (protocol.LocalDiagnostics{}) || d.Last != (TargetTransportDiagnostics{}) {
				t.Fatal(d)
			}
			raw, _ := json.Marshal(d)
			for _, forbidden := range []string{"wss", "ticket", "key", "route", "path", "error"} {
				if strings.Contains(strings.ToLower(string(raw)), forbidden) {
					t.Fatal("sensitive diagnostics", forbidden)
				}
			}
		})
	}
}

// The gate pauses only the next explicit getter clock sample; background workers
// continue on the same ordinary clock. This proves the Target mutex is released.
type diagnosticPullClock struct {
	lifecycle.RealClock
	mu               sync.Mutex
	entered, release chan struct{}
}

func (c *diagnosticPullClock) Now() time.Time {
	c.mu.Lock()
	entered, release := c.entered, c.release
	c.entered = nil
	c.mu.Unlock()
	if entered != nil {
		close(entered)
		<-release
	}
	return c.RealClock.Now()
}

func TestP02TargetDiagnosticsClosedAndPublicationRace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := &diagnosticPullClock{}
	peer := make(chan *protocol.Mux, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		conn, e := websocket.Accept(w, req, nil)
		if e != nil {
			return
		}
		mux, e := protocol.NewMux(ctx, conn, protocol.MuxOptions{Initiator: true, MaxStreams: 1, Heartbeat: time.Hour, Failure: 2 * time.Hour, Pool: protocol.NewPool(4 << 20)})
		if e != nil {
			t.Error(e)
			return
		}
		peer <- mux
		mux.Run()
	}))
	defer server.Close()
	conn, _, e := websocket.Dial(ctx, "wss"+server.URL[5:], &websocket.DialOptions{HTTPClient: server.Client()})
	if e != nil {
		t.Fatal(e)
	}
	mux, e := protocol.NewMux(ctx, conn, protocol.MuxOptions{Clock: clock, MaxStreams: 1, Heartbeat: time.Hour, Failure: 2 * time.Hour, Pool: protocol.NewPool(4 << 20)})
	if e != nil {
		t.Fatal(e)
	}
	go mux.Run()
	other := <-peer
	defer other.Close()
	defer mux.Close()
	owner, _ := NewTarget(ctx, config.Defaults(), nil, nil)
	defer owner.Stop()
	registration := &Registration{mux: mux}
	owner.mu.Lock()
	owner.status.State = Waiting
	owner.status.Generation = 1
	owner.diagnosticRegistration = registration
	owner.mu.Unlock()
	if d := owner.LocalDiagnostics(); !d.Current.Active || !d.Current.Available {
		t.Fatal(d)
	}
	// Close has completed but the sole recovery owner has not yet advanced.
	mux.Close()
	closed := owner.LocalDiagnostics()
	if closed.Current.Active || !closed.Current.Available || !closed.Current.Transport.Closed || closed.Last.Available {
		t.Fatal(closed)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	clock.mu.Lock()
	clock.entered, clock.release = entered, release
	clock.mu.Unlock()
	pulled := make(chan TargetLocalDiagnostics, 1)
	go func() { pulled <- owner.LocalDiagnostics() }()
	<-entered
	// Getter cannot hold Target.mu while sampling the existing mux.
	owner.retireDiagnostics(registration, 1)
	owner.mu.Lock()
	owner.status.Generation = 2
	owner.status.State = Reconnecting
	owner.mu.Unlock()
	close(release)
	d := <-pulled
	if d.Current.Generation != 2 || d.Current.Available || d.Current.Active || !d.Last.Available || d.Last.Generation != 1 || d.Last.Transport != closed.Current.Transport {
		t.Fatal(d)
	}
	if owner.diagnosticRegistration != nil {
		t.Fatal("retired registration retained")
	}
	detached := d
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 1000 {
				_ = owner.LocalDiagnostics()
			}
		}()
	}
	for gen := uint64(3); gen < 100; gen++ {
		owner.mu.Lock()
		owner.status.Generation = gen
		owner.mu.Unlock()
		owner.retireDiagnostics(registration, gen)
	}
	workers.Wait()
	if d != detached {
		t.Fatal("detached value changed")
	}
	latest := owner.LocalDiagnostics()
	if latest.Last.Generation != 99 || latest.Current.Available || latest.Last.Active {
		t.Fatal(latest)
	}
	owner.Stop()
	if owner.diagnosticRegistration != nil || owner.LocalDiagnostics().Current.Active {
		t.Fatal("stop retained live object")
	}
}

// stopPublicationClock gates the existing first shutdown sample. Every contender
// remains outside the mux lock until the test releases publication.
type stopPublicationClock struct {
	*clocktest.Clock
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newStopPublicationClock() *stopPublicationClock {
	return &stopPublicationClock{Clock: clocktest.New(), entered: make(chan struct{}), release: make(chan struct{})}
}
func (c *stopPublicationClock) Now() time.Time {
	if c.armed.Load() {
		c.once.Do(func() { close(c.entered) })
		<-c.release
	}
	return c.Clock.Now()
}

// stopWireGate wraps the real TCP connection below verified TLS. A gated write
// has actually entered TLS's transport; Close releases it with a socket error.
// Writer-fault schedules hold the reader's actual error return until the writer
// has published, rather than guessing the order from parent cancellation intent.
type stopWireGate struct {
	net.Conn
	mu                                                                   sync.Mutex
	writeGate                                                            bool
	fault                                                                bool
	entered, returned, faultRelease, closed, readReturned, readerRelease chan struct{}
	closeOnce, readOnce                                                  sync.Once
	holdReader                                                           atomic.Bool
}

func newStopWireGate(c net.Conn) *stopWireGate {
	return &stopWireGate{Conn: c, entered: make(chan struct{}), returned: make(chan struct{}), faultRelease: make(chan struct{}), closed: make(chan struct{}), readReturned: make(chan struct{}), readerRelease: make(chan struct{})}
}
func (c *stopWireGate) Write(p []byte) (int, error) {
	c.mu.Lock()
	gated, fault := c.writeGate, c.fault
	c.writeGate = false
	c.mu.Unlock()
	if !gated {
		return c.Conn.Write(p)
	}
	close(c.entered)
	if fault {
		<-c.faultRelease
	} else {
		<-c.closed
	}
	close(c.returned)
	return 0, net.ErrClosed
}
func (c *stopWireGate) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	if e != nil || c.holdReader.Load() {
		c.readOnce.Do(func() { close(c.readReturned) })
		if c.holdReader.Load() {
			<-c.readerRelease
		}
	}
	return n, e
}
func (c *stopWireGate) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}
func stopAck(t *testing.T, ch <-chan struct{}, stage string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("missing causal acknowledgement", stage)
	}
}

// stopCausalRegistration uses the real Identity.dial registration worker and
// its verified TLS transport. The peer performs the v1 handshake with a
// synthetic signed ticket; no relay identity/authentication code is changed.
func stopCausalRegistration(t *testing.T, clock *stopPublicationClock) (*Registration, *websocket.Conn, *stopWireGate) {
	t.Helper()
	id, _ := identity(t)
	peerReady := make(chan *websocket.Conn, 1)
	statusSeen := make(chan struct{})
	var statusOnce sync.Once
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol.Subprotocol}})
		if e != nil {
			return
		}
		defer c.CloseNow()
		ctx := context.Background()
		hello, e := receive(ctx, c)
		if e != nil || hello.Type != protocol.HELLO {
			t.Error("HELLO missing")
			return
		}
		challenge := protocol.Challenge{}
		rand.Read(challenge.DeploymentID[:])
		rand.Read(challenge.Nonce[:])
		if e = send(ctx, c, protocol.CHALLENGE, protocol.EncodeChallenge(challenge)); e != nil {
			return
		}
		f, e := receive(ctx, c)
		if e != nil || f.Type != protocol.AUTH {
			t.Error("AUTH missing")
			return
		}
		proof, e := protocol.ParseRegister(f.Payload)
		if e != nil || !ed25519.Verify(ed25519.PublicKey(proof.Tuple.RoutePublic[:]), protocol.RegisterTranscript(challenge, proof.Tuple), proof.Signature[:]) {
			t.Error("route proof invalid")
			return
		}
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		ticket := protocol.SignTicket(protocol.Ticket{DeploymentID: challenge.DeploymentID, Tuple: proof.Tuple, SessionID: "syt-k7m2p9x4qa", SigningKeyID: protocol.IdentityID("key", key.Public().(ed25519.PublicKey))}, key)
		accept, _ := protocol.EncodeAccept(protocol.Accept{Generation: 1, MaxStreams: 1, Ticket: protocol.EncodeTicket(ticket), SessionID: "syt-k7m2p9x4qa"})
		if e = send(ctx, c, protocol.ACCEPT, accept); e != nil {
			return
		}
		if e = sendHelperKeys(ctx, c, protocol.HelperKeys{Revision: 1, Keys: []protocol.HelperKey{}}); e != nil {
			return
		}
		peerReady <- c
		for {
			f, e := receive(ctx, c)
			if e != nil {
				return
			}
			if f.Type == protocol.STATUS {
				statusOnce.Do(func() { close(statusSeen) })
			}
		}
	}))
	client := server.Client()
	tr := client.Transport.(*http.Transport).Clone()
	socket := make(chan *stopWireGate, 1)
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, e := (&net.Dialer{}).DialContext(ctx, network, address)
		if e != nil {
			return nil, e
		}
		g := newStopWireGate(c)
		socket <- g
		return g, nil
	}
	client.Transport = tr
	d := config.Defaults()
	d.Server.PublicURL = server.URL
	reg, e := id.dial(context.Background(), d, [32]byte{}, client, clock, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	peer, wire := <-peerReady, <-socket
	stopAck(t, statusSeen, "actual post-auth STATUS received")
	t.Cleanup(func() {
		clock.armed.Store(false)
		select {
		case <-clock.release:
		default:
			close(clock.release)
		}
		select {
		case <-wire.faultRelease:
		default:
			close(wire.faultRelease)
		}
		select {
		case <-wire.readerRelease:
		default:
			close(wire.readerRelease)
		}
		reg.Close()
		peer.CloseNow()
		server.Close()
		if ds, _ := clock.Snapshot(); len(ds) != 0 {
			t.Error("registration timers retained")
		}
	})
	return reg, peer, wire
}
func registrationTerminal(t *testing.T, r *Registration) protocol.LocalDiagnostics {
	t.Helper()
	limit := time.After(3 * time.Second)
	for {
		d := r.LocalDiagnostics()
		if d.Closed {
			return d
		}
		select {
		case <-limit:
			t.Fatal("terminal publication missing")
		default:
			runtime.Gosched()
		}
	}
}
func registrationActiveWrite(t *testing.T, r *Registration, wire *stopWireGate, fault bool) {
	t.Helper()
	wire.mu.Lock()
	wire.writeGate = true
	wire.fault = fault
	wire.mu.Unlock()
	payload, _ := protocol.EncodeStatus(protocol.TargetStatus{Sequence: 2})
	if e := r.mux.SendReport(protocol.Frame{Type: protocol.STATUS, Payload: payload}); e != nil {
		t.Fatal(e)
	}
	stopAck(t, wire.entered, "actual TLS write entered")
	if r.Err() != nil {
		t.Fatal("fault before cancellation premise")
	}
}
func TestP02RegistrationStopCausalOrdering(t *testing.T) {
	for _, mode := range []string{"cancellation_first_active_io", "writer_transport_first_then_stop", "reader_transport_first_then_stop", "policy_published_before_stop", "protocol_published_before_stop"} {
		t.Run(mode, func(t *testing.T) {
			clock := newStopPublicationClock()
			r, peer, wire := stopCausalRegistration(t, clock)
			if mode == "cancellation_first_active_io" {
				registrationActiveWrite(t, r, wire, false)
				originalCancel := r.cancel
				var cancelCalled atomic.Bool
				r.cancel = func() { cancelCalled.Store(true); originalCancel() }
				clock.armed.Store(true)
				joined := make(chan struct{})
				go func() { r.Close(); close(joined) }()
				stopAck(t, clock.entered, "close publication entered")
				if cancelCalled.Load() {
					stopAck(t, wire.returned, "close-induced TLS write return")
					t.Error("registration cancelled active I/O before terminal publication")
				}
				close(clock.release)
				stopAck(t, wire.returned, "close-induced TLS write return")
				stopAck(t, joined, "registration workers joined")
				d := r.LocalDiagnostics()
				if d.FirstOrigin != protocol.OriginLocalClose || d.SelectedCause != protocol.CauseCancelled || !d.LocalCloseRequested {
					t.Fatal("cancel-first terminal", d)
				}
			} else {
				want, origin := protocol.CauseTransport, protocol.OriginReader
				switch mode {
				case "writer_transport_first_then_stop":
					wire.holdReader.Store(true)
					registrationActiveWrite(t, r, wire, true)
					close(wire.faultRelease)
					stopAck(t, wire.returned, "real writer socket fault return")
					registrationTerminal(t, r)
					origin = protocol.OriginWriter
					close(wire.readerRelease)
				case "reader_transport_first_then_stop":
					wire.holdReader.Store(true)
					peer.CloseNow()
					stopAck(t, wire.readReturned, "real reader socket return")
					close(wire.readerRelease)
				case "policy_published_before_stop":
					want = protocol.CausePolicy
					go peer.Close(websocket.StatusPolicyViolation, "")
				case "protocol_published_before_stop":
					want = protocol.CauseProtocol
					go peer.Close(websocket.StatusProtocolError, "")
				}
				stopAck(t, r.Done(), "registration terminal and workers joined")
				before := r.LocalDiagnostics()
				if before.SelectedCause != want || before.FirstOrigin != origin || before.LocalCloseRequested || before.ParentCancelled {
					t.Fatal("published-first terminal", before)
				}
				r.Close()
				if after := r.LocalDiagnostics(); after != before {
					t.Fatal("stop rewrote published fault", after)
				}
			}
		})
	}
}
