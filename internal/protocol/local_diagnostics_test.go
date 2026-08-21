package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/coder/websocket"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func diagnosticsWait(t *testing.T, m *Mux, predicate func(LocalDiagnostics) bool) LocalDiagnostics {
	t.Helper()
	limit := time.After(3 * time.Second)
	for {
		m.mu.Lock()
		ch := m.changed
		m.mu.Unlock()
		d := m.LocalDiagnostics()
		if predicate(d) {
			return d
		}
		select {
		case <-ch:
		case <-limit:
			t.Fatalf("diagnostic state missing: %+v", d)
		}
	}
}
func diagnosticsJoined(t *testing.T, m *Mux) {
	t.Helper()
	select {
	case <-m.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("mux workers did not join")
	}
}
func TestP02LocalDiagnosticsExactBytesHalfCloseAndConcurrentPull(t *testing.T) {
	a, b, pa, pb := muxPair(t)
	left, right := openPair(t, a, b)
	payload := bytes.Repeat([]byte("synthetic-payload-marker"), 4096)
	stopped := make(chan struct{})
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		for {
			select {
			case <-stopped:
				return
			default:
				d := a.LocalDiagnostics()
				if d.Streams > MaxStreams || d.ControlDepth > ControlQueue {
					t.Error("bounds")
				}
				_ = b.LocalDiagnostics()
			}
		}
	}()
	writer := make(chan error, 1)
	go func() {
		_, e := left.Write(payload)
		if e == nil {
			e = left.CloseWrite()
		}
		writer <- e
	}()
	if e := right.CloseWrite(); e != nil {
		t.Fatal(e)
	}
	got, e := io.ReadAll(right)
	if e != nil || !bytes.Equal(got, payload) {
		t.Fatal("exact bytes/FIN", len(got), e)
	}
	var one [1]byte
	if _, e = left.Read(one[:]); e != io.EOF {
		t.Fatal(e)
	}
	if e = <-writer; e != nil {
		t.Fatal(e)
	}
	close(stopped)
	<-joined
	da := a.LocalDiagnostics()
	db := b.LocalDiagnostics()
	if da.WrittenBytes != uint64(len(payload)) || db.ReceivedBytes != uint64(len(payload)) {
		t.Fatal("byte boundary", da, db)
	}
	a.Close()
	b.Close()
	stable := a.LocalDiagnostics()
	if stable.FirstOrigin != OriginLocalClose || stable.SelectedCause != CauseCancelled {
		t.Fatal(stable)
	}
	for range 20 {
		if a.LocalDiagnostics() != stable {
			t.Fatal("terminal drift")
		}
	}
	for _, p := range []*Pool{pa, pb} {
		if n, c := p.Usage(); n != 0 || c != 0 {
			t.Fatal("budget not released")
		}
	}
	if _, e = left.Write([]byte("must-not-replay")); !errors.Is(e, io.EOF) {
		t.Fatal("drained stream revived", e)
	}
	encoded, _ := json.Marshal(stable)
	if strings.Contains(string(encoded), "synthetic-payload-marker") {
		t.Fatal("payload retained")
	}
	var assertValue func(reflect.Type)
	assertValue = func(typ reflect.Type) {
		switch typ.Kind() {
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				assertValue(typ.Field(i).Type)
			}
		case reflect.Array:
			assertValue(typ.Elem())
		case reflect.Bool, reflect.Uint8, reflect.Uint32, reflect.Uint64, reflect.Int64:
		default:
			t.Fatal("non-value diagnostic", typ)
		}
	}
	assertValue(reflect.TypeOf(stable))
}
func TestP02LocalDiagnosticsPreRetireAndStrongerPeerCause(t *testing.T) {
	a, b, _, _ := muxPair(t)
	left, right := openPair(t, a, b)
	payload := bytes.Repeat([]byte("synthetic-secret"), Credit/16)
	if _, e := left.Write(payload); e != nil {
		t.Fatal(e)
	}
	diagnosticsWait(t, b, func(d LocalDiagnostics) bool { return d.InboundBuffered == uint64(len(payload)) })
	b.shutdownFrom(io.EOF, OriginWriter)
	diagnosticsJoined(t, b)
	before := b.LocalDiagnostics()
	if before.Streams != 1 || before.InboundBuffered != uint64(len(payload)) || before.FirstOrigin != OriginWriter || before.SelectedCause != CauseTransport {
		t.Fatal("pre-retire missing", before)
	}
	b.reconcileReader(websocket.CloseError{Code: websocket.StatusPolicyViolation, Reason: "synthetic-secret"})
	after := b.LocalDiagnostics()
	if after.SelectedCause != CausePolicy {
		t.Fatal(after)
	}
	after.SelectedCause = before.SelectedCause
	if after != before {
		t.Fatal("first snapshot rewritten")
	}
	right.mux.mu.Lock()
	retained := len(right.in) + len(right.out)
	right.mux.mu.Unlock()
	if retained != 0 {
		t.Fatal("retired buffers retained")
	}
	if _, e := right.Read(make([]byte, 1)); !errors.Is(e, ErrUnknown) {
		t.Fatal("lost stream result", e)
	}
}
func TestP02LocalDiagnosticsControlsBoundsAndKnownAges(t *testing.T) {
	clock := clocktest.New()
	m := stateMux(true)
	m.opt.Clock = clock
	s, e := m.allocate(1)
	if e != nil {
		t.Fatal(e)
	}
	s.ready = true
	s.wireReady = true
	m.pending--
	defer m.retire(s, ErrUnknown)
	s.sendCredit = Credit - 4
	if !m.handle(Frame{Type: WINDOW, Stream: 1, Payload: binary.BigEndian.AppendUint32(nil, 4)}) {
		t.Fatal("valid WINDOW")
	}
	if m.handle(Frame{Type: WINDOW, Stream: 1, Payload: binary.BigEndian.AppendUint32(nil, 1)}) {
		t.Fatal("overflow WINDOW accepted")
	}
	m.ping = []byte("nonce123")
	m.pingAt = clock.Now()
	if m.handle(Frame{Type: PONG, Payload: []byte("wrong123")}) {
		t.Fatal("mismatched PONG")
	}
	for range ControlQueue {
		if !m.queue(Frame{Type: PONG, Payload: []byte("nonce123")}) {
			t.Fatal("queue admission")
		}
	}
	if m.queue(Frame{Type: PONG, Payload: []byte("nonce123")}) {
		t.Fatal("queue bound")
	}
	clock.Advance(time.Second)
	d := m.LocalDiagnostics()
	if d.ControlDepth != ControlQueue || d.Controls[2].Queued != ControlQueue || d.Controls[2].Written != 0 || d.Controls[0].Received != 1 || !d.PingAge.Available || d.PingAge.Duration != time.Second || d.Controls[2].QueuedAge.Duration != time.Second || d.Controls[2].WrittenAge.Available {
		t.Fatal("milestones", d)
	}
	if !m.handle(Frame{Type: PONG, Payload: []byte("nonce123")}) {
		t.Fatal("matching PONG")
	}
	d = m.LocalDiagnostics()
	if d.PingOutstanding || d.PingAge.Available || d.Controls[2].Received != 1 {
		t.Fatal(d)
	}
	if saturatingAdd(^uint64(0), 1) != ^uint64(0) {
		t.Fatal("counter overflow")
	}
}

// A real websocket pair with caller-owned worker start permits deterministic
// writer failure and fake-clock expiry without racing a second local reader.
func diagnosticsDormantPair(t *testing.T, ctx context.Context, clock lifecycle.Clock) (*Mux, *Mux) {
	t.Helper()
	remote := make(chan *Mux, 1)
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		m, e := NewMux(ctx, c, MuxOptions{Initiator: true, MaxStreams: 1, Heartbeat: time.Second, Failure: 3 * time.Second, Pool: NewPool(4 << 20), Clock: clock})
		if e != nil {
			t.Error(e)
			return
		}
		remote <- m
		<-release
	}))
	c, _, e := websocket.Dial(ctx, "wss"+server.URL[5:], &websocket.DialOptions{HTTPClient: server.Client()})
	if e != nil {
		t.Fatal(e)
	}
	m, e := NewMux(ctx, c, MuxOptions{MaxStreams: 1, Heartbeat: time.Second, Failure: 3 * time.Second, Pool: NewPool(4 << 20), Clock: clock})
	if e != nil {
		t.Fatal(e)
	}
	peer := <-remote
	t.Cleanup(func() {
		go m.Run()
		go peer.Run()
		m.Close()
		peer.Close()
		close(release)
		server.Close()
		for _, p := range []*Pool{m.opt.Pool, peer.opt.Pool} {
			if n, c := p.Usage(); n != 0 || c != 0 {
				t.Error("budget leak")
			}
		}
	})
	return m, peer
}
func TestP02LocalDiagnosticsWriterFailureAndCloseRaces(t *testing.T) {
	m, peer := diagnosticsDormantPair(t, context.Background(), lifecycle.RealClock{})
	_ = m.c.CloseNow()
	m.mu.Lock()
	m.queue(Frame{Type: PING, Payload: []byte("nonce123")})
	m.mu.Unlock()
	e := m.writer()
	m.shutdownFrom(e, OriginWriter)
	d := m.LocalDiagnostics()
	if d.FirstOrigin != OriginWriter || d.Controls[1].Queued != 1 || d.Controls[1].Written != 0 || d.SelectedCause != CauseTransport {
		t.Fatal("writer failure observation", d)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { m.shutdownFrom(context.Canceled, OriginHeartbeat); _ = peer.LocalDiagnostics() })
	}
	wg.Wait()
	if m.LocalDiagnostics() != d {
		t.Fatal("close race mutated terminal")
	}
}
func TestP02LocalDiagnosticsHeartbeatExpiryAndTimerJoin(t *testing.T) {
	clock := clocktest.New()
	m, _ := diagnosticsDormantPair(t, context.Background(), clock)
	result := make(chan error, 1)
	go func() { result <- m.heartbeat() }()
	wait := func(want time.Duration) {
		t.Helper()
		limit := time.After(time.Second)
		for {
			ds, ch := clock.Snapshot()
			for _, d := range ds {
				if d == want {
					return
				}
			}
			select {
			case <-ch:
			case <-limit:
				t.Fatal("missing timer")
			}
		}
	}
	wait(time.Second)
	clock.Advance(time.Second)
	wait(3 * time.Second)
	clock.Advance(3 * time.Second)
	m.shutdownFrom(<-result, OriginHeartbeat)
	d := m.LocalDiagnostics()
	if d.FirstOrigin != OriginHeartbeat || d.SelectedCause != CauseTransport || !d.PingOutstanding || d.PingAge.Duration != 3*time.Second {
		t.Fatal(d)
	}
	if ds, _ := clock.Snapshot(); len(ds) != 0 {
		t.Fatal("timer leak")
	}
	clock.Advance(time.Hour)
	if m.LocalDiagnostics() != d {
		t.Fatal("terminal age drift")
	}
}
func TestP02LocalDiagnosticsParentAndLocalCancellation(t *testing.T) {
	for _, local := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		m, _ := diagnosticsDormantPair(t, ctx, lifecycle.RealClock{})
		if local {
			m.mu.Lock()
			m.localClose = true
			m.mu.Unlock()
		} else {
			cancel()
		}
		origin := OriginParent
		if local {
			origin = OriginLocalClose
		}
		m.shutdownFrom(context.Canceled, origin)
		cancel()
		d := m.LocalDiagnostics()
		want := OriginParent
		if local {
			want = OriginLocalClose
		}
		if d.FirstOrigin != want || d.SelectedCause != CauseCancelled {
			t.Fatal(d)
		}
		m.reconcileReader(websocket.CloseError{Code: 1008})
		if m.LocalDiagnostics() != d {
			t.Fatal("caller cancellation refined")
		}
	}
}

func TestP02LocalDiagnosticsRealMalformedWindowReader(t *testing.T) {
	a, b, _, _ := muxPair(t)
	left, _ := openPair(t, a, b)
	wire, e := Encode(Frame{Type: WINDOW, Stream: left.id, Payload: binary.BigEndian.AppendUint32(nil, 1)})
	if e != nil {
		t.Fatal(e)
	}
	if e = b.c.Write(context.Background(), websocket.MessageBinary, wire); e != nil {
		t.Fatal(e)
	}
	diagnosticsJoined(t, a)
	d := a.LocalDiagnostics()
	if d.FirstOrigin != OriginReader && d.FirstOrigin != OriginWriter {
		t.Fatal("unknown actual shutdown actor", d)
	}
	if d.SelectedCause != CauseProtocol || d.Streams != 1 || d.SendCredit != Credit {
		t.Fatal("malformed WINDOW changed credit", d)
	}
}
func TestP02LocalDiagnosticsSaturatedRealCreditAndCancelledOpen(t *testing.T) {
	a, b, _, _ := muxPair(t)
	left, _ := openPair(t, a, b)
	data := bytes.Repeat([]byte{71}, Credit)
	if n, e := left.Write(data); e != nil || n != Credit {
		t.Fatal(n, e)
	}
	d := diagnosticsWait(t, b, func(d LocalDiagnostics) bool { return d.InboundBuffered == Credit })
	if d.ReceiveCredit != 0 || a.LocalDiagnostics().SendCredit != 0 {
		t.Fatal("credit saturation", d)
	}
	b.shutdownFrom(io.EOF, OriginReader)
	diagnosticsJoined(t, b)
	d = b.LocalDiagnostics()
	if d.InboundBuffered != Credit || d.ReceiveCredit != 0 {
		t.Fatal("saturated pre-retire missing", d)
	}
	m := stateMux(true)
	s, e := m.allocate(1)
	if e != nil {
		t.Fatal(e)
	}
	m.high = 1
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	pending := m.LocalDiagnostics()
	if pending.Streams != 0 || pending.Pending != 0 || pending.CancelledOpen != 1 {
		t.Fatal("cancelled OPEN aggregate", pending)
	}
	if !m.handle(Frame{Type: OPENOK, Stream: 1}) || m.LocalDiagnostics().CancelledOpen != 0 {
		t.Fatal("late ACK failed retirement")
	}
	if m.handle(Frame{Type: OPENOK, Stream: 1}) {
		t.Fatal("duplicate ACK revived stream")
	}
}

func TestP02LocalDiagnosticsReaderCauseRacingCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	m, _ := diagnosticsDormantPair(t, ctx, lifecycle.RealClock{})
	cancel()
	m.mu.Lock()
	m.localClose = true
	m.mu.Unlock()
	m.shutdownFrom(ErrProtocol, OriginReader)
	d := m.LocalDiagnostics()
	if d.FirstOrigin != OriginReader || d.SelectedCause != CauseProtocol || !d.ParentCancelled || !d.LocalCloseRequested {
		t.Fatal("intent overwrote actual first caller", d)
	}
	m.shutdownFrom(context.Canceled, OriginLocalClose)
	if m.LocalDiagnostics() != d {
		t.Fatal("later caller changed origin")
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
func stopCausalMux(t *testing.T, ctx context.Context, clock *stopPublicationClock) (*Mux, *websocket.Conn, *stopWireGate) {
	t.Helper()
	peerReady := make(chan *websocket.Conn, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		peerReady <- c
		for {
			if _, _, e = c.Read(context.Background()); e != nil {
				return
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
	c, _, e := websocket.Dial(context.Background(), "wss"+server.URL[5:], &websocket.DialOptions{HTTPClient: client})
	if e != nil {
		t.Fatal(e)
	}
	m, e := NewMux(ctx, c, MuxOptions{MaxStreams: 1, Heartbeat: time.Minute, Failure: 2 * time.Minute, Pool: NewPool(4 << 20), Clock: clock})
	if e != nil {
		t.Fatal(e)
	}
	peer, wire := <-peerReady, <-socket
	go m.Run()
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
		m.Close()
		peer.CloseNow()
		server.Close()
		if n, c := m.opt.Pool.Usage(); n != 0 || c != 0 {
			t.Error("mux reservation retained")
		}
		if ds, _ := clock.Snapshot(); len(ds) != 0 {
			t.Error("mux timers retained")
		}
	})
	return m, peer, wire
}
func stopActiveWrite(t *testing.T, m *Mux, wire *stopWireGate, fault bool) {
	t.Helper()
	wire.mu.Lock()
	wire.writeGate = true
	wire.fault = fault
	wire.mu.Unlock()
	m.mu.Lock()
	ok := m.queue(Frame{Type: PING, Payload: []byte("nonce123")})
	m.mu.Unlock()
	if !ok {
		t.Fatal("control rejected")
	}
	stopAck(t, wire.entered, "actual TLS write entered")
	if m.Err() != nil {
		t.Fatal("fault before cancellation premise")
	}
}
func TestP02MuxStopCausalOrdering(t *testing.T) {
	for _, mode := range []string{"cancellation_first_active_io", "writer_transport_first_then_stop", "reader_transport_first_then_stop", "policy_published_before_stop", "protocol_published_before_stop"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			clock := newStopPublicationClock()
			m, peer, wire := stopCausalMux(t, ctx, clock)
			if mode == "cancellation_first_active_io" {
				stopActiveWrite(t, m, wire, false)
				clock.armed.Store(true)
				cancel()
				stopAck(t, clock.entered, "cancellation publication entered")
				// Cancellation is synchronous. Before publication, owned I/O must remain
				// live; otherwise socket returns can become the first shutdown caller.
				if m.ctx.Err() != nil {
					stopAck(t, wire.returned, "cancel-induced TLS write return")
					t.Error("owned I/O cancelled before terminal publication")
				}
				close(clock.release)
				stopAck(t, wire.returned, "cancel-induced TLS write return")
				diagnosticsJoined(t, m)
				d := m.LocalDiagnostics()
				if d.FirstOrigin != OriginParent || d.SelectedCause != CauseCancelled || !d.ParentCancelled {
					t.Fatal("cancel-first terminal", d)
				}
			} else {
				want := CauseTransport
				origin := OriginReader
				switch mode {
				case "writer_transport_first_then_stop":
					wire.holdReader.Store(true)
					stopActiveWrite(t, m, wire, true)
					close(wire.faultRelease)
					stopAck(t, wire.returned, "real writer socket fault return")
					diagnosticsWait(t, m, func(d LocalDiagnostics) bool { return d.Closed })
					origin = OriginWriter
					close(wire.readerRelease)
				case "reader_transport_first_then_stop":
					wire.holdReader.Store(true)
					peer.CloseNow()
					stopAck(t, wire.readReturned, "real reader socket return")
					close(wire.readerRelease)
				case "policy_published_before_stop":
					want = CausePolicy
					go peer.Close(websocket.StatusPolicyViolation, "")
				case "protocol_published_before_stop":
					want = CauseProtocol
					go peer.Close(websocket.StatusProtocolError, "")
				}
				diagnosticsJoined(t, m)
				before := m.LocalDiagnostics()
				if before.SelectedCause != want || before.FirstOrigin != origin || before.ParentCancelled || before.LocalCloseRequested {
					t.Fatal("published-first terminal", before)
				}
				cancel()
				m.Close()
				if after := m.LocalDiagnostics(); after != before {
					t.Fatal("stop rewrote published fault", after)
				}
			}
		})
	}
}
