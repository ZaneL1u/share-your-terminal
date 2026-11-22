package integration

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

func waitTarget(t *testing.T, target *session.Target, pred func(session.Status) bool) session.Status {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		s, ch := target.Snapshot()
		if pred(s) {
			return s
		}
		select {
		case <-ch:
		case <-timeout:
			t.Fatalf("target state timeout: %s generation=%d count=%d paused=%t error=%v", s.State, s.Generation, s.AuthenticatedConnections, s.Paused, s.Err)
		}
	}
}
func waitClock(t *testing.T, c *clocktest.Clock, pred func(time.Duration) bool) {
	t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		ds, ch := c.Snapshot()
		for _, d := range ds {
			if pred(d) {
				return
			}
		}
		select {
		case <-ch:
		case <-timeout:
			t.Fatal("clock timer not armed", ds)
		}
	}
}
func liveTarget(t *testing.T, d config.Document, client *http.Client, clock *clocktest.Clock, invite [32]byte) *session.Target {
	t.Helper()
	target, e := session.NewTarget(context.Background(), d, client, clock)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(target.Stop)
	if e = target.Authorize(true, nil); e != nil {
		t.Fatal(e)
	}
	if e = target.Start(invite); e != nil {
		t.Fatal(e)
	}
	return target
}

// recoveryBridge is test-only fault injection at the WSS DATA boundary. It holds
// bounded synthetic ciphertext, never decodes inner SSH or adds a product hook.
type recoveryBridge struct {
	mu                       sync.Mutex
	url                      string
	client                   *http.Client
	server                   *httptest.Server
	connections              int
	closedEpochs             map[int]chan struct{}
	arm                      bool
	captured                 []byte
	capturedEpoch            int
	repeated                 bool
	matchTail                []byte
	observedEpoch            int
	request                  chan struct{}
	disconnect               chan struct{}
	dropAccept               bool
	dropped                  chan struct{}
	ctx                      context.Context
	cancel                   context.CancelFunc
	wg                       sync.WaitGroup
	dataIn, dataOut          [8]uint64
	holdEpoch                int
	holdEntered, holdRelease chan struct{}
}

func newRecoveryBridge(t *testing.T, f *fixture) *recoveryBridge {
	ctx, cancel := context.WithCancel(context.Background())
	p := &recoveryBridge{closedEpochs: map[int]chan struct{}{}, url: f.server.URL, client: f.server.Client(), request: make(chan struct{}), disconnect: make(chan struct{}), dropped: make(chan struct{}), ctx: ctx, cancel: cancel}
	p.server = httptest.NewTLSServer(http.HandlerFunc(p.serve))
	t.Cleanup(func() { cancel(); p.server.Close(); p.wg.Wait() })
	return p
}
func (p *recoveryBridge) serve(w http.ResponseWriter, r *http.Request) {
	p.wg.Add(1)
	defer p.wg.Done()
	down, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol.Subprotocol}})
	if e != nil {
		return
	}
	p.mu.Lock()
	url, client := p.url, p.client
	p.connections++
	epoch := p.connections
	closed := make(chan struct{})
	p.closedEpochs[epoch] = closed
	defer func() { down.CloseNow(); close(closed) }()
	hold := epoch == p.holdEpoch
	entered, release := p.holdEntered, p.holdRelease
	p.mu.Unlock()
	if hold {
		close(entered)
		select {
		case <-release:
		case <-p.ctx.Done():
			return
		}
	}
	up, _, e := websocket.Dial(p.ctx, "wss"+url[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{protocol.Subprotocol}})
	if e != nil {
		return
	}
	defer up.CloseNow()
	ctx, cancel := context.WithCancel(p.ctx)
	defer cancel()
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		defer cancel()
		for {
			kind, raw, e := down.Read(ctx)
			if e != nil {
				return
			}
			if frame, e := protocol.Decode(raw); e == nil && frame.Type == protocol.DATA {
				p.mu.Lock()
				if epoch < len(p.dataOut) {
					p.dataOut[epoch] += uint64(len(frame.Payload))
				}
				p.mu.Unlock()
			}
			if e = up.Write(ctx, kind, raw); e != nil {
				return
			}
		}
	}()
	for {
		kind, raw, e := up.Read(ctx)
		if e != nil {
			if code := websocket.CloseStatus(e); code > 0 {
				_ = down.Close(code, "")
			}
			break
		}
		frame, _ := protocol.Decode(raw)
		p.mu.Lock()
		capture := p.arm && frame.Type == protocol.DATA
		if capture {
			p.arm = false
			p.captured = append([]byte(nil), frame.Payload...)
			p.capturedEpoch = epoch
			close(p.request)
		}
		// Relay->target carries controller request ciphertext. Retain only a
		// pattern-length suffix so replay checks include re-chunked boundaries.
		if frame.Type == protocol.DATA && epoch != p.capturedEpoch && len(p.captured) > 0 {
			if p.observedEpoch != epoch {
				p.matchTail = nil
				p.observedEpoch = epoch
			}
			combined := append(p.matchTail, frame.Payload...)
			if bytes.Contains(combined, p.captured) {
				p.repeated = true
			}
			keep := len(p.captured) - 1
			if keep > len(combined) {
				keep = len(combined)
			}
			p.matchTail = append([]byte(nil), combined[len(combined)-keep:]...)
		}
		drop := p.dropAccept && frame.Type == protocol.ACCEPT
		if drop {
			p.dropAccept = false
			close(p.dropped)
		}
		p.mu.Unlock()
		if capture {
			select {
			case <-p.disconnect:
			case <-ctx.Done():
			}
			break
		}
		if drop {
			break
		}

		if frame.Type == protocol.DATA {
			p.mu.Lock()
			if epoch < len(p.dataIn) {
				p.dataIn[epoch] += uint64(len(frame.Payload))
			}
			p.mu.Unlock()
		}
		if e = down.Write(ctx, kind, raw); e != nil {
			break
		}
	}
	cancel()
	down.CloseNow()
	up.CloseNow()
	<-joined
}
func TestP02RecoveryDisruption(t *testing.T) {
	t.Run("signed_connections_and_unknown_request_no_replay", func(t *testing.T) {
		f := newFixture(t)
		f.document.Limits.MaxLoginAttemptsPerMinutePerSource = 1000
		f.restart()
		proxy := newRecoveryBridge(t, f)
		clock := clocktest.New()
		d := config.Defaults()
		d.Server.PublicURL = proxy.server.URL
		target := liveTarget(t, d, proxy.server.Client(), clock, f.invite())
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Waiting })
		id, _ := target.Identity()
		before, _ := id.Tuple()
		b := f.route(t, id)
		gs := f.helper.Signer
		ls := f.helper.Signer
		g, e := gatewayClient(t, f, b, gs)
		if e != nil {
			t.Fatal(e)
		}
		defer g.Close()
		// Raw OPEN, wrong key and unsigned public-key probes never become connected.
		raw, e := g.Dial("tcp", net.JoinHostPort(b.SessionID, "22"))
		if e != nil {
			t.Fatal(e)
		}
		buf := make([]byte, 64)
		if _, e = raw.Read(buf); e != nil {
			t.Fatal(e)
		}
		if s, _ := target.Snapshot(); s.State != session.Waiting || s.AuthenticatedConnections != 0 {
			t.Fatal("raw OPEN counted", s)
		}
		raw.Close()
		if bad, e := innerClient(t, g, b, p02UnregisteredSigner(t)); e == nil {
			bad.Close()
			t.Fatal("wrong key accepted")
		}
		probe := &probeSigner{Signer: ls}
		if bad, e := innerClient(t, g, b, probe); e == nil {
			bad.Close()
			t.Fatal("unsigned probe accepted")
		}
		if !probe.requested {
			t.Fatal("did not exercise unsigned probe")
		}
		if s, _ := target.Snapshot(); s.State != session.Waiting || s.AuthenticatedConnections != 0 {
			t.Fatal("failed authentication counted", s)
		}
		inner, e := innerClient(t, g, b, ls)
		if e != nil {
			t.Fatal(e)
		}
		defer inner.Close()
		second, e := innerClient(t, g, b, ls)
		if e != nil {
			t.Fatal(e)
		}
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Connected && s.AuthenticatedConnections == 2 })
		second.Close()
		waitTarget(t, target, func(s session.Status) bool { return s.AuthenticatedConnections == 1 })
		proxy.mu.Lock()
		proxy.arm = true
		proxy.mu.Unlock()
		request := make(chan error, 1)
		go func() {
			_, _, e := inner.SendRequest("synthetic-no-replay", true, []byte("synthetic request payload"))
			request <- e
		}()
		select {
		case <-proxy.request:
		case <-time.After(3 * time.Second):
			t.Fatal("request did not cross DATA boundary")
		}
		close(proxy.disconnect)
		select {
		case e := <-request:
			if e == nil {
				t.Fatal("interrupted request reported success")
			}
		case <-time.After(time.Second):
			t.Fatal("old SSH did not fail")
		}
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Reconnecting && s.Losses == 1 })
		waitClock(t, clock, func(d time.Duration) bool { return d < 250*time.Millisecond })
		clock.Advance(250 * time.Millisecond)
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Waiting && s.Generation == 2 })
		fresh, e := gatewayClient(t, f, b, gs)
		if e != nil {
			t.Fatal(e)
		}
		defer fresh.Close()
		authenticated, e := innerClient(t, fresh, b, ls)
		if e != nil {
			t.Fatal("fresh authentication", e)
		}
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Connected && s.AuthenticatedConnections == 1 })
		if ok, _, e := authenticated.SendRequest("synthetic-fresh-only", true, nil); e != nil || ok {
			t.Fatal("fresh unsupported request", e)
		}
		proxy.mu.Lock()
		repeated, n := proxy.repeated, len(proxy.captured)
		proxy.mu.Unlock()
		if repeated || n == 0 {
			t.Fatal("unknown bytes replayed or uncaptured")
		}
		authenticated.Close()
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Waiting && s.AuthenticatedConnections == 0 })
		after, _ := id.Tuple()
		if before != after {
			t.Fatal("keys rotated")
		}
		target.Stop()
		if id.Check() == nil {
			t.Fatal("stop retained admission")
		}
		if ds, _ := clock.Snapshot(); len(ds) != 0 {
			t.Fatal("target timers leaked", ds)
		}
	})
	t.Run("one_sided_blackhole_busy_then_failure_release", func(t *testing.T) {
		f := newFixture(t)
		relayClock := clocktest.New()
		f.clock = relayClock
		f.restart()
		targetClock := clocktest.New()
		d := config.Defaults()
		d.Server.PublicURL = f.server.URL
		owner, e := session.NewTarget(context.Background(), d, f.server.Client(), targetClock)
		if e != nil {
			t.Fatal(e)
		}
		defer owner.Stop()
		if e = owner.Authorize(true, nil); e != nil {
			t.Fatal(e)
		}
		id, _ := owner.Identity()
		invite := f.invite()
		raw, ch := f.connect(protocol.Register)
		defer raw.CloseNow()
		proof, _ := id.RegisterProof(ch, invite)
		sendFrame(t, raw, protocol.AUTH, protocol.EncodeRegister(proof))
		frame, e := readFrame(raw)
		if e != nil {
			t.Fatal(e)
		}
		ack, _ := protocol.ParseAccept(frame.Payload)
		if id.Accept(ch, ack) != nil {
			t.Fatal("accept")
		}
		// The old peer reads relay traffic but blackholes all target-to-relay PONGs.
		drained := make(chan struct{})
		go func() {
			defer close(drained)
			for {
				if _, _, e := raw.Read(context.Background()); e != nil {
					return
				}
			}
		}()
		if e = owner.Start(invite); e != nil {
			t.Fatal(e)
		}
		state := waitTarget(t, owner, func(s session.Status) bool { return s.State == session.Reconnecting && s.Err != nil })
		if state.Paused || !pe.CanRetry(state.Err, pe.TransientTransport) {
			t.Fatal("authenticated busy not retried", state.Err)
		}
		_, _, online, _ := f.service.Authority().Counts()
		if online != 1 {
			t.Fatal("old owner displaced")
		}
		waitClock(t, relayClock, func(d time.Duration) bool { return d == 20*time.Second })
		relayClock.Advance(20 * time.Second)
		waitClock(t, relayClock, func(d time.Duration) bool { return d == 90*time.Second })
		relayClock.Advance(90 * time.Second)
		waitOffline(t, f.service.Authority())
		<-drained
		waitClock(t, targetClock, func(d time.Duration) bool { return d < 250*time.Millisecond })
		targetClock.Advance(250 * time.Millisecond)
		waitTarget(t, owner, func(s session.Status) bool { return s.State == session.Waiting })
		b := f.route(t, id)
		gs := f.helper.Signer
		ls := f.helper.Signer
		gateway, e := gatewayClient(t, f, b, gs)
		if e != nil {
			t.Fatal(e)
		}
		defer gateway.Close()
		inner, e := innerClient(t, gateway, b, ls)
		if e != nil {
			t.Fatal(e)
		}
		inner.Close()
		owner.Stop()
		if ds, _ := targetClock.Snapshot(); len(ds) != 0 {
			t.Fatal("timer leak")
		}
	})
	t.Run("lost_accept_and_restart_explicit_invitation", func(t *testing.T) {
		f := newFixture(t)
		proxy := newRecoveryBridge(t, f)
		proxy.dropAccept = true
		clock := clocktest.New()
		d := config.Defaults()
		d.Server.PublicURL = proxy.server.URL
		target := liveTarget(t, d, proxy.server.Client(), clock, f.invite())
		<-proxy.dropped
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Reconnecting && s.Err != nil })
		id, _ := target.Identity()
		tuple, _ := id.Tuple()
		if id.HasTicket() {
			t.Fatal("dropped ACCEPT stored")
		}
		f.restart()
		proxy.mu.Lock()
		proxy.url = f.server.URL
		proxy.client = f.server.Client()
		proxy.mu.Unlock()
		waitClock(t, clock, func(d time.Duration) bool { return d < 250*time.Millisecond })
		clock.Advance(250 * time.Millisecond)
		state := waitTarget(t, target, func(s session.Status) bool { return s.Paused })
		if !errors.Is(state.Err, session.ErrRegistrationIncomplete) || target.Resume() == nil {
			t.Fatal("missing replacement invitation action", state.Err)
		}
		if e := target.NewInvitation(f.invite()); e != nil {
			t.Fatal(e)
		}
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Waiting })
		if after, _ := id.Tuple(); tuple != after {
			t.Fatal("new invitation changed identity")
		}
		// Real relay restart with an already-held ticket retains gateway authorization.
		f.restart()
		proxy.mu.Lock()
		proxy.url = f.server.URL
		proxy.client = f.server.Client()
		proxy.mu.Unlock()
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Reconnecting && s.Losses == 1 })
		waitClock(t, clock, func(d time.Duration) bool { return d < 250*time.Millisecond })
		clock.Advance(250 * time.Millisecond)
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Waiting })
		b := f.route(t, id)
		gs := f.helper.Signer
		ls := f.helper.Signer
		g, e := gatewayClient(t, f, b, gs)
		if e != nil {
			t.Fatal(e)
		}
		defer g.Close()
		inner, e := innerClient(t, g, b, ls)
		if e != nil {
			t.Fatal(e)
		}
		inner.Close()
		target.Stop()
	})
}

func TestP02RecoveryPermanentAndStop(t *testing.T) {
	for _, mode := range []string{"policy", "malformed", "registering_stop", "backoff_stop"} {
		t.Run(mode, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			var count int
			var mu sync.Mutex
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol.Subprotocol}})
				if e != nil {
					return
				}
				defer c.CloseNow()
				mu.Lock()
				count++
				first := count == 1
				mu.Unlock()
				if _, e := readFrame(c); e != nil {
					return
				}
				if mode == "backoff_stop" {
					if first {
						close(entered)
					}
					return
				}
				sendFrame(t, c, protocol.CHALLENGE, protocol.EncodeChallenge(protocol.Challenge{}))
				if _, e := readFrame(c); e != nil {
					return
				}
				if first {
					close(entered)
				}
				switch mode {
				case "policy":
					_ = c.Close(websocket.StatusPolicyViolation, "synthetic-secret")
				case "malformed":
					_ = c.Write(context.Background(), websocket.MessageBinary, []byte("synthetic malformed secret"))
				case "registering_stop":
					<-release
				}
			}))
			defer server.Close()
			defer close(release)
			clock := clocktest.New()
			d := config.Defaults()
			d.Server.PublicURL = server.URL
			owner := liveTarget(t, d, server.Client(), clock, [32]byte{})
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("did not enter handshake")
			}
			if mode == "policy" || mode == "malformed" {
				state := waitTarget(t, owner, func(s session.Status) bool { return s.Paused })
				if pe.CanRetry(state.Err, pe.IdempotentFetch) {
					t.Fatal("permanent failure retryable")
				}
				clock.Advance(365 * 24 * time.Hour)
				mu.Lock()
				attempts := count
				mu.Unlock()
				if attempts != 1 {
					t.Fatal("permanent failure retried")
				}
			} else if mode == "backoff_stop" {
				waitClock(t, clock, func(d time.Duration) bool { return d < 250*time.Millisecond })
			}
			stopped := make(chan struct{})
			go func() { owner.Stop(); close(stopped) }()
			select {
			case <-stopped:
			case <-time.After(time.Second):
				t.Fatal("stop failed bounded join")
			}
			if s, _ := owner.Snapshot(); s.State != session.Stopped {
				t.Fatal(s)
			}
			if ds, _ := clock.Snapshot(); len(ds) != 0 {
				t.Fatal("timers retained", ds)
			}
		})
	}
}

func TestP02RecoveryReclaimsDisconnectedCapacity(t *testing.T) {
	f := newFixture(t)
	f.document.Limits.MaxSessions = 1
	f.restart()
	old, _ := target(t)
	reg, e := old.Dial(context.Background(), f.server.URL, f.invite(), f.server.Client())
	if e != nil {
		t.Fatal(e)
	}
	reg.Close()
	waitOffline(t, f.service.Authority())
	for range 5 {
		// Invalid proof cannot evict even the disconnected retained ACK record.
		bad, ch := f.connect(protocol.Register)
		other, _ := target(t)
		proof, _ := other.RegisterProof(ch, f.invite())
		proof.Signature[0] ^= 1
		sendFrame(t, bad, protocol.AUTH, protocol.EncodeRegister(proof))
		if _, e = readFrame(bad); websocket.CloseStatus(e) != 1008 {
			t.Fatal("bad proof close", e)
		}
		bad.CloseNow()
		_, routes, _, _ := f.service.Authority().Counts()
		if routes != 1 {
			t.Fatal("unauthenticated eviction")
		}
		id, _ := target(t)
		reg, e = id.Dial(context.Background(), f.server.URL, f.invite(), f.server.Client())
		if e != nil {
			t.Fatal("lifetime quota exhausted", e)
		}
		reg.Close()
		waitOffline(t, f.service.Authority())
	}
	reg, e = old.Dial(context.Background(), f.server.URL, [32]byte{}, f.server.Client())
	if e != nil {
		t.Fatal("reclaimed signed ticket invalidated", e)
	}
	defer reg.Close()
	// Valid but unrelated admission cannot evict the now-live old owner.
	next, _ := target(t)
	if rejected, e := next.Dial(context.Background(), f.server.URL, f.invite(), f.server.Client()); e == nil {
		rejected.Close()
		t.Fatal("live owner evicted")
	}
	_, routes, online, _ := f.service.Authority().Counts()
	if routes != 1 || online != 1 {
		t.Fatal("owner count changed")
	}
}

func TestP02RecoveryEffectiveClockOverrides(t *testing.T) {
	f := newFixture(t)
	clock := clocktest.New()
	d := config.Defaults()
	d.Server.PublicURL = f.server.URL
	d.Session.HeartbeatInterval = config.Duration(3 * time.Second)
	d.Session.TransportFailureTimeout = config.Duration(7 * time.Second)
	d.Session.UnauthenticatedHandshakeTimeout = config.Duration(2 * time.Second)
	d.Limits.MaxPendingHandshakes = 2
	owner := liveTarget(t, d, f.server.Client(), clock, f.invite())
	waitTarget(t, owner, func(s session.Status) bool { return s.State == session.Waiting })
	waitClock(t, clock, func(d time.Duration) bool { return d == 3*time.Second })
	id, _ := owner.Identity()
	b := f.route(t, id)
	gs := f.helper.Signer
	g, e := gatewayClient(t, f, b, gs)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	raw, e := g.Dial("tcp", net.JoinHostPort(b.SessionID, "22"))
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	if _, e = raw.Read(make([]byte, 128)); e != nil {
		t.Fatal(e)
	}
	waitClock(t, clock, func(d time.Duration) bool { return d == 2*time.Second })
	clock.Advance(2 * time.Second)
	ended := make(chan error, 1)
	go func() { _, e := raw.Read(make([]byte, 1)); ended <- e }()
	select {
	case e := <-ended:
		if e == nil {
			t.Fatal("handshake deadline ignored")
		}
	case <-time.After(time.Second):
		t.Fatal("injected handshake clock ignored")
	}
	if s, _ := owner.Snapshot(); s.State != session.Waiting || id.Check() != nil {
		t.Fatal("network bound revoked consent")
	}
	clock.Advance(time.Second)
	waitClock(t, clock, func(d time.Duration) bool { return d == 7*time.Second })
	owner.Stop()
	if ds, _ := clock.Snapshot(); len(ds) != 0 {
		t.Fatal("override timers leaked", ds)
	}
}

// awaitClosed proves that the existing bridge closed both real WSS endpoints
// and joined its forwarding reader, rather than only replacing the future URL.
func (p *recoveryBridge) awaitClosed(t *testing.T, epoch int) {
	t.Helper()
	p.mu.Lock()
	done := p.closedEpochs[epoch]
	p.mu.Unlock()
	if done == nil {
		t.Fatal("missing live recovery transport epoch")
	}
	p03Await(t, done, time.Second, "existing recovery bridge did not close/join")
}

// activeEpoch captures the actual live bridge registration used by the target.
// Fault tests join that same epoch even if timer delivery races transport loss.
func (p *recoveryBridge) activeEpoch(t *testing.T) int {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	epoch := p.connections
	done := p.closedEpochs[epoch]
	if done == nil {
		t.Fatal("missing active recovery epoch")
	}
	select {
	case <-done:
		t.Fatal("recovery epoch already closed")
	default:
	}
	return epoch
}

// waitDiagnostics yields until an observed value meets a predicate. The timeout
// is a failure bound, never a scheduling sleep or evidence of progress.
func waitDiagnostics(t *testing.T, target *session.Target, pred func(session.TargetLocalDiagnostics) bool) session.TargetLocalDiagnostics {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		d := target.LocalDiagnostics()
		if pred(d) {
			return d
		}
		select {
		case <-ctx.Done():
			t.Fatalf("diagnostics observation timeout: %+v", d)
		default:
			runtime.Gosched()
		}
	}
}

func TestP02TargetLocalDiagnostics(t *testing.T) {
	f := newFixture(t)
	proxy := newRecoveryBridge(t, f)
	clock := clocktest.New()
	settings := config.Defaults()
	settings.Server.PublicURL = proxy.server.URL
	stopClient, stopSockets := targetStopClient(proxy.server.Client())
	owner, e := session.NewTarget(context.Background(), settings, stopClient, clock)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(owner.Stop)
	t.Run("before_connect", func(t *testing.T) {
		if d := owner.LocalDiagnostics(); d != (session.TargetLocalDiagnostics{}) {
			t.Fatal(d)
		}
		if e := owner.Authorize(true, nil); e != nil {
			t.Fatal(e)
		}
		if d := owner.LocalDiagnostics(); d.Current.Available || d.Current.Active || d.Last.Available {
			t.Fatal(d)
		}
	})
	if e := owner.Start(f.invite()); e != nil {
		t.Fatal(e)
	}
	waitTarget(t, owner, func(s session.Status) bool { return s.State == session.Waiting })
	<-stopSockets // The first, already-lost generation is never gated.
	id, _ := owner.Identity()
	tuple, _ := id.Tuple()
	route := f.route(t, id)
	gs := f.helper.Signer
	ls := f.helper.Signer
	gateway, e := gatewayClient(t, f, route, gs)
	if e != nil {
		t.Fatal(e)
	}
	defer gateway.Close()
	inner, e := innerClient(t, gateway, route, ls)
	if e != nil {
		t.Fatal(e)
	}
	defer inner.Close()
	assertBytes := func(t *testing.T, gen uint64) {
		d := waitDiagnostics(t, owner, func(d session.TargetLocalDiagnostics) bool {
			proxy.mu.Lock()
			in, out := proxy.dataIn[gen], proxy.dataOut[gen]
			proxy.mu.Unlock()
			return d.Current.Active && d.Current.Generation == gen && in > 0 && out > 0 && d.Current.Transport.ReceivedBytes == in && d.Current.Transport.WrittenBytes == out
		})
		if !d.Current.Available || d.Current.Transport.Streams != 1 {
			t.Fatal(d)
		}
	}
	t.Run("active_exact_transport_bytes", func(t *testing.T) {
		if ok, _, e := inner.SendRequest("synthetic-diagnostics", true, []byte("bounded synthetic data")); e != nil || ok {
			t.Fatal("unsupported request outcome", ok, e)
		}
		waitTarget(t, owner, func(s session.Status) bool { return s.State == session.Connected && s.AuthenticatedConnections == 1 })
		assertBytes(t, 1)
	})
	// Saturate reads while the real SSH request, close and recovery owners run.
	pullsCtx, stopPulls := context.WithCancel(context.Background())
	var pulls sync.WaitGroup
	for range 8 {
		pulls.Add(1)
		go func() {
			defer pulls.Done()
			for pullsCtx.Err() == nil {
				_ = owner.LocalDiagnostics()
				runtime.Gosched()
			}
		}()
	}
	defer func() { stopPulls(); pulls.Wait() }()
	var last session.TargetTransportDiagnostics
	t.Run("loss_final_stable", func(t *testing.T) {
		proxy.mu.Lock()
		proxy.arm = true
		proxy.holdEpoch = 2
		proxy.holdEntered = make(chan struct{})
		proxy.holdRelease = make(chan struct{})
		proxy.mu.Unlock()
		result := make(chan error, 1)
		go func() {
			_, _, e := inner.SendRequest("synthetic-diagnostics-interrupted", true, []byte("unknown request"))
			result <- e
		}()
		select {
		case <-proxy.request:
		case <-time.After(3 * time.Second):
			t.Fatal("real DATA not captured")
		}
		close(proxy.disconnect)
		select {
		case e := <-result:
			if e == nil {
				t.Fatal("interrupted request succeeded")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("interrupted request did not join")
		}
		waitTarget(t, owner, func(s session.Status) bool { return s.Losses == 1 && s.State == session.Reconnecting })
		d := owner.LocalDiagnostics()
		last = d.Last
		if d.Current.Available || d.Current.Active || !last.Available || last.Active || last.Generation != 1 || !last.Transport.Closed || last.Transport.SelectedCause != protocol.CauseTransport {
			t.Fatal(d)
		}
		for range 100 {
			if owner.LocalDiagnostics().Last != last {
				t.Fatal("joined final value changed")
			}
		}
	})
	t.Run("next_generation_unavailable", func(t *testing.T) {
		waitClock(t, clock, func(d time.Duration) bool { return d < 250*time.Millisecond })
		clock.Advance(250 * time.Millisecond)
		select {
		case <-proxy.holdEntered:
		case <-time.After(3 * time.Second):
			t.Fatal("next registration not observed")
		}
		d := owner.LocalDiagnostics()
		if d.Current.Generation != 2 || d.Current.Available || d.Current.Active || d.Current.Transport != (protocol.LocalDiagnostics{}) || d.Last != last {
			t.Fatal(d)
		}
	})
	var fresh *helperclient.Gateway
	var authenticated *ssh.Client
	t.Run("reconnect_new_signed_admission", func(t *testing.T) {
		close(proxy.holdRelease)
		waitTarget(t, owner, func(s session.Status) bool { return s.Generation == 2 && s.State == session.Waiting })
		if after, _ := id.Tuple(); after != tuple {
			t.Fatal("identity changed")
		}
		fresh, e = gatewayClient(t, f, route, gs)
		if e != nil {
			t.Fatal(e)
		}
		defer func() {
			if authenticated == nil {
				fresh.Close()
			}
		}()
		authenticated, e = innerClient(t, fresh, route, ls)
		if e != nil {
			t.Fatal(e)
		}
		waitTarget(t, owner, func(s session.Status) bool { return s.State == session.Connected && s.AuthenticatedConnections == 1 })
		if d := owner.LocalDiagnostics(); !d.Current.Active || d.Current.Generation != 2 || d.Last != last {
			t.Fatal(d)
		}
	})
	defer func() {
		if authenticated != nil {
			authenticated.Close()
		}
		if fresh != nil {
			fresh.Close()
		}
	}()
	t.Run("saturated_observation_real_data", func(t *testing.T) {
		for range 100 {
			if ok, _, e := authenticated.SendRequest("synthetic-diagnostics-new-only", true, []byte("fresh synthetic data")); e != nil || ok {
				t.Fatal("exact request outcome", ok, e)
			}
		}
		assertBytes(t, 2)
		proxy.mu.Lock()
		replayed := proxy.repeated
		proxy.mu.Unlock()
		if replayed {
			t.Fatal("unknown bytes replayed")
		}
	})
	t.Run("stop_finalized_outcome_and_join", func(t *testing.T) {
		wire := targetStopGeneration(t, stopSockets)
		targetStopGateCleanup(t, wire)
		before := owner.LocalDiagnostics()
		if !before.Current.Active || before.Current.Transport.Closed || before.Current.Transport.SelectedCause != protocol.CauseUnknown {
			t.Fatal("cancel-first live SSH premise", before)
		}
		wire.mu.Lock()
		wire.writeGate = true
		wire.mu.Unlock()
		requestDone := make(chan error, 1)
		go func() {
			_, _, e := authenticated.SendRequest("synthetic-stop-active-io", true, []byte("unknown cancellation request"))
			requestDone <- e
		}()
		targetStopAck(t, wire.entered, "real SSH response TLS write entered")
		if d := owner.LocalDiagnostics(); !d.Current.Active || d.Current.Transport.Closed || d.Current.Transport.SelectedCause != protocol.CauseUnknown {
			t.Fatal("fault preceded Stop", d)
		}
		// Each Stop joins the same recovery retirement while saturated getters
		// continue. Only Stop-induced socket closure releases this active write.
		start, joined := make(chan struct{}), make(chan struct{})
		var stops sync.WaitGroup
		for range 4 {
			stops.Add(1)
			go func() { defer stops.Done(); <-start; owner.Stop() }()
		}
		close(start)
		go func() { stops.Wait(); close(joined) }()
		targetStopAck(t, wire.returned, "Stop-induced actual socket return")
		targetStopAck(t, joined, "concurrent Stop and retirement joined")
		select {
		case e := <-requestDone:
			if e == nil {
				t.Fatal("cancelled request succeeded")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("cancelled SSH request did not join")
		}
		stopPulls()
		pulls.Wait()
		d := owner.LocalDiagnostics()
		if d.Current.Generation != 2 || d.Current.Available || d.Current.Active || d.Last.Generation != 2 || !d.Last.Available || d.Last.Active || !d.Last.Transport.Closed || d.Last.Transport.SelectedCause != protocol.CauseCancelled {
			t.Fatal(d)
		}
		for range 100 {
			if owner.LocalDiagnostics() != d {
				t.Fatal("stopped value changed")
			}
		}
		if id.Check() == nil {
			t.Fatal("stop retained admission")
		}
		if ds, _ := clock.Snapshot(); len(ds) != 0 {
			t.Fatal("timer leak", ds)
		}
		select {
		case <-owner.Done():
		default:
			t.Fatal("stop did not join")
		}
	})
	t.Run("writer_fault_published_before_stop", func(t *testing.T) {
		f := newFixture(t)
		bridge := newRecoveryBridge(t, f)
		clock := clocktest.New()
		settings := config.Defaults()
		settings.Server.PublicURL = bridge.server.URL
		client, sockets := targetStopClient(bridge.server.Client())
		target := liveTarget(t, settings, client, clock, f.invite())
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Waiting })
		wire := <-sockets
		targetStopGateCleanup(t, wire)
		identity, _ := target.Identity()
		route := f.route(t, identity)
		gs := f.helper.Signer
		ls := f.helper.Signer
		gateway, e := gatewayClient(t, f, route, gs)
		if e != nil {
			t.Fatal(e)
		}
		defer gateway.Close()
		inner, e := innerClient(t, gateway, route, ls)
		if e != nil {
			t.Fatal(e)
		}
		defer inner.Close()
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Connected })
		wire.mu.Lock()
		wire.writeGate, wire.fault = true, true
		wire.mu.Unlock()
		requestDone := make(chan error, 1)
		go func() { _, _, e := inner.SendRequest("synthetic-prior-writer-fault", true, nil); requestDone <- e }()
		targetStopAck(t, wire.entered, "prior fault actual SSH TLS write entered")
		wire.holdReader.Store(true)
		if d := target.LocalDiagnostics(); !d.Current.Active || d.Current.Transport.Closed {
			t.Fatal("prior fault premise", d)
		}
		close(wire.faultRelease)
		targetStopAck(t, wire.returned, "prior actual writer socket fault return")
		terminal := waitDiagnostics(t, target, func(d session.TargetLocalDiagnostics) bool { return d.Current.Available && d.Current.Transport.Closed })
		if terminal.Current.Transport.FirstOrigin != protocol.OriginWriter || terminal.Current.Transport.SelectedCause != protocol.CauseTransport || terminal.Current.Transport.ParentCancelled || terminal.Current.Transport.LocalCloseRequested {
			t.Fatal("prior fault terminal publication", terminal)
		}
		close(wire.readerRelease)
		retired := waitDiagnostics(t, target, func(d session.TargetLocalDiagnostics) bool { return d.Last.Available })
		if retired.Last.Transport != terminal.Current.Transport {
			t.Fatal("retirement rewrote prior fault", retired)
		}
		target.Stop()
		final := target.LocalDiagnostics()
		if final.Current.Generation != 1 || final.Current.Available || final.Current.Active || final.Last != retired.Last {
			t.Fatal("Stop overwrote prior writer fault", final)
		}
		if identity.Check() == nil {
			t.Fatal("prior fault Stop retained identity")
		}
		select {
		case e := <-requestDone:
			if e == nil {
				t.Fatal("faulted request succeeded")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("faulted SSH request did not join")
		}
		if ds, _ := clock.Snapshot(); len(ds) != 0 {
			t.Fatal("prior fault timers retained")
		}
		for range 100 {
			if target.LocalDiagnostics() != final {
				t.Fatal("prior fault Last drifted")
			}
		}
	})

	t.Run("cancel_before_registration_publication", func(t *testing.T) {
		f := newFixture(t)
		bridge := newRecoveryBridge(t, f)
		bridge.holdEpoch = 1
		bridge.holdEntered = make(chan struct{})
		bridge.holdRelease = make(chan struct{})
		defer close(bridge.holdRelease)
		clock := clocktest.New()
		d := config.Defaults()
		d.Server.PublicURL = bridge.server.URL
		target := liveTarget(t, d, bridge.server.Client(), clock, f.invite())
		select {
		case <-bridge.holdEntered:
		case <-time.After(3 * time.Second):
			t.Fatal("registration not observed")
		}
		if d := target.LocalDiagnostics(); d.Current.Generation != 1 || d.Current.Available || d.Last.Available {
			t.Fatal(d)
		}
		pre, _ := target.Snapshot()
		identity, identityErr := target.Identity()
		if identityErr != nil || pre.State != session.Registering {
			t.Fatal("registration cancellation premise")
		}
		start, stopped := make(chan struct{}), make(chan struct{})
		go func() { <-start; target.Stop(); close(stopped) }()
		close(start)
		targetStopAck(t, stopped, "cancel-before-publication Stop joined")
		if identity.Check() == nil {
			t.Fatal("registration cancellation retained identity")
		}
		select {
		case <-target.Done():
		default:
			t.Fatal("registration cancellation did not join")
		}
		if d := target.LocalDiagnostics(); d.Current.Generation != 1 || d.Current.Available || d.Current.Active || d.Last.Available {
			t.Fatal(d)
		}
		if ds, _ := clock.Snapshot(); len(ds) != 0 {
			t.Fatal("registration cancellation timers leaked", ds)
		}
	})

}

// targetStopWireGate wraps the real TCP connection below verified TLS. A gated write
// has actually entered TLS's transport; Close releases it with a socket error.
// Writer-fault schedules hold the reader's actual error return until the writer
// has published, rather than guessing the order from parent cancellation intent.
type targetStopWireGate struct {
	net.Conn
	mu                                                                   sync.Mutex
	writeGate                                                            bool
	fault                                                                bool
	entered, returned, faultRelease, closed, readReturned, readerRelease chan struct{}
	closeOnce, readOnce                                                  sync.Once
	holdReader                                                           atomic.Bool
}

func newTargetStopWireGate(c net.Conn) *targetStopWireGate {
	return &targetStopWireGate{Conn: c, entered: make(chan struct{}), returned: make(chan struct{}), faultRelease: make(chan struct{}), closed: make(chan struct{}), readReturned: make(chan struct{}), readerRelease: make(chan struct{})}
}
func (c *targetStopWireGate) Write(p []byte) (int, error) {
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
func (c *targetStopWireGate) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	if e != nil || c.holdReader.Load() {
		c.readOnce.Do(func() { close(c.readReturned) })
		if c.holdReader.Load() {
			<-c.readerRelease
		}
	}
	return n, e
}
func (c *targetStopWireGate) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}
func targetStopAck(t *testing.T, ch <-chan struct{}, stage string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("missing causal acknowledgement", stage)
	}
}

// targetStopClient keeps the ordinary verified TLS transport and gates only
// test-owned raw socket I/O. Recovery generations each receive a fresh gate.
// The target also reads the platform's public known_hosts (to print its
// helper line) with the same client; see targetStopGeneration.
func targetStopClient(client *http.Client) (*http.Client, <-chan *targetStopWireGate) {
	copyClient := *client
	tr := client.Transport.(*http.Transport).Clone()
	sockets := make(chan *targetStopWireGate, 8)
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, e := (&net.Dialer{}).DialContext(ctx, network, address)
		if e != nil {
			return nil, e
		}
		g := newTargetStopWireGate(c)
		sockets <- g
		return g, nil
	}
	copyClient.Transport = tr
	return &copyClient, sockets
}

// targetStopGeneration returns the next socket that still carries a live
// relay generation. A finished plain HTTPS read (the target's public
// known_hosts request, which the WSS-only bridge refuses) has already been
// closed by the transport and is skipped; a kept-alive one that a later
// WebSocket upgrade reused is that generation's socket.
func targetStopGeneration(t *testing.T, sockets <-chan *targetStopWireGate) *targetStopWireGate {
	t.Helper()
	for {
		select {
		case wire := <-sockets:
			select {
			case <-wire.closed:
				continue
			case <-wire.readReturned:
				continue
			default:
				return wire
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no live relay generation socket")
		}
	}
}

func targetStopGateCleanup(t *testing.T, wire *targetStopWireGate) {
	t.Helper()
	t.Cleanup(func() { targetStopReleaseGate(wire) })
}

func targetStopReleaseGate(wire *targetStopWireGate) {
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
	wire.Close()
}

// This is fixture cleanup evidence only. It exercises the fatal-assertion
// cleanup condition with both gates still held, without a Target.Stop that
// could release them first or turn a fixture wait into a product hang claim.
func TestP02TargetStopGateEarlyCleanup(t *testing.T) {
	left, right := net.Pipe()
	wire := newTargetStopWireGate(left)
	targetStopGateCleanup(t, wire)
	defer right.Close()
	wire.holdReader.Store(true)
	wire.mu.Lock()
	wire.writeGate, wire.fault = true, true
	wire.mu.Unlock()
	written, read := make(chan struct{}), make(chan struct{})
	go func() { defer close(written); _, _ = wire.Write([]byte{1}) }()
	go func() { defer close(read); var b [1]byte; _, _ = wire.Read(b[:]) }()
	targetStopAck(t, wire.entered, "fixture write gate entered")
	right.Close()
	targetStopAck(t, wire.readReturned, "fixture actual read return held")
	targetStopReleaseGate(wire)
	targetStopAck(t, written, "early cleanup writer joined")
	targetStopAck(t, read, "early cleanup reader joined")
}
