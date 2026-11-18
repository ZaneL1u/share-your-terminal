package integration

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/ZaneL1u/share-your-terminal/internal/metrics"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// TestP06MetricsBoundary compares independent inner SSH transport observations
// with the production Target's actual two-stream census and process totals.
func TestP06MetricsBoundary(t *testing.T) {
	t.Run("real-TLS-two-stream-SSH-SFTP-boundary", func(t *testing.T) {
		f := newFixture(t)
		clock := clocktest.New()
		f.close()
		f.clock = clock
		f.start()
		owner := p03Owner(t, f, f.server.URL, clock, nil, t.TempDir())
		id, e := owner.Identity()
		if e != nil {
			t.Fatal(e)
		}
		route := f.route(t, id)
		var received, sent atomic.Uint64
		connect := func() *ssh.Client {
			gs := f.helper.Signer
			g, e := gatewayClient(t, f, route, gs)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { g.Close() })
			stream, e := g.Dial("tcp", route.SessionID+":22")
			if e != nil {
				t.Fatal(e)
			}
			ls := f.helper.Signer
			transport := &countedConn{Conn: stream, read: &received, written: &sent}
			client, e := route.innerOver(transport, ls)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { client.Close() })
			return client
		}
		a, b := connect(), connect()
		sftpA, sftpB := p04SFTP(t, a), p04SFTP(t, b)
		awaitMetrics(t, owner, func(s metrics.Snapshot) bool { return s.Channels == 2 })
		p04RoundTrip(t, sftpA, filepath.Join(t.TempDir(), "synthetic-a"), 256<<10)
		p04RoundTrip(t, sftpB, filepath.Join(t.TempDir(), "synthetic-b"), 128<<10)
		// The relay already owns STATUS and startup METADATA; wait for its next
		// actual owned 2s producer, and never synthesize a report in the test.
		clock.Advance(protocol.StatusInterval)
		deadline := time.After(3 * time.Second)
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			v := f.service.Authority().Sessions()[0]
			if v.TargetChannels != nil && *v.TargetChannels == 2 {
				break
			}
			select {
			case <-deadline:
				t.Fatal("actual STATUS census not published")
			case <-tick.C:
			}
		}
		measured := awaitMetrics(t, owner, func(s metrics.Snapshot) bool {
			return s.Received == sent.Load() && s.Sent == received.Load() && s.Received > 384<<10 && s.Sent > 384<<10
		})
		// Independent unrelated HTTP downloads must never enter session totals.
		unrelated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("d"), 64<<10)) }))
		defer unrelated.Close()
		response, e := http.Get(unrelated.URL)
		if e != nil {
			t.Fatal(e)
		}
		_, e = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if e != nil {
			t.Fatal(e)
		}
		after := owner.MetricsSnapshot()
		if after.Received != measured.Received || after.Sent != measured.Sent {
			t.Fatal("unrelated download counted")
		}
		sampler := metrics.NewSampler(60)
		sampler.Sample(measured.Observed, measured)
		clock.Advance(7 * time.Second)
		after = owner.MetricsSnapshot()
		rate := sampler.Sample(after.Observed, after)
		if !rate.Valid {
			t.Fatal("delayed actual elapsed unknown")
		}
		sftpA.Close()
		sftpB.Close()
		awaitMetrics(t, owner, func(s metrics.Snapshot) bool { return s.Channels == 0 })
		owner.Stop()
		after = owner.MetricsSnapshot()
		if after.Connected || sampler.Sample(after.Observed, after).Valid {
			t.Fatal("stopped rate valid")
		}
	})
	for _, realElapsed := range []bool{false, true} {
		name := "real-TLS-injected-clock-probe-recovery-and-disconnect"
		if realElapsed {
			name = "real-TLS-completed-relay-probe-recovery-and-disconnect"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.close()
			f.document.Session.HeartbeatInterval = config.Duration(time.Second)
			f.document.Session.TransportFailureTimeout = config.Duration(5 * time.Second)
			f.start()
			bridge := newMetricsProbeBridge(t, f)
			clock := clocktest.New()
			var targetClock lifecycle.Clock = clock
			realClock := newMetricsProbeClock()
			if realElapsed {
				targetClock = realClock
			}
			d := f.document
			d.Server.PublicURL = bridge.server.URL
			options := process.Options{Cwd: t.TempDir()}
			if runtime.GOOS != "windows" {
				// The native Linux fixture intentionally has no ambient SHELL.
				// Match p03Owner's explicit known test shell without altering defaults.
				options.Shell = "/bin/sh"
			}
			owner, e := session.NewExecutionTarget(t.Context(), d, bridge.server.Client(), targetClock, options)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(owner.Stop)
			if e = owner.Authorize(true, nil); e != nil {
				t.Fatal(e)
			}
			if e = owner.Start(f.invite()); e != nil {
				t.Fatal(e)
			}
			waitTarget(t, owner, func(s session.Status) bool { return s.State == session.Waiting })
			initial := owner.MetricsSnapshot()
			if initial.RelayPostWrite.Valid {
				t.Fatal("unmeasured relay latency")
			}
			complete := func() metrics.Snapshot {
				if realElapsed {
					return completeRealMetricsProbe(t, owner, realClock, bridge)
				}
				return completeMetricsProbe(t, owner, clock, bridge)
			}
			measured := complete()
			if measured.RelayPostWrite.Duration <= 0 || measured.RelayPostWrite.Duration > 4*time.Second {
				t.Fatal("invalid actual TLS relay latency")
			}
			sampler := metrics.NewSampler(2)
			sampler.Sample(measured.Observed, measured)
			if sampler.Sample(measured.Observed.Add(4*time.Second+1), measured).Valid {
				t.Fatal("held actual TLS snapshot remained fresh")
			}
			oldGeneration := measured.Generation
			f.close()
			f.start()
			bridge.mu.Lock()
			bridge.url = f.server.URL
			bridge.client = f.server.Client()
			bridge.mu.Unlock()
			// Only recovery backoff advances here; the bridge holds every PONG.
			recovered := awaitMetrics(t, owner, func(s metrics.Snapshot) bool {
				if s.Connected && s.Generation > oldGeneration {
					return true
				}
				status, _ := owner.Snapshot()
				if !realElapsed && status.State == session.Reconnecting {
					clock.Advance(250 * time.Millisecond)
				}
				return false
			})
			if recovered.RelayPostWrite.Valid {
				t.Fatal("new generation reused old relay sample")
			}
			complete()
			owner.Stop()
			stopped := owner.MetricsSnapshot()
			if stopped.Connected || stopped.RelayPostWrite.Valid {
				t.Fatal("stopped TLS sample remained valid")
			}
		})

	}

	t.Run("partial-error-adapter-and-stale-samples", func(t *testing.T) {
		var counter metrics.Counter
		now := time.Now()
		epoch := counter.Begin(1, now)
		epoch.Activate()
		conn := metrics.Conn{Conn: metricsPartialConn{}, Epoch: epoch}
		p := make([]byte, 8)
		_, _ = conn.Read(p)
		_, _ = conn.Write(p)
		s := counter.Snapshot(now)
		if s.Received != 3 || s.Sent != 2 {
			t.Fatal(s)
		}
		sampler := metrics.NewSampler(1)
		sampler.Sample(now, s)
		s.Observed = now.Add(7 * time.Second)
		s.Received += 70
		r := sampler.Sample(s.Observed, s)
		if !r.Valid || r.Received != 10 {
			t.Fatal(r)
		}
		s.Observed = s.Observed.Add(time.Second)
		if sampler.Sample(s.Observed.Add(4*time.Second+time.Nanosecond), s).Valid {
			t.Fatal("stale rate")
		}
		epoch.Retire(now)
		conn.Write(p)
		if counter.Snapshot(now).Sent != 2 {
			t.Fatal("stale generation update")
		}
	})
}
func awaitMetrics(t *testing.T, owner *session.Target, predicate func(metrics.Snapshot) bool) metrics.Snapshot {
	t.Helper()
	deadline := time.After(3 * time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		s := owner.MetricsSnapshot()
		if predicate(s) {
			return s
		}
		select {
		case <-deadline:
			t.Fatalf("metrics convergence rx=%d tx=%d channels=%d connected=%t", s.Received, s.Sent, s.Channels, s.Connected)
		case <-tick.C:
		}
	}
}

type metricsPartialConn struct{ net.Conn }

func (metricsPartialConn) Read(p []byte) (int, error) {
	copy(p, "abc")
	return 3, errors.New("synthetic partial")
}
func (metricsPartialConn) Write(p []byte) (int, error) {
	return min(len(p), 2), errors.New("synthetic partial")
}

// metricsProbeBridge forwards real TLS protocol frames and holds only the current
// PONG until the test has observed the target's physical PING write. No production
// hook, synthesized response, credential inspection or wall-clock delay is used.
type metricsProbeBridge struct {
	mu     sync.Mutex
	url    string
	client *http.Client
	server *httptest.Server
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	pong   chan chan struct{}
}

func newMetricsProbeBridge(t *testing.T, f *fixture) *metricsProbeBridge {
	ctx, cancel := context.WithCancel(t.Context())
	b := &metricsProbeBridge{url: f.server.URL, client: f.server.Client(), ctx: ctx, cancel: cancel, pong: make(chan chan struct{}, 1)}
	b.server = httptest.NewTLSServer(http.HandlerFunc(b.serve))
	t.Cleanup(func() { cancel(); b.server.Close(); b.wg.Wait() })
	return b
}
func (b *metricsProbeBridge) serve(w http.ResponseWriter, r *http.Request) {
	b.wg.Add(1)
	defer b.wg.Done()
	down, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol.Subprotocol}})
	if e != nil {
		return
	}
	defer down.CloseNow()
	b.mu.Lock()
	url, client := b.url, b.client
	b.mu.Unlock()
	up, _, e := websocket.Dial(b.ctx, "wss"+url[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{protocol.Subprotocol}})
	if e != nil {
		return
	}
	defer up.CloseNow()
	ctx, cancel := context.WithCancel(b.ctx)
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
			if e = up.Write(ctx, kind, raw); e != nil {
				return
			}
		}
	}()
	for {
		kind, raw, e := up.Read(ctx)
		if e != nil {
			break
		}
		frame, e := protocol.Decode(raw)
		if e != nil {
			break
		}
		if frame.Type == protocol.PONG {
			release := make(chan struct{})
			select {
			case b.pong <- release:
			case <-ctx.Done():
			}
			select {
			case <-release:
			case <-ctx.Done():
			}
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
func completeMetricsProbe(t *testing.T, owner *session.Target, clock *clocktest.Clock, b *metricsProbeBridge) metrics.Snapshot {
	t.Helper()
	// Wait for the owned heartbeat timer rather than advancing before it exists.
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		delays, changed := clock.Snapshot()
		ready := false
		for _, d := range delays {
			if d <= time.Second {
				ready = true
			}
		}
		if ready {
			break
		}
		select {
		case <-changed:
		case <-deadline.C:
			t.Fatal("heartbeat timer not armed")
		}
	}
	clock.Advance(time.Second)
	var release chan struct{}
	select {
	case release = <-b.pong:
	case <-deadline.C:
		t.Fatal("actual TLS PONG not held")
	}
	awaitMetrics(t, owner, func(s metrics.Snapshot) bool {
		d := owner.LocalDiagnostics().Current.Transport
		return d.PingOutstanding && d.Controls[1].Queued == 1 && d.Controls[1].Written == 1 && d.Controls[2].Received == 0
	})
	if owner.MetricsSnapshot().RelayPostWrite.Valid {
		t.Fatal("unfinished probe latency valid")
	}
	// The receive timestamp must follow the completed-write observer even on
	// Windows clocks whose wall-time resolution makes loopback timestamps equal.
	clock.Advance(time.Millisecond)
	close(release)
	awaitMetrics(t, owner, func(s metrics.Snapshot) bool {
		d := owner.LocalDiagnostics().Current.Transport
		return !d.PingOutstanding && d.Controls[1].Queued == 1 && d.Controls[1].Written == 1 && d.Controls[2].Received == 1
	})
	clock.Advance(time.Millisecond)
	measured := owner.MetricsSnapshot()
	d := owner.LocalDiagnostics().Current.Transport
	if !measured.RelayPostWrite.Valid || measured.RelayPostWrite.Duration != time.Millisecond || d.PingOutstanding || d.Controls[1].Queued != 1 || d.Controls[1].Written != 1 || d.Controls[2].Received != 1 {
		t.Fatal("relay sample not physically matched")
	}
	return measured
}

// metricsProbeClock keeps real monotonic elapsed time. Only heartbeat scheduling
// is manually released, so a later probe cannot straddle the two observations.
// Recovery, status and failure timers retain their real timer implementations.
type metricsProbeClock struct {
	mu      sync.Mutex
	timers  map[*metricsProbeTimer]struct{}
	changed chan struct{}
}
type metricsProbeTimer struct {
	clock *metricsProbeClock
	ch    chan time.Time
}

func newMetricsProbeClock() *metricsProbeClock {
	return &metricsProbeClock{timers: make(map[*metricsProbeTimer]struct{}), changed: make(chan struct{})}
}
func (c *metricsProbeClock) Now() time.Time { return lifecycle.RealClock{}.Now() }
func (c *metricsProbeClock) NewTimer(d time.Duration) lifecycle.Timer {
	if d != time.Second {
		return lifecycle.RealClock{}.NewTimer(d)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	timer := &metricsProbeTimer{clock: c, ch: make(chan time.Time, 1)}
	c.timers[timer] = struct{}{}
	close(c.changed)
	c.changed = make(chan struct{})
	return timer
}
func (t *metricsProbeTimer) C() <-chan time.Time { return t.ch }
func (t *metricsProbeTimer) Stop() bool {
	c := t.clock
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.timers[t]
	delete(c.timers, t)
	return ok
}
func (c *metricsProbeClock) heartbeat(t *testing.T) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		for timer := range c.timers {
			delete(c.timers, timer)
			timer.ch <- c.Now()
			c.mu.Unlock()
			return
		}
		changed := c.changed
		c.mu.Unlock()
		select {
		case <-changed:
		case <-deadline.C:
			t.Fatal("real-clock heartbeat timer not armed")
		}
	}
}
func completeRealMetricsProbe(t *testing.T, owner *session.Target, clock *metricsProbeClock, b *metricsProbeBridge) metrics.Snapshot {
	t.Helper()
	clock.heartbeat(t)
	var release chan struct{}
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	select {
	case release = <-b.pong:
	case <-deadline.C:
		t.Fatal("actual real-clock TLS PONG not held")
	}
	// A strictly positive physical-write age ensures real receive time follows it,
	// even when Windows rounds two immediate loopback observations to one tick.
	awaitMetrics(t, owner, func(s metrics.Snapshot) bool {
		d := owner.LocalDiagnostics().Current.Transport
		return d.PingOutstanding && d.Controls[1].Queued == 1 && d.Controls[1].Written == 1 && d.Controls[2].Received == 0 && d.Controls[1].WrittenAge.Available && d.Controls[1].WrittenAge.Duration > 0
	})
	if owner.MetricsSnapshot().RelayPostWrite.Valid {
		t.Fatal("unfinished real-clock probe latency valid")
	}
	close(release)
	measured := awaitMetrics(t, owner, func(s metrics.Snapshot) bool { return s.RelayPostWrite.Valid })
	d := owner.LocalDiagnostics().Current.Transport
	if measured.RelayPostWrite.Duration <= 0 || measured.RelayPostWrite.Duration > 4*time.Second || d.PingOutstanding || d.Controls[1].Queued != 1 || d.Controls[1].Written != 1 || d.Controls[2].Received != 1 {
		t.Fatal("real-clock relay sample not physically matched")
	}
	return measured
}
