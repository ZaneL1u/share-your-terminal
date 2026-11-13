package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

// shutdownClass is the closed set of per-attempt outcomes. Only refused and
// closed are product-protocol rejections; nothing else may satisfy acceptance.
type shutdownClass uint8

const (
	shutdownNone shutdownClass = iota
	shutdownAccepted
	shutdownRefused
	shutdownClosed
	shutdownTimeout
	shutdownCancelled
	shutdownCertificate
	shutdownProtocol
	shutdownUnknown
	shutdownClassCount
)

var shutdownClassNames = [shutdownClassCount]string{"none", "accepted", "refused", "closed", "timeout", "cancelled", "certificate", "protocol", "unknown"}

func (c shutdownClass) String() string {
	if c < shutdownClassCount {
		return shutdownClassNames[c]
	}
	return "invalid"
}

// rejection: a new TCP connection is refused, or the peer closes/resets it
// before the TLS product protocol completes. A forwarder that still accepts
// TCP therefore never counts as product acceptance.
func (c shutdownClass) rejection() bool { return c == shutdownRefused || c == shutdownClosed }

const shutdownMaxAttempts = 256
const shutdownProbeInterval = 10 * time.Millisecond
const shutdownResponseLimit = 4096
const shutdownControlOutputLimit = 64 << 10

var (
	errShutdownBaseline       = errors.New("shutdown baseline unavailable")
	errShutdownControlStart   = errors.New("shutdown control start failed")
	errShutdownControlTimeout = errors.New("shutdown control did not return")
	errShutdownControlFailed  = errors.New("shutdown control failed")
	errShutdownCleanup        = errors.New("shutdown control cleanup failed")
	errShutdownCancelled      = errors.New("shutdown observation cancelled")
	errShutdownNotRejected    = errors.New("new operations not rejected within budget")
)

// shutdownProbe performs one read-only product operation on a NEW connection:
// TCP, verified TLS, then GET /live with an exact closed response.
type shutdownProbe struct {
	address, host string
	tls           *tls.Config
}

func (p shutdownProbe) attempt(parent, ctx context.Context) shutdownClass {
	var dialer net.Dialer
	conn, e := dialer.DialContext(ctx, "tcp", p.address)
	if e != nil {
		return classifyShutdown(parent, ctx, e, true)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	release := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer release()
	client := tls.Client(conn, p.tls.Clone())
	if e = client.HandshakeContext(ctx); e != nil {
		return classifyShutdown(parent, ctx, e, false)
	}
	if _, e = io.WriteString(client, "GET /live HTTP/1.1\r\nHost: "+p.host+"\r\nConnection: close\r\n\r\n"); e != nil {
		return classifyShutdown(parent, ctx, e, false)
	}
	response, e := http.ReadResponse(bufio.NewReader(io.LimitReader(client, shutdownResponseLimit)), nil)
	if e != nil {
		return classifyShutdown(parent, ctx, e, false)
	}
	body, e := io.ReadAll(io.LimitReader(response.Body, 16))
	_ = response.Body.Close()
	if e != nil {
		return classifyShutdown(parent, ctx, e, false)
	}
	if response.StatusCode == http.StatusOK && string(body) == "ok\n" {
		return shutdownAccepted
	}
	return shutdownProtocol
}

// classifyShutdown never matches raw error strings. Refusal is recognized only
// while dialing and closure only after a TCP connection exists; platform files
// distinguish real Windows WSA codes from POSIX errno values.
func classifyShutdown(parent, ctx context.Context, e error, dialing bool) shutdownClass {
	var certificate *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var header tls.RecordHeaderError
	var alert tls.AlertError
	var timeout net.Error
	switch {
	case parent.Err() != nil:
		return shutdownCancelled
	case ctx.Err() != nil || errors.Is(e, context.DeadlineExceeded) || (errors.As(e, &timeout) && timeout.Timeout()):
		return shutdownTimeout
	case errors.As(e, &certificate) || errors.As(e, &authority) || errors.As(e, &hostname) || errors.As(e, &invalid):
		return shutdownCertificate
	case errors.As(e, &header) || errors.As(e, &alert):
		return shutdownProtocol
	case dialing && shutdownRefusedError(e):
		return shutdownRefused
	case !dialing && (errors.Is(e, io.EOF) || errors.Is(e, io.ErrUnexpectedEOF) || shutdownResetError(e)):
		return shutdownClosed
	}
	return shutdownUnknown
}

// shutdownObservation records only bounded monotonic offsets, counts and
// closed classes; never URLs, bodies, commands or credentials.
type shutdownObservation struct {
	Attempts  int
	Counts    [shutdownClassCount]int
	Final     shutdownClass
	Rejection time.Duration
	Last      time.Duration
}

// observeShutdown probes until the first rejection, a fail-closed class or the
// fixed deadline. The deadline is computed once and never moved.
func observeShutdown(parent context.Context, probe func(parent, attempt context.Context) shutdownClass, start, deadline time.Time) shutdownObservation {
	var o shutdownObservation
	pause := time.NewTimer(time.Hour)
	pause.Stop()
	defer pause.Stop()
	for o.Attempts < shutdownMaxAttempts {
		if parent.Err() != nil {
			o.Final = shutdownCancelled
			break
		}
		if !time.Now().Before(deadline) {
			if o.Final == shutdownNone || o.Final == shutdownAccepted {
				o.Final = shutdownTimeout
			}
			break
		}
		attempt, cancel := context.WithDeadline(parent, deadline)
		class := probe(parent, attempt)
		cancel()
		o.Attempts++
		o.Counts[class]++
		o.Final = class
		o.Last = time.Since(start)
		if class.rejection() {
			if o.Last > deadline.Sub(start) {
				o.Final = shutdownTimeout
			} else {
				o.Rejection = o.Last
			}
			break
		}
		if class != shutdownAccepted && class != shutdownTimeout {
			break
		}
		pause.Reset(shutdownProbeInterval)
		select {
		case <-parent.Done():
			o.Final = shutdownCancelled
			return o
		case <-pause.C:
		}
	}
	return o
}

type shutdownRequest struct {
	Budget   time.Duration // starts before the single control request
	Baseline time.Duration // bound for the pre-control availability proof
	Cleanup  time.Duration // whole shutdown bound measured from the same start
	Probe    func(parent, attempt context.Context) shutdownClass
	Control  *exec.Cmd
	// Observed runs after the observer joined and before the control is joined.
	Observed func(shutdownObservation)
}

type shutdownReport struct {
	Start           time.Time
	Baseline        shutdownClass
	Observation     shutdownObservation
	Budget          time.Duration
	ControlStarts   int
	ControlExit     int
	ControlReturned time.Duration
	ControlStopped  bool
	Joined          bool
}

// runShutdownObservation proves baseline availability on the same endpoint,
// starts the observer, then executes the control exactly once in an owned
// process group/Job. Every path joins observer, control, pipes and group.
func runShutdownObservation(ctx context.Context, q shutdownRequest) (shutdownReport, error) {
	r := shutdownReport{Budget: q.Budget, ControlExit: -1}
	baseline, cancelBaseline := context.WithTimeout(ctx, q.Baseline)
	r.Baseline = q.Probe(ctx, baseline)
	cancelBaseline()
	if r.Baseline != shutdownAccepted {
		r.Joined = true
		if ctx.Err() != nil {
			return r, errShutdownCancelled
		}
		return r, errShutdownBaseline
	}
	observerContext, stopObserver := context.WithCancel(ctx)
	defer stopObserver()
	start := time.Now()
	r.Start = start
	deadline := start.Add(q.Budget)
	observed := make(chan shutdownObservation, 1)
	go func() { observed <- observeShutdown(observerContext, q.Probe, start, deadline) }()
	stop, wait, e := controller.StartOpenSSH(q.Control)
	if e != nil {
		stopObserver()
		r.Observation = <-observed
		r.Joined = true
		return r, errShutdownControlStart
	}
	r.ControlStarts = 1
	controlDone := make(chan error, 1)
	go func() { controlDone <- wait() }()
	var controlErr error
	returned := false
	select {
	case r.Observation = <-observed:
	case controlErr = <-controlDone:
		// The CLI returning never resets or extends the observer's deadline.
		returned = true
		r.ControlReturned = time.Since(start)
		r.Observation = <-observed
	}
	if q.Observed != nil {
		q.Observed(r.Observation)
	}
	if !returned {
		limit := time.NewTimer(time.Until(start.Add(q.Cleanup)))
		select {
		case controlErr = <-controlDone:
		case <-limit.C:
			r.ControlStopped = true
			_ = stop()
			controlErr = <-controlDone
		case <-ctx.Done():
			r.ControlStopped = true
			_ = stop()
			controlErr = <-controlDone
		}
		limit.Stop()
		r.ControlReturned = time.Since(start)
	}
	stopErr := stop()
	if q.Control.ProcessState != nil {
		r.ControlExit = q.Control.ProcessState.ExitCode()
	}
	r.Joined = true
	switch {
	case ctx.Err() != nil || r.Observation.Final == shutdownCancelled:
		return r, errShutdownCancelled
	case r.ControlStopped:
		return r, errShutdownControlTimeout
	case controlErr != nil || r.ControlExit != 0:
		return r, errShutdownControlFailed
	case stopErr != nil:
		return r, errShutdownCleanup
	case !r.Observation.Final.rejection() || r.Observation.Rejection > q.Budget:
		return r, errShutdownNotRejected
	}
	return r, nil
}

// shutdownControlOutput bounds control output and can observe one marker.
type shutdownControlOutput struct {
	mu       sync.Mutex
	data     []byte
	exceeded bool
	marker   []byte
	onMarker func()
	fired    bool
}

func (w *shutdownControlOutput) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(b) > shutdownControlOutputLimit-len(w.data) {
		w.exceeded = true
		return 0, errors.New("control output bound")
	}
	w.data = append(w.data, b...)
	if !w.fired && len(w.marker) != 0 && bytes.Contains(w.data, w.marker) {
		w.fired = true
		if w.onMarker != nil {
			w.onMarker()
		}
	}
	return len(b), nil
}

func (w *shutdownControlOutput) bytes() ([]byte, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.data...), w.exceeded
}

const p07ShutdownHelper = "SYT_INTERNAL_P07_SHUTDOWN_CONTROL"

var p07ShutdownMarker = []byte("P07-CONTROL-DELIVERED\n")

// p07ShutdownControlChild is an actual child of this same test binary standing
// in only for the control CLI. It never replaces the real Docker lifecycle.
func p07ShutdownControlChild(t *testing.T, value string) {
	mode, token, ok := strings.Cut(value, ":")
	if raw, e := hex.DecodeString(token); !ok || e != nil || len(raw) != 32 {
		t.Fatal("invalid inherited shutdown control guard")
	}
	challenge := make([]byte, len(token))
	if _, e := io.ReadFull(os.Stdin, challenge); e != nil || string(challenge) != token {
		t.Fatal("stale shutdown control guard")
	}
	os.Stdout.Write(p07ShutdownMarker)
	switch mode {
	case "block":
		// Blocks until the parent closes the release pipe.
		_, _ = io.Copy(io.Discard, io.LimitReader(os.Stdin, 64))
	case "return":
	case "fail":
		t.Fatal("synthetic control failure")
	default:
		t.Fatal("unknown shutdown control mode")
	}
}

type p07ShutdownControl struct {
	cmd     *exec.Cmd
	output  *shutdownControlOutput
	release *os.File
}

func newP07ShutdownControl(t *testing.T, mode string, onMarker func()) *p07ShutdownControl {
	t.Helper()
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	deadline, ok := t.Deadline()
	if !ok {
		t.Fatal("shutdown observation requires a parent deadline")
	}
	var nonce [32]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		t.Fatal(e)
	}
	token := hex.EncodeToString(nonce[:])
	reader, writer, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = writer.WriteString(token); e != nil {
		t.Fatal(e)
	}
	c := &p07ShutdownControl{output: &shutdownControlOutput{marker: p07ShutdownMarker, onMarker: onMarker}, release: writer}
	// The child watchdog inherits the remaining parent deadline, never a new 10m.
	c.cmd = exec.Command(executable, "-test.run=^TestP07ShutdownObservation$", "-test.count=1", "-test.timeout="+time.Until(deadline).String())
	env := []string{}
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, p07ShutdownHelper+"=") {
			env = append(env, item)
		}
	}
	c.cmd.Env = append(env, p07ShutdownHelper+"="+mode+":"+token)
	c.cmd.Stdin = reader
	c.cmd.Stdout = c.output
	c.cmd.Stderr = c.output
	t.Cleanup(func() {
		_ = writer.Close()
		_ = reader.Close()
	})
	return c
}

func (c *p07ShutdownControl) markerSeen() bool {
	raw, exceeded := c.output.bytes()
	return !exceeded && bytes.Count(raw, p07ShutdownMarker) == 1
}

// shutdownBackend is a real TLS product-protocol endpoint whose shutdown
// closes the listener, as a stopping product does.
func shutdownBackend(t *testing.T) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/live" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	}))
	s.StartTLS()
	t.Cleanup(s.Close)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return s, pool
}

// shutdownForwarder accepts TCP like a host port forwarder and closes the
// client when the product backend is unavailable.
type shutdownForwarder struct {
	listener net.Listener
	backend  string
	accepted atomic.Int64
	wg       sync.WaitGroup
}

func newShutdownForwarder(t *testing.T, backend string) *shutdownForwarder {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	f := &shutdownForwarder{listener: l, backend: backend}
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			f.accepted.Add(1)
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				f.relay(c)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		f.wg.Wait()
	})
	return f
}

func (f *shutdownForwarder) relay(client net.Conn) {
	defer client.Close()
	backend, e := net.DialTimeout("tcp", f.backend, 5*time.Second)
	if e != nil {
		return
	}
	defer backend.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(backend, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, backend); done <- struct{}{} }()
	<-done
	_ = client.Close()
	_ = backend.Close()
	<-done
}

func shutdownTestProbe(address string, pool *x509.CertPool) func(parent, attempt context.Context) shutdownClass {
	p := shutdownProbe{address: address, host: "127.0.0.1", tls: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}}
	return p.attempt
}

func p07ShutdownRequest(probe func(parent, attempt context.Context) shutdownClass, control *p07ShutdownControl, budget time.Duration) shutdownRequest {
	return shutdownRequest{Budget: budget, Baseline: 5 * time.Second, Cleanup: budget + 5*time.Second, Probe: probe, Control: control.cmd}
}

func assertShutdownJoined(t *testing.T, r shutdownReport, control *p07ShutdownControl, started bool) {
	t.Helper()
	if !r.Joined {
		t.Fatal("shutdown observation did not join")
	}
	if started {
		if r.ControlStarts != 1 || control.cmd.ProcessState == nil || !control.markerSeen() {
			t.Fatalf("control must run exactly once and be reaped: starts=%d", r.ControlStarts)
		}
	} else if r.ControlStarts != 0 || control.cmd.Process != nil {
		t.Fatal("control must not start without a verified baseline")
	}
}

// TestP07ShutdownObservation proves the shutdown observer with real TLS
// sockets, an actual control child process and controlled synchronization.
func TestP07ShutdownObservation(t *testing.T) {
	if value, ok := os.LookupEnv(p07ShutdownHelper); ok {
		p07ShutdownControlChild(t, value)
		return
	}
	// Controlled regressions use a wider budget than the real one-second case
	// because Windows loopback refusal takes about two seconds.
	const budget = 5 * time.Second
	t.Run("observer-before-control-return", func(t *testing.T) {
		backend, pool := shutdownBackend(t)
		forwarder := newShutdownForwarder(t, backend.Listener.Addr().String())
		control := newP07ShutdownControl(t, "block", backend.Close)
		q := p07ShutdownRequest(shutdownTestProbe(forwarder.listener.Addr().String(), pool), control, budget)
		observedWhileBlocked := false
		q.Observed = func(o shutdownObservation) {
			// The control child is still blocked here: it exits only after release.
			observedWhileBlocked = o.Final.rejection()
			_ = control.release.Close()
		}
		r, e := runShutdownObservation(context.Background(), q)
		if e != nil || !observedWhileBlocked || r.Observation.Final != shutdownClosed || r.ControlExit != 0 || r.ControlReturned < r.Observation.Rejection || r.Observation.Rejection > budget || r.Baseline != shutdownAccepted {
			t.Fatalf("rejection while control blocked: err=%v final=%s rejection=%v returned=%v exit=%d", e, r.Observation.Final, r.Observation.Rejection, r.ControlReturned, r.ControlExit)
		}
		if forwarder.accepted.Load() < 2 {
			t.Fatal("forwarder did not accept the rejected TCP connection")
		}
		assertShutdownJoined(t, r, control, true)
	})
	t.Run("forwarder-tcp-not-acceptance", func(t *testing.T) {
		backend, pool := shutdownBackend(t)
		forwarder := newShutdownForwarder(t, backend.Listener.Addr().String())
		probe := shutdownTestProbe(forwarder.listener.Addr().String(), pool)
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		if c := probe(ctx, ctx); c != shutdownAccepted {
			t.Fatalf("baseline product protocol: %s", c)
		}
		backend.Close()
		raw, e := net.DialTimeout("tcp", forwarder.listener.Addr().String(), budget)
		if e != nil {
			t.Fatal("forwarder must still accept TCP after backend shutdown")
		}
		_ = raw.Close()
		if c := probe(ctx, ctx); c != shutdownClosed || c == shutdownAccepted {
			t.Fatalf("TCP accept was treated as product acceptance: %s", c)
		}
	})
	t.Run("direct-refused-rejection", func(t *testing.T) {
		backend, pool := shutdownBackend(t)
		control := newP07ShutdownControl(t, "block", func() { _ = backend.Listener.Close() })
		q := p07ShutdownRequest(shutdownTestProbe(backend.Listener.Addr().String(), pool), control, budget)
		q.Observed = func(shutdownObservation) { _ = control.release.Close() }
		r, e := runShutdownObservation(context.Background(), q)
		if e != nil || r.Observation.Final != shutdownRefused || r.ControlExit != 0 {
			t.Fatalf("direct refusal: err=%v final=%s", e, r.Observation.Final)
		}
		assertShutdownJoined(t, r, control, true)
	})
	t.Run("budget-not-reset", func(t *testing.T) {
		backend, pool := shutdownBackend(t)
		control := newP07ShutdownControl(t, "return", nil)
		const short = 300 * time.Millisecond
		q := p07ShutdownRequest(shutdownTestProbe(backend.Listener.Addr().String(), pool), control, short)
		r, e := runShutdownObservation(context.Background(), q)
		if !errors.Is(e, errShutdownNotRejected) || r.Observation.Final != shutdownTimeout || r.Observation.Counts[shutdownAccepted] == 0 || r.Budget != short {
			t.Fatalf("available product must fail the budget: err=%v final=%s", e, r.Observation.Final)
		}
		// The observer stops at the original deadline whether the control
		// returned before it or not; a reset would extend past either bound.
		if r.Observation.Last > short+250*time.Millisecond || (r.ControlReturned < short && r.Observation.Last > r.ControlReturned+short) {
			t.Fatalf("observation deadline moved: last=%v returned=%v", r.Observation.Last, r.ControlReturned)
		}
		assertShutdownJoined(t, r, control, true)
	})
	t.Run("timeout-not-rejection", func(t *testing.T) {
		silent, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		held := make(chan net.Conn, 16)
		go func() {
			for {
				c, e := silent.Accept()
				if e != nil {
					close(held)
					return
				}
				held <- c
			}
		}()
		defer func() {
			_ = silent.Close()
			for c := range held {
				_ = c.Close()
			}
		}()
		_, pool := shutdownBackend(t)
		probe := shutdownTestProbe(silent.Addr().String(), pool)
		start := time.Now()
		o := observeShutdown(context.Background(), probe, start, start.Add(300*time.Millisecond))
		if o.Final != shutdownTimeout || o.Final.rejection() || o.Counts[shutdownTimeout] == 0 {
			t.Fatalf("timeout counted as rejection: %s", o.Final)
		}
		control := newP07ShutdownControl(t, "return", nil)
		q := p07ShutdownRequest(probe, control, budget)
		q.Baseline = 300 * time.Millisecond
		r, e := runShutdownObservation(context.Background(), q)
		if !errors.Is(e, errShutdownBaseline) || r.Baseline != shutdownTimeout {
			t.Fatalf("silent endpoint baseline: err=%v baseline=%s", e, r.Baseline)
		}
		assertShutdownJoined(t, r, control, false)
	})
	t.Run("cancel-not-rejection", func(t *testing.T) {
		backend, pool := shutdownBackend(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		control := newP07ShutdownControl(t, "block", cancel)
		r, e := runShutdownObservation(ctx, p07ShutdownRequest(shutdownTestProbe(backend.Listener.Addr().String(), pool), control, budget))
		if !errors.Is(e, errShutdownCancelled) || r.Observation.Final.rejection() || !r.ControlStopped {
			t.Fatalf("cancellation: err=%v final=%s stopped=%t", e, r.Observation.Final, r.ControlStopped)
		}
		assertShutdownJoined(t, r, control, true)
	})
	t.Run("bad-tls-not-baseline", func(t *testing.T) {
		backend, _ := shutdownBackend(t)
		// httptest shares one static certificate; use an independent fresh CA.
		_, _, otherPool, _ := containerProvision(t)
		control := newP07ShutdownControl(t, "return", nil)
		r, e := runShutdownObservation(context.Background(), p07ShutdownRequest(shutdownTestProbe(backend.Listener.Addr().String(), otherPool), control, budget))
		if !errors.Is(e, errShutdownBaseline) || r.Baseline != shutdownCertificate {
			t.Fatalf("wrong certificate: err=%v baseline=%s", e, r.Baseline)
		}
		assertShutdownJoined(t, r, control, false)
	})
	t.Run("wrong-protocol-not-rejection", func(t *testing.T) {
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok\n") }))
		defer plain.Close()
		_, pool := shutdownBackend(t)
		start := time.Now()
		o := observeShutdown(context.Background(), shutdownTestProbe(plain.Listener.Addr().String(), pool), start, start.Add(budget))
		if o.Final != shutdownProtocol || o.Attempts != 1 {
			t.Fatalf("non-TLS peer: %s attempts=%d", o.Final, o.Attempts)
		}
		garbage := httptest.NewUnstartedServer(nil)
		garbage.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, buffered, e := w.(http.Hijacker).Hijack()
			if e != nil {
				return
			}
			_, _ = buffered.WriteString("NOT-HTTP\r\n\r\n")
			_ = buffered.Flush()
			_ = conn.Close()
		})
		garbage.StartTLS()
		defer garbage.Close()
		garbagePool := x509.NewCertPool()
		garbagePool.AddCert(garbage.Certificate())
		start = time.Now()
		o = observeShutdown(context.Background(), shutdownTestProbe(garbage.Listener.Addr().String(), garbagePool), start, start.Add(budget))
		if o.Final != shutdownUnknown || o.Attempts != 1 {
			t.Fatalf("unknown product response: %s attempts=%d", o.Final, o.Attempts)
		}
	})
	t.Run("pre-unavailable-no-control", func(t *testing.T) {
		backend, pool := shutdownBackend(t)
		forwarder := newShutdownForwarder(t, backend.Listener.Addr().String())
		backend.Close()
		control := newP07ShutdownControl(t, "return", nil)
		r, e := runShutdownObservation(context.Background(), p07ShutdownRequest(shutdownTestProbe(forwarder.listener.Addr().String(), pool), control, budget))
		if !errors.Is(e, errShutdownBaseline) || r.Baseline != shutdownClosed {
			t.Fatalf("pre-unavailable endpoint: err=%v baseline=%s", e, r.Baseline)
		}
		assertShutdownJoined(t, r, control, false)
	})
	t.Run("control-failure-single-attempt", func(t *testing.T) {
		backend, pool := shutdownBackend(t)
		forwarder := newShutdownForwarder(t, backend.Listener.Addr().String())
		control := newP07ShutdownControl(t, "fail", backend.Close)
		r, e := runShutdownObservation(context.Background(), p07ShutdownRequest(shutdownTestProbe(forwarder.listener.Addr().String(), pool), control, budget))
		if !errors.Is(e, errShutdownControlFailed) || r.ControlExit == 0 || r.ControlStopped {
			t.Fatalf("failed control accepted: err=%v exit=%d", e, r.ControlExit)
		}
		assertShutdownJoined(t, r, control, true)
	})
	t.Run("control-start-failure", func(t *testing.T) {
		backend, pool := shutdownBackend(t)
		control := newP07ShutdownControl(t, "return", nil)
		control.cmd.Path = filepath.Join(t.TempDir(), "missing-control")
		control.cmd.Err = nil
		r, e := runShutdownObservation(context.Background(), p07ShutdownRequest(shutdownTestProbe(backend.Listener.Addr().String(), pool), control, budget))
		if !errors.Is(e, errShutdownControlStart) || r.ControlStarts != 0 || !r.Joined || r.Observation.Final.rejection() {
			t.Fatalf("control start failure: err=%v starts=%d", e, r.ControlStarts)
		}
	})
}
