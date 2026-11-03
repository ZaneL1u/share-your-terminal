package admin

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
)

type httpFixture struct {
	h        *HTTP
	ts       *httptest.Server
	a        *Account
	password string
	service  *config.Service
}

func httpSetup(t *testing.T, o HTTPOptions, store config.FileStore) httpFixture {
	t.Helper()
	return httpSetupListener(t, o, store, nil)
}
func httpSetupListener(t *testing.T, o HTTPOptions, store config.FileStore, listener net.Listener) httpFixture {
	t.Helper()
	s, path := fixture(t)
	ts := httptest.NewUnstartedServer(nil)
	if listener != nil {
		ts.Listener.Close()
		ts.Listener = listener
	}
	snapshot := s.Snapshot()
	d := snapshot.DiskValues()
	d.Server.PublicURL = "https://" + ts.Listener.Addr().String()
	d.TLS.Mode = "direct"
	d.TLS.CertificateFile = "synthetic-cert"
	d.TLS.PrivateKeyFile = "synthetic-key"
	if _, e := s.Update(context.Background(), snapshot.Revision(), snapshot.Digest(), d); e != nil {
		t.Fatal(e)
	}
	if store != nil {
		var e error
		s, e = config.Open(context.Background(), path, config.Overrides{}, store)
		if e != nil {
			t.Fatal(e)
		}
	}
	a, e := Open(context.Background(), s)
	if e != nil {
		t.Fatal(e)
	}
	password, e := a.Claim(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	h, e := NewHTTP(a, o)
	if e != nil {
		t.Fatal(e)
	}
	ts.Config = h.Server()
	if observed, ok := listener.(*deadlineListener); ok {
		ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r)
			at := observed.latest().writeDeadline()
			observed.observed <- !at.IsZero() && at.After(time.Now())
		})
	}
	if observed, ok := listener.(*cancellationListener); ok && observed.wrap != nil {
		ts.Config.Handler = observed.wrap(h)
	}
	ts.StartTLS()
	ts.Client().Timeout = 30 * time.Second
	t.Cleanup(func() { h.Close(); ts.Close(); a.Close() })
	return httpFixture{h, ts, a, password, s}
}
func httpAwait(t *testing.T, predicate func() bool) {
	t.Helper()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for !predicate() {
		select {
		case <-timer.C:
			t.Fatal("observable HTTP state deadline")
		default:
			runtime.Gosched()
		}
	}
}
func httpLoginRequest(f httpFixture, ctx context.Context, password string) *http.Request {
	raw, _ := json.Marshal(struct {
		Password string `json:"password"`
	}{password})
	req, _ := http.NewRequestWithContext(ctx, "POST", f.ts.URL+"/api/login", strings.NewReader(string(raw)))
	req.Header.Set("Origin", f.ts.URL)
	req.Header.Set("Content-Type", "application/json")
	return req
}
func httpResult(client *http.Client, req *http.Request) (int, error) {
	res, e := client.Do(req)
	if e != nil {
		return 0, e
	}
	defer res.Body.Close()
	_, e = io.Copy(io.Discard, res.Body)
	return res.StatusCode, e
}
func partialLogin(t *testing.T, f httpFixture) net.Conn {
	t.Helper()
	transport := f.ts.Client().Transport.(*http.Transport)
	conn, e := tls.Dial("tcp", f.ts.Listener.Addr().String(), transport.TLSClientConfig.Clone())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { conn.Close() })
	body, _ := json.Marshal(struct {
		Password string `json:"password"`
	}{f.password})
	prefix := `{"password":"`
	_, e = fmt.Fprintf(conn, "POST /api/login HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", f.ts.Listener.Addr().String(), f.ts.URL, len(body), prefix)
	if e != nil {
		t.Fatal(e)
	}
	return conn
}
func TestHTTPRealTLSCancelAndClose(t *testing.T) {
	for _, kind := range []string{"client-cancel", "owner-close", "request-deadline"} {
		t.Run(kind, func(t *testing.T) {
			timeout := 30 * time.Second
			if kind == "request-deadline" {
				timeout = 3 * time.Second
			}
			f := httpSetup(t, HTTPOptions{MaxHashes: 1, MaxRequests: 2, AttemptsPerMinute: 32, RequestTimeout: timeout}, nil)
			conn := partialLogin(t, f)
			httpAwait(t, func() bool { return len(f.h.hashes) == 1 })
			if kind != "request-deadline" {
				code, e := httpResult(f.ts.Client(), httpLoginRequest(f, context.Background(), f.password))
				if e != nil || code != 429 {
					t.Fatal("stalled body bypassed hash budget", code, e)
				}
			}
			started := time.Now()
			if kind == "client-cancel" {
				conn.Close()
			} else if kind == "owner-close" {
				joined := make(chan struct{})
				go func() { f.h.Close(); close(joined) }()
				select {
				case <-joined:
				case <-time.After(2 * time.Second):
					t.Fatal("Close failed to abort actual stalled TLS body")
				}
			}
			httpAwait(t, func() bool { f.h.mu.Lock(); defer f.h.mu.Unlock(); return f.h.requests == 0 && len(f.h.hashes) == 0 })
			limit := 2 * time.Second
			if kind == "request-deadline" {
				limit = 4 * time.Second
			}
			if time.Since(started) > limit {
				t.Fatal("cancel/deadline retained admission")
			}
			if kind != "owner-close" {
				code, e := httpResult(f.ts.Client(), httpLoginRequest(f, context.Background(), f.password))
				if e != nil || code != 200 {
					t.Fatal("cancellation did not release admission", code, e)
				}
			}
		})
	}
}
func TestHTTPRealHashConcurrencyAndCancellation(t *testing.T) {
	f := httpSetup(t, HTTPOptions{MaxHashes: 2, AttemptsPerMinute: 32}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		code int
		e    error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, c := range []context.Context{ctx, context.Background()} {
		wg.Go(func() {
			<-start
			code, e := httpResult(f.ts.Client(), httpLoginRequest(f, c, f.password))
			results <- result{code, e}
		})
	}
	close(start)
	httpAwait(t, func() bool { return len(f.a.hasher.gate) == 2 })
	code, e := httpResult(f.ts.Client(), httpLoginRequest(f, context.Background(), f.password))
	if e != nil || code != 429 {
		t.Fatal("global actual hash concurrency", code, e)
	}
	cancel()
	wg.Wait()
	close(results)
	success, canceled := 0, 0
	for r := range results {
		if r.e != nil {
			canceled++
		} else if r.code == 200 {
			success++
		} else {
			t.Fatal("unexpected hash outcome", r.code)
		}
	}
	if success != 1 || canceled != 1 {
		t.Fatal("real hashing cancel/success outcomes")
	}
	httpAwait(t, func() bool { return len(f.h.hashes) == 0 && len(f.a.hasher.gate) == 0 })
	wrong, _ := RandomPassword()
	code, e = httpResult(f.ts.Client(), httpLoginRequest(f, context.Background(), wrong))
	if e != nil || code != 401 {
		t.Fatal("failed hash outcome", code, e)
	}
	code, e = httpResult(f.ts.Client(), httpLoginRequest(f, context.Background(), f.password))
	if e != nil || code != 200 {
		t.Fatal("success/failure/cancel hash release", code, e)
	}
}

type blockedCommit struct {
	config.OSStore
	mu               sync.Mutex
	entered, release chan struct{}
}

func (s *blockedCommit) Replace(from, to string) error {
	s.mu.Lock()
	entered, release := s.entered, s.release
	s.mu.Unlock()
	if entered != nil {
		close(entered)
		<-release
	}
	return s.OSStore.Replace(from, to)
}
func TestHTTPInflightOldPasswordCannotPublish(t *testing.T) {
	store := &blockedCommit{}
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 32}, store)
	next, _ := RandomPassword()
	store.mu.Lock()
	store.entered = make(chan struct{})
	store.release = make(chan struct{})
	entered, release := store.entered, store.release
	store.mu.Unlock()
	reset := make(chan error, 1)
	go func() { _, e := f.a.Reset(context.Background(), next); reset <- e }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("reset commit barrier")
	}
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	login := make(chan int, 1)
	go func() {
		code, e := httpResult(f.ts.Client(), httpLoginRequest(f, context.Background(), f.password))
		if e != nil {
			login <- 0
		} else {
			login <- code
		}
	}()
	httpAwait(t, func() bool { return len(f.a.hasher.gate) > 0 })
	httpAwait(t, func() bool { return len(f.a.hasher.gate) == 0 && len(f.h.hashes) == 1 })
	close(release)
	released = true
	if e := <-reset; e != nil {
		t.Fatal(e)
	}
	select {
	case code := <-login:
		if code != 401 {
			t.Fatal("old in-flight password published login", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("old login not joined")
	}
	f.h.mu.Lock()
	count := len(f.h.logins)
	f.h.mu.Unlock()
	if count != 0 {
		t.Fatal("stale token retained")
	}
	code, e := httpResult(f.ts.Client(), httpLoginRequest(f, context.Background(), next))
	if e != nil || code != 200 {
		t.Fatal("new password after race", code, e)
	}
}
func TestHTTPBoundariesAndDigests(t *testing.T) {
	f := httpSetup(t, HTTPOptions{MaxLogins: 1, AttemptsPerMinute: 32}, nil)
	res, e := f.ts.Client().Do(httpLoginRequest(f, context.Background(), f.password))
	if e != nil {
		t.Fatal(e)
	}
	var reply struct {
		CSRF string `json:"csrf_token"`
	}
	if json.NewDecoder(res.Body).Decode(&reply) != nil {
		t.Fatal("response")
	}
	res.Body.Close()
	token := res.Cookies()[0].Value
	sum := sha256.Sum256([]byte(token))
	csrfSum := sha256.Sum256([]byte(reply.CSRF))
	f.h.mu.Lock()
	entry, exists := f.h.logins[sum]
	count := len(f.h.logins)
	f.h.mu.Unlock()
	if !exists || count != 1 || entry.csrf != csrfSum {
		t.Fatal("digest-only token/CSRF memory")
	}
	for _, remote := range []string{"not-an-ip:123", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "[fe80::1%interface]:123"} {
		req := httptest.NewRequest("POST", f.ts.URL+"/api/login", strings.NewReader(`{}`))
		req.RemoteAddr = remote
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Origin", f.ts.URL)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Fatal("unvalidated source")
		}
	}
	// Header limits are exercised over an actual TLS HTTP request, not a recorder.
	req := httpLoginRequest(f, context.Background(), f.password)
	req.Header.Set("X-Padding", strings.Repeat("x", maxHeaders))
	code, e := httpResult(f.ts.Client(), req)
	if e != nil || code != 403 {
		t.Fatal("actual header budget", code, e)
	}
	for _, opts := range []HTTPOptions{{MaxRequests: -1}, {MaxHashes: 3}, {MaxLogins: 65537}, {MaxSources: 65537}, {AttemptsPerMinute: 65537}, {RequestTimeout: 2 * time.Minute}} {
		if h, e := NewHTTP(f.a, opts); e == nil {
			h.Close()
			t.Fatal("unbounded options")
		}
	}
	s := f.service.Snapshot()
	d := s.DiskValues()
	d.TLS.Mode = "reverse_proxy"
	if _, e := f.service.Update(context.Background(), s.Revision(), s.Digest(), d); e != nil {
		t.Fatal(e)
	}
	if h, e := NewHTTP(f.a, HTTPOptions{}); e == nil {
		h.Close()
		t.Fatal("unverified reverse proxy mode accepted")
	}
}
func TestHTTPSourceBucketBoundedMonotonic(t *testing.T) {
	clock := clocktest.New()
	f := httpSetup(t, HTTPOptions{Clock: clock, MaxSources: 1, AttemptsPerMinute: 2}, nil)
	req := httpLoginRequest(f, context.Background(), f.password)
	req.RemoteAddr = "[::ffff:127.0.0.1]:1234"
	a, ok := sourceOf(req)
	if !ok {
		t.Fatal("mapped source")
	}
	req.RemoteAddr = "127.0.0.1:5678"
	b, ok := sourceOf(req)
	if !ok || a != b {
		t.Fatal("port/mapped address limit bypass")
	}
	if !f.h.charge(a) || !f.h.charge(a) || f.h.charge(a) {
		t.Fatal("burst")
	}
	clock.Advance(15 * time.Second)
	if f.h.charge(a) {
		t.Fatal("partial token refill")
	}
	clock.Advance(15 * time.Second)
	if !f.h.charge(a) || f.h.charge(a) {
		t.Fatal("refill")
	}
	req.RemoteAddr = "127.0.0.2:1"
	other, _ := sourceOf(req)
	if !f.h.charge(other) || len(f.h.sources) != 1 {
		t.Fatal("full source table refused a new source or grew past its bound")
	}
	f.h.mu.Lock()
	count := len(f.h.sources)
	f.h.mu.Unlock()
	if count != 1 {
		t.Fatal("source memory bound")
	}
}
func TestHTTPLogoutStrictEmptyBody(t *testing.T) {
	// Flat DTO token parsing rejects invalid object types and duplicate keys
	// before typed decoding, including escape-equivalent duplicate names.
	for _, body := range []string{"{\"password\":\"\xff\"}", `{"password":"x","\u0070assword":"y"}`, `{"Password":"x"}`, `{"password":null}`, `{"password":"x"} []`, strings.Repeat(" ", maxBody+1) + `{"password":"x"}`} {
		req := httptest.NewRequest("POST", "https://relay.example/api/login", strings.NewReader(body))
		w := httptest.NewRecorder()
		req.Body = http.MaxBytesReader(w, req.Body, maxBody)
		if _, e := readFields(w, req, "password"); e == nil {
			t.Fatal("closed JSON rejection")
		}
	}
	// Real raw HTTP preserves escaped routes without a ServeMux redirect.
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 32}, nil)
	conn, e := tls.Dial("tcp", f.ts.Listener.Addr().String(), f.ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone())
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /api/%%6cogin HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}", f.ts.Listener.Addr().String(), f.ts.URL)
	res, e := http.ReadResponse(bufio.NewReader(conn), nil)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("escaped fixed path accepted")
	}
}

func TestHTTPPreHeaderSocketsBounded(t *testing.T) {
	f := httpSetup(t, HTTPOptions{MaxRequests: 2, AttemptsPerMinute: 32}, nil)
	first, e := net.Dial("tcp", f.ts.Listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer first.Close()
	second, e := net.Dial("tcp", f.ts.Listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	httpAwait(t, func() bool { f.h.mu.Lock(); defer f.h.mu.Unlock(); return len(f.h.connections) == 2 })
	third, e := net.Dial("tcp", f.ts.Listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer third.Close()
	if e = third.SetReadDeadline(time.Now().Add(2 * time.Second)); e != nil {
		t.Fatal(e)
	}
	var one [1]byte
	if _, e = third.Read(one[:]); e == nil {
		t.Fatal("unbounded pre-header admission")
	} else if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
		t.Fatal("excess pre-header socket retained")
	}
	first.Close()
	second.Close()
	httpAwait(t, func() bool { f.h.mu.Lock(); defer f.h.mu.Unlock(); return len(f.h.connections) == 0 })
	code, e := httpResult(f.ts.Client(), httpLoginRequest(f, context.Background(), f.password))
	if e != nil || code != 200 {
		t.Fatal("pre-header release", code, e)
	}
}

// deadlineSocket observes the actual net.Conn under TLS without replacing its
// I/O or cancellation behavior. It retains just the latest write deadline.
type deadlineSocket struct {
	net.Conn
	mu    sync.Mutex
	write time.Time
}

func (c *deadlineSocket) SetWriteDeadline(at time.Time) error {
	c.mu.Lock()
	c.write = at
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(at)
}
func (c *deadlineSocket) writeDeadline() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.write }

type deadlineListener struct {
	net.Listener
	mu       sync.Mutex
	socket   *deadlineSocket
	observed chan bool
}

func (l *deadlineListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	observed := &deadlineSocket{Conn: c}
	l.mu.Lock()
	l.socket = observed
	l.mu.Unlock()
	return observed, nil
}
func (l *deadlineListener) latest() *deadlineSocket {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.socket
}
func TestHTTPWriteDeadlineSurvivesUntilServerFlush(t *testing.T) {
	raw, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	listener := &deadlineListener{Listener: raw, observed: make(chan bool, 1)}
	f := httpSetupListener(t, HTTPOptions{AttemptsPerMinute: 32}, nil, listener)
	// The helper installs the observer before StartTLS: the boundary is after
	// the real handler returns, before net/http.finishRequest flushes.

	code, e := httpResult(f.ts.Client(), httpLoginRequest(f, context.Background(), f.password))
	if e != nil || code != 200 {
		t.Fatal("real TLS response", code, e)
	}
	select {
	case bounded := <-listener.observed:
		if !bounded {
			t.Fatal("write deadline cleared before actual TLS response flush")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("handler-return observation missing")
	}
}

func TestAccountEpochRollbackRejected(t *testing.T) {
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 100}, nil)
	response, e := f.ts.Client().Do(httpLoginRequest(f, context.Background(), f.password))
	if e != nil {
		t.Fatal(e)
	}
	cookies := response.Cookies()
	response.Body.Close()
	if response.StatusCode != 200 || len(cookies) != 1 {
		t.Fatal("login")
	}
	original := f.service.Snapshot().DiskValues().Admin
	if _, e = f.a.Reset(context.Background(), "synthetic-new-password-012345"); e != nil {
		t.Fatal(e)
	}
	s := f.service.Snapshot()
	d := s.DiskValues()
	d.Admin = original
	if _, e = f.a.UpdateConfig(context.Background(), s.Revision(), s.Digest(), d); e == nil {
		t.Fatal("account epoch restored")
	}
	r, _ := http.NewRequest("GET", f.ts.URL+"/api/config", nil)
	r.Header.Set("Origin", f.ts.URL)
	r.AddCookie(cookies[0])
	response, e = f.ts.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 401 {
		t.Fatal("old cookie resurrected")
	}
}

func TestConfigDTOPersistedOverrides(t *testing.T) {
	writer, path := fixture(t)
	s := writer.Snapshot()
	d := s.DiskValues()
	d.TLS.Mode = "direct"
	d.TLS.CertificateFile = "synthetic-cert"
	d.TLS.PrivateKeyFile = "synthetic-key"
	if _, e := writer.Update(context.Background(), s.Revision(), s.Digest(), d); e != nil {
		t.Fatal(e)
	}
	writer, e := config.Open(context.Background(), path, config.Overrides{CLI: map[string]string{"lang": "en"}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	account, e := Open(context.Background(), writer)
	if e != nil {
		t.Fatal(e)
	}
	defer account.Close()
	h, e := NewHTTP(account, HTTPOptions{})
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	response := httptest.NewRecorder()
	h.configResponse(response)
	var dto struct {
		Persisted struct {
			Language string `json:"language"`
		} `json:"persisted"`
		Effective struct {
			Language string `json:"language"`
		} `json:"effective"`
	}
	if json.Unmarshal(response.Body.Bytes(), &dto) != nil || dto.Persisted.Language != "auto" || dto.Effective.Language != "en" {
		t.Fatal("overrides leaked into persisted DTO")
	}
}

// cancellationSocket makes the existing socket deadline race observable. It
// never invents a transport error: an expired deadline must reach the real TLS
// read and cancel net/http's actual connection context before cleanup proceeds.
type cancellationSocket struct {
	net.Conn
	mu          sync.Mutex
	request     context.Context
	pending     bool
	expired     int
	readStarted chan struct{}
}

func (c *cancellationSocket) Read(p []byte) (int, error) {
	c.mu.Lock()
	c.pending = true
	c.mu.Unlock()
	select {
	case c.readStarted <- struct{}{}:
	default:
	}
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.pending = false
	c.mu.Unlock()
	return n, err
}
func (c *cancellationSocket) SetReadDeadline(at time.Time) error {
	err := c.Conn.SetReadDeadline(at)
	c.mu.Lock()
	ctx, pending := c.request, c.pending
	force := !at.IsZero() && !at.After(time.Now()) && ctx != nil && pending
	if force {
		c.expired++
	}
	c.mu.Unlock()
	if force {
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
			return fmt.Errorf("socket cancellation observation deadline")
		}
	}
	return err
}

// waitPending observes socket progress without calling testing.Fatal from a
// server goroutine. The handler reports this bounded result to its test owner.
func (c *cancellationSocket) waitPending(ctx context.Context) bool {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		c.mu.Lock()
		pending := c.pending
		c.mu.Unlock()
		if pending {
			return true
		}
		select {
		case <-c.readStarted:
		case <-ctx.Done():
			return false
		case <-timer.C:
			return false
		}
	}
}

type cancellationListener struct {
	net.Listener
	mu     sync.Mutex
	socket *cancellationSocket
	wrap   func(*HTTP) http.Handler
}

func (l *cancellationListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	s := &cancellationSocket{Conn: c, readStarted: make(chan struct{}, 1)}
	l.mu.Lock()
	l.socket = s
	l.mu.Unlock()
	return s, nil
}
func (l *cancellationListener) latest() *cancellationSocket {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.socket
}

func TestHTTPRealTLSConsumedMalformedBodyReuse(t *testing.T) {
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 32}, nil)
	var connection net.Conn
	for index, test := range []struct {
		body string
		want int
	}{
		{`{"password":"` + f.password + `"}`, http.StatusOK},
		{`{"password":"` + f.password + `"}`, http.StatusOK},
		{`{"password":`, http.StatusBadRequest},
		{`{"password":"` + f.password + `"}`, http.StatusOK},
	} {
		req := httpLoginRequest(f, context.Background(), "unused-synthetic")
		req.Body = io.NopCloser(strings.NewReader(test.body))
		req.ContentLength = int64(len(test.body))
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			if connection == nil {
				connection = info.Conn
			} else if index < 3 && (connection != info.Conn || !info.Reused) {
				t.Error("consumed-body connection not reused")
			} else if index == 3 && (connection == info.Conn || info.Reused) {
				t.Error("refused malformed-body connection reused")
			}
		}}))
		res, err := f.ts.Client().Do(req)
		if err != nil {
			t.Fatal("consumed-body TLS request failed")
		}
		body, readErr := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
		closeErr := res.Body.Close()
		if res.StatusCode != test.want || readErr != nil || closeErr != nil || len(body) == 0 || len(body) > maxBody {
			t.Fatalf("consumed-body response status=%d want=%d bytes=%d read_error=%t close_error=%t", res.StatusCode, test.want, len(body), readErr != nil, closeErr != nil)
		}
		httpAwait(t, func() bool { f.h.mu.Lock(); defer f.h.mu.Unlock(); return f.h.requests == 0 && len(f.h.hashes) == 0 })
	}
}

// F1: a full source table evicts the least-penalised bucket so many addresses
// cannot lock out a new source, while an exhausted source keeps its limit.
func TestHTTPSourceTableEvictsFullestBucket(t *testing.T) {
	f := httpSetup(t, HTTPOptions{Clock: clocktest.New(), MaxSources: 2, AttemptsPerMinute: 2}, nil)
	exhausted, fresh, newcomer := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	if !f.h.charge(exhausted) || !f.h.charge(exhausted) || f.h.charge(exhausted) {
		t.Fatal("burst")
	}
	if !f.h.charge(fresh) {
		t.Fatal("second source")
	}
	if !f.h.charge(newcomer) {
		t.Fatal("full table refused a new source")
	}
	f.h.mu.Lock()
	_, keptExhausted := f.h.sources[exhausted]
	_, keptFresh := f.h.sources[fresh]
	count := len(f.h.sources)
	f.h.mu.Unlock()
	if count != 2 || !keptExhausted || keptFresh {
		t.Fatal("evicted the wrong bucket")
	}
	if f.h.charge(exhausted) {
		t.Fatal("exhausted source regained tokens through eviction")
	}
}

// F2: a full login table drops the oldest login instead of refusing everyone.
func TestHTTPLoginTableEvictsOldest(t *testing.T) {
	f := httpSetup(t, HTTPOptions{MaxLogins: 2, AttemptsPerMinute: 32}, nil)
	var tokens []string
	for range 3 {
		res, e := f.ts.Client().Do(httpLoginRequest(f, context.Background(), f.password))
		if e != nil || res.StatusCode != 200 {
			t.Fatal("login with a full table", e)
		}
		res.Body.Close()
		tokens = append(tokens, res.Cookies()[0].Value)
	}
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	_, first := f.h.logins[sha256.Sum256([]byte(tokens[0]))]
	_, second := f.h.logins[sha256.Sum256([]byte(tokens[1]))]
	_, third := f.h.logins[sha256.Sum256([]byte(tokens[2]))]
	if len(f.h.logins) != 2 || first || !second || !third {
		t.Fatal("did not evict exactly the oldest login")
	}
}
