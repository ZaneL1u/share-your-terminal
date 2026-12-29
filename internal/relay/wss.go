package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"golang.org/x/crypto/ssh"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/coder/websocket"
)

// gatewayAuthTries bounds public-key attempts per gateway connection.
const gatewayAuthTries = 6

// ErrSettings identifies validated settings unsupported by this transport version.
var ErrSettings = errors.New("relay transport settings unsupported")

type sourceRate struct {
	start time.Time
	count uint64
}

// Service exposes verified target registration, mounted management and minimal health. It has no
// session-management API or logging. Close joins all upgraded handlers.
type Service struct {
	httpSockets                                      map[net.Conn]bool
	authority                                        *Authority
	clock                                            lifecycle.Clock
	pool                                             *protocol.Pool
	gatewayConfig                                    *ssh.ServerConfig
	gateways                                         map[net.Conn]struct{}
	settings                                         config.Document
	transport                                        *config.TransportPolicy
	readiness                                        func() bool
	admissionRates                                   func() (uint64, uint64)
	management                                       http.Handler
	launch                                           http.Handler
	knownHosts                                       []byte
	managementMounted, managementFailed, httpStarted bool
	mu                                               sync.Mutex
	closed                                           bool
	pending                                          int
	rates                                            map[string]sourceRate
	conns                                            map[*websocket.Conn]struct{}
	wg                                               sync.WaitGroup
	ctx                                              context.Context
	cancel                                           context.CancelFunc
	// applyMu orders ApplyConfig callers (the follower and direct admin
	// pushes); appliedRevision is the newest configuration revision applied.
	applyMu         sync.Mutex
	applied         bool
	appliedRevision uint64
}

// NewService is the legacy direct-TLS-only constructor.
// Deprecated: use NewDirectService or strict NewConfiguredService explicitly.
func NewService(d config.Document, i Infrastructure) (*Service, error) { return NewDirectService(d, i) }

// NewDirectService owns a direct-TLS handler, independent of the document's
// deployment default. A real TLS listener must supply its certificate.
func NewDirectService(d config.Document, i Infrastructure) (*Service, error) {
	return newServiceWithClock(d, i, nil, false)
}

// NewServiceWithClock is the legacy direct-TLS-only timing constructor.
// Deprecated: use NewConfiguredServiceWithClock for deployment configuration.
func NewServiceWithClock(d config.Document, i Infrastructure, clock lifecycle.Clock) (*Service, error) {
	return newServiceWithClock(d, i, clock, false)
}

// NewConfiguredService strictly honors deployment mode and proxy CIDRs without
// fallback. Production server assembly must use this constructor.
func NewConfiguredService(d config.Document, i Infrastructure) (*Service, error) {
	return NewConfiguredServiceWithClock(d, i, nil)
}

// NewConfiguredServiceWithClock injects network timing, never authorization expiry.
func NewConfiguredServiceWithClock(d config.Document, i Infrastructure, clock lifecycle.Clock) (*Service, error) {
	return newServiceWithClock(d, i, clock, true)
}

func newServiceWithClock(d config.Document, i Infrastructure, clock lifecycle.Clock, configured bool) (*Service, error) {
	if clock == nil {
		clock = lifecycle.RealClock{}
	}
	if d.Validate() != nil || d.Limits.MaxConnectionsPerSession > protocol.MaxStreams || d.Limits.RelayBufferBytes < protocol.MinimumRelayBuffer {
		return nil, ErrSettings
	}
	var policy *config.TransportPolicy
	var e error
	if configured {
		policy, e = config.NewTransportPolicy(d)
	} else {
		policy, e = config.NewDirectTransportPolicy(d)
	}
	if e != nil {
		return nil, ErrSettings
	}
	a, e := NewAuthority(i, AuthLimits{int(d.Limits.MaxSessions), int(d.Limits.MaxInvitations), uint32(d.Limits.MaxConnectionsPerSession)})
	if e != nil {
		return nil, e
	}
	channelCap := d.Limits.MaxConnectionsPerSession * d.Limits.MaxChannelsPerConnection
	if channelCap > protocol.MaxTargetChannels {
		channelCap = protocol.MaxTargetChannels
	}
	a.configureReports(clock, uint32(channelCap))
	a.SetHelpers(d)
	a.SetRequireInvitation(d.Registration.RequireInvitation)
	signer, e := ssh.NewSignerFromKey(i.Gateway)
	if e != nil {
		return nil, e
	}
	// The helper known_hosts holds platform public keys only and is fixed for
	// this process. Without a host CA it is unavailable rather than partial.
	var knownHosts []byte
	if i.HostCA != nil {
		if knownHosts, e = i.KnownHosts(d.Server.SSHAdvertiseHost, d.Server.SSHAdvertisePort); e != nil {
			a.Close()
			return nil, ErrSettings
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	// Only enabled helper keys authenticate, under any username. Six tries
	// match the OpenSSH default, so a standard client offering several agent
	// keys before the registered one is not disconnected; each try remains
	// a public-key attempt and the per-source login rate still applies.
	gatewayConfig := &ssh.ServerConfig{MaxAuthTries: gatewayAuthTries, PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		return a.candidate(key)
	}}
	gatewayConfig.AddHostKey(signer)
	return &Service{clock: clock, pool: protocol.NewPool(uint64(d.Limits.RelayBufferBytes)), gatewayConfig: gatewayConfig, knownHosts: knownHosts, gateways: map[net.Conn]struct{}{}, httpSockets: map[net.Conn]bool{}, authority: a, settings: d, transport: policy, rates: map[string]sourceRate{}, conns: map[*websocket.Conn]struct{}{}, ctx: ctx, cancel: cancel}, nil
}

// Authority is for the trusted in-process/local issuer, never an HTTP response.
func (s *Service) Authority() *Authority    { return s.authority }
func (s *Service) admit(source string) bool { return s.admitKind(source, false) }
func (s *Service) admitKind(source string, login bool) bool {
	registration, logins := s.settings.Limits.MaxRegistrationAttemptsPerMinutePerSource, s.settings.Limits.MaxLoginAttemptsPerMinutePerSource
	// The hook is read under mu but called outside it: it reads committed
	// configuration and must not run while admission state is locked.
	s.mu.Lock()
	rates := s.admissionRates
	s.mu.Unlock()
	if rates != nil {
		registration, logins = rates()
	}
	limit := registration
	if login {
		source = "login:" + source
		limit = logins
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.pending >= int(s.settings.Limits.MaxPendingHandshakes) {
		return false
	}
	now := s.clock.Now()
	for k, v := range s.rates {
		if now.Sub(v.start) >= time.Minute {
			delete(s.rates, k)
		}
	}
	r, ok := s.rates[source]
	if !ok {
		if len(s.rates) >= int(s.settings.Limits.MaxPendingHandshakes+s.settings.Limits.MaxSessions) && !s.evictRate(registration, logins) {
			return false
		}
		r.start = now
	}
	if r.count >= limit {
		return false
	}
	r.count++
	s.rates[source] = r
	s.pending++
	s.wg.Add(1)
	return true
}

// evictRate makes room in a full admission table so that sources holding it
// cannot refuse every new source, including recovering targets and helper
// gateway logins (review F3). The caller holds s.mu and has already pruned expired
// windows. It drops the entry with the most attempts left in its window, ties
// broken by the oldest window, because that entry carries the least limiting
// state; exhausted sources stay limited while any less-used entry exists. The
// table cap, and so its memory bound, is unchanged.
func (s *Service) evictRate(registration, logins uint64) bool {
	victim, best, oldest, found := "", uint64(0), time.Time{}, false
	for k, v := range s.rates {
		limit := registration
		if strings.HasPrefix(k, "login:") {
			limit = logins
		}
		left := uint64(0)
		if v.count < limit {
			left = limit - v.count
		}
		if !found || left > best || left == best && (v.start.Before(oldest) || v.start.Equal(oldest) && k < victim) {
			victim, best, oldest, found = k, left, v.start, true
		}
	}
	if found {
		delete(s.rates, victim)
	}
	return found
}

func (s *Service) releasePending() { s.mu.Lock(); s.pending--; s.mu.Unlock() }

// managementPath reports the routes owned by the mounted admin handler: the
// page, its embedded build assets and the management API. The handler itself
// decides which names under /assets/ exist; everything else here never
// reaches management.
func managementPath(p string) bool {
	return p == "/" || strings.HasPrefix(p, "/assets/") || strings.HasPrefix(p, "/api/")
}

// ServeHTTP accepts only the fixed TLS GET Upgrade and default-denies Origin.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.httpStarted = true
	management, failed := s.management, s.managementFailed || s.closed
	s.mu.Unlock()
	if managementPath(r.URL.Path) {
		if management == nil || failed {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		management.ServeHTTP(w, r)
		return
	}
	if r.URL.Path == "/health" || r.URL.Path == "/live" {
		s.serveHealth(w, r)
		return
	}
	if r.URL.Path == KnownHostsPath {
		s.serveKnownHosts(w, r)
		return
	}
	if launchPath(r.URL.Path) {
		s.serveLaunch(w, r)
		return
	}
	// Only target registration upgrades here. Helpers reach the SSH gateway
	// directly with standard OpenSSH; the retired /v1/controller WSS helper
	// ingress is refused like any other unknown path.
	if r.URL.Path != "/v1/target" || r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery || len(r.Header.Values("Origin")) != 0 {
		http.Error(w, "refused", http.StatusForbidden)
		return
	}
	subprotocol := protocol.Subprotocol
	protocols := strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",")
	if len(protocols) != 1 || protocols[0] != subprotocol {
		http.Error(w, "refused", http.StatusBadRequest)
		return
	}
	source, e := s.transport.Verify(r, true)
	if e != nil {
		http.Error(w, "refused", http.StatusForbidden)
		return
	}
	if !s.admitKind(source.String(), false) {
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	defer s.wg.Done()
	pending := true
	defer func() {
		if pending {
			s.releasePending()
		}
	}()
	c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{subprotocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return
	}
	defer c.CloseNow()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.conns, c); s.mu.Unlock() }()
	ctx, cancel := lifecycle.WithTimeout(s.ctx, s.clock, s.settings.Session.UnauthenticatedHandshakeTimeout.Duration())
	defer cancel()
	c.SetReadLimit(protocol.MaxControl + 16)
	f, e := readFrame(ctx, c)
	if e != nil || f.Type != protocol.HELLO {
		safeClose(c, websocket.StatusProtocolError)
		return
	}
	action, e := protocol.ParseHello(f.Payload)
	if e != nil {
		safeClose(c, websocket.StatusProtocolError)
		return
	}
	attempt, e := s.authority.Begin(action)
	if e != nil {
		safeClose(c, websocket.StatusPolicyViolation)
		return
	}
	if writeFrame(ctx, c, protocol.CHALLENGE, protocol.EncodeChallenge(attempt.Challenge())) != nil {
		return
	}
	f, e = readFrame(ctx, c)
	if e != nil || f.Type != protocol.AUTH {
		safeClose(c, websocket.StatusProtocolError)
		return
	}
	if action == protocol.Register {
		_, e = protocol.ParseRegister(f.Payload)
	} else {
		_, _, e = protocol.ParseRecover(f.Payload)
	}
	if e != nil {
		safeClose(c, websocket.StatusProtocolError)
		return
	}
	accepted, owner, e := attempt.authenticate(f.Payload, r.Header.Get(protocol.HelperNameHeader) == "1")
	if e != nil {
		if errors.Is(e, ErrOwnerBusy) {
			safeClose(c, websocket.StatusTryAgainLater)
			return
		}
		if errors.Is(e, ErrInvitationRequired) {
			safeClose(c, websocket.StatusCode(protocol.InvitationRequiredStatus))
			return
		}
		safeClose(c, websocket.StatusPolicyViolation)
		return
	}
	defer owner.Close()
	mux, e := protocol.NewMux(s.ctx, c, protocol.MuxOptions{Clock: s.clock, ReceiveReport: owner.receiveReport, ObserveData: owner.observeData, Initiator: true, MaxStreams: int(s.settings.Limits.MaxConnectionsPerSession), Heartbeat: s.settings.Session.HeartbeatInterval.Duration(), Failure: s.settings.Session.TransportFailureTimeout.Duration(), Pool: s.pool})
	if e != nil {
		safeClose(c, websocket.StatusInternalError)
		return
	}
	if !owner.attach(mux) {
		go mux.Run()
		mux.Close()
		return
	}
	body, e := protocol.EncodeAccept(accepted)
	if e != nil || writeFrame(ctx, c, protocol.ACCEPT, body) != nil {
		go mux.Run()
		mux.Close()
		return
	}
	s.releasePending()
	pending = false
	cancel()

	mux.Run()

}
func safeClose(c *websocket.Conn, status websocket.StatusCode) { _ = c.Close(status, "") }
func readFrame(ctx context.Context, c *websocket.Conn) (protocol.Frame, error) {
	kind, b, e := c.Read(ctx)
	if e != nil {
		return protocol.Frame{}, e
	}
	if kind != websocket.MessageBinary {
		return protocol.Frame{}, protocol.ErrProtocol
	}
	return protocol.Decode(b)
}
func writeFrame(ctx context.Context, c *websocket.Conn, kind byte, payload []byte) error {
	b, e := protocol.Encode(protocol.Frame{Type: kind, Payload: payload})
	if e != nil {
		return e
	}
	return c.Write(ctx, websocket.MessageBinary, b)
}

// Close cancels and joins admitted transports, including pending handshakes.
func (s *Service) Close() {
	s.mu.Lock()
	s.closed = true
	s.cancel()
	native := make([]net.Conn, 0, len(s.gateways))
	for c := range s.httpSockets {
		native = append(native, c)
	}
	for c := range s.gateways {
		native = append(native, c)
	}
	conns := make([]*websocket.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range native {
		_ = c.Close()
	}
	for _, c := range conns {
		_ = c.CloseNow()
	}
	s.wg.Wait()
	s.authority.Close()
}

// HTTPServer preserves socket admission and bounded header parsing. Direct mode
// uses its certificate; proxy mode is served as HTTP by the assembled owner.
func (s *Service) HTTPServer(cert tls.Certificate) *http.Server {
	s.mu.Lock()
	s.httpStarted = true
	s.mu.Unlock()
	return &http.Server{Addr: s.settings.Server.HTTPListen, Handler: s, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, ConnState: s.httpState, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{cert}}, ReadHeaderTimeout: s.settings.Session.UnauthenticatedHandshakeTimeout.Duration(), IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0)}
}

// TransportUsage returns bounded reservations and live mux stream count.
func (s *Service) TransportUsage() (uint64, int) { return s.pool.Usage() }

// httpState bounds production sockets before TLS/header parsing, and shares the
// pending-handshake cap with admitted target/native/controller handshakes.
// Hijacking transfers ownership to ServeHTTP; idle HTTP sockets re-acquire a slot.
func (s *Service) httpState(c net.Conn, state http.ConnState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, exists := s.httpSockets[c]
	switch state {
	case http.StateNew:
		if s.closed || len(s.httpSockets) >= int(s.settings.Limits.MaxPendingHandshakes) || s.pending >= int(s.settings.Limits.MaxPendingHandshakes) {
			_ = c.Close()
			return
		}
		s.httpSockets[c] = true
		s.pending++
		s.wg.Add(1)
	case http.StateActive:
		if exists && held {
			s.pending--
			s.httpSockets[c] = false
		}
	case http.StateIdle:
		if exists && !held {
			if s.closed || s.pending >= int(s.settings.Limits.MaxPendingHandshakes) {
				_ = c.Close()
				return
			}
			s.pending++
			s.httpSockets[c] = true
		}
	case http.StateHijacked, http.StateClosed:
		if exists {
			if held {
				s.pending--
			}
			delete(s.httpSockets, c)
			s.wg.Done()
		}
	}
}

// UpdateRegistration applies one committed configuration's registration policy
// to new registrations only; admitted routes and their recoveries are untouched.
func (s *Service) UpdateRegistration(d config.Document) {
	s.authority.SetRequireInvitation(d.Registration.RequireInvitation)
}

// SetAdmissionRates supplies committed hot caps; existing streams remain untouched.
// It may be called while listeners already serve: later admissions use it.
func (s *Service) SetAdmissionRates(rates func() (uint64, uint64)) {
	s.mu.Lock()
	s.admissionRates = rates
	s.mu.Unlock()
}
