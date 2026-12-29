package session

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/metrics"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/sshserver"
	"github.com/coder/websocket"
)

// ErrRegistrationIncomplete means no ticket was obtained. After a relay restart
// a fresh invitation is required, while the original local consent remains live.
var ErrRegistrationIncomplete = errors.New("initial registration incomplete; request a new invitation")

// ErrInvitationRequired means the platform requires a registration invitation
// and none was presented. The target asks its user for one through trusted
// local input; the original local consent and keys remain live.
var ErrInvitationRequired = errors.New("platform requires a registration invitation")

// ErrTransport distinguishes transport failure without replaying operations.
var ErrTransport = pe.Transport(pe.TransientTransport)

// ErrTransportSettings rejects unsupported transport policy before dialing.
var ErrTransportSettings = errors.New("target transport settings unsupported")

// ValidateTransport checks the effective target policy against v1's fixed bounds.
func ValidateTransport(d config.Document) error {
	if d.Validate() != nil || d.Limits.MaxConnectionsPerSession > protocol.MaxStreams || d.Limits.RelayBufferBytes < protocol.MinimumTargetBuffer {
		return ErrTransportSettings
	}
	return nil
}

// Registration owns one authenticated WSS connection. Close is idempotent.
type Registration struct {
	conn     *websocket.Conn
	cancel   context.CancelFunc
	done     chan struct{}
	once     sync.Once
	settings config.Document
	mux      *protocol.Mux
	// sessionID and hostCertificate come from this connection's ACCEPT. They are
	// target-local display/identity material and are never logged.
	sessionID       string
	hostCertificate []byte
	gate            *helperGate
}

// Dial authenticates a real verified TLS WSS connection. A custom HTTP client is
// allowed for explicit test/deployment trust roots, never InsecureSkipVerify.
func (i *Identity) Dial(ctx context.Context, origin string, invite [32]byte, client *http.Client) (*Registration, error) {
	d := config.Defaults()
	d.Server.PublicURL = origin
	return i.DialConfigured(ctx, d, invite, client)
}

// DialConfigured consumes the effective typed configuration, including all
// transport timeout and stream admission overrides.
func (i *Identity) DialConfigured(ctx context.Context, d config.Document, invite [32]byte, client *http.Client) (*Registration, error) {
	return i.dial(ctx, d, invite, client, nil, nil, nil)
}

func (i *Identity) dial(ctx context.Context, d config.Document, invite [32]byte, client *http.Client, clock lifecycle.Clock, admit sshserver.AuthenticatedAdmission, execution *sshserver.ExecutionOptions, epochs ...*metrics.Epoch) (*Registration, error) {
	if clock == nil {
		clock = lifecycle.RealClock{}
	}
	if e := i.Check(); e != nil {
		return nil, e
	}
	if e := ValidateTransport(d); e != nil {
		return nil, e
	}
	class := pe.TransientTransport
	if !i.HasTicket() {
		class = pe.IdempotentFetch
	}
	origin := d.Server.PublicURL
	var clientErr error
	client, clientErr = controller.VerifiedHTTPClient(client)
	if clientErr != nil {
		return nil, protocol.ErrProtocol
	}
	life, cancel := context.WithCancel(ctx)
	lifeWatch := make(chan struct{})
	if e := i.admission.Go(func(sessionCtx context.Context) {
		defer close(lifeWatch)
		select {
		case <-sessionCtx.Done():
			cancel()
		case <-life.Done():
		}
	}); e != nil {
		cancel()
		return nil, e
	}
	handedOff := false
	defer func() {
		if !handedOff {
			cancel()
			<-lifeWatch
		}
	}()
	handshake, stop := lifecycle.WithTimeout(life, clock, d.Session.UnauthenticatedHandshakeTimeout.Duration())
	defer stop()
	c, resp, e := websocket.Dial(handshake, "wss"+strings.TrimSuffix(strings.TrimPrefix(origin, "https"), "/")+"/v1/target", &websocket.DialOptions{HTTPClient: client, HTTPHeader: http.Header{protocol.HelperNameHeader: {"1"}}, Subprotocols: []string{protocol.Subprotocol}, CompressionMode: websocket.CompressionDisabled})
	if resp != nil && e != nil && resp.Body != nil {
		resp.Body.Close()
	}
	if e != nil {
		cancel()
		return nil, dialError(ctx, e, resp, class)
	}
	ok := false
	defer func() {
		if !ok {
			c.CloseNow()
			cancel()
		}
	}()
	if c.Subprotocol() != protocol.Subprotocol {
		return nil, protocol.ErrProtocol
	}
	c.SetReadLimit(protocol.MaxControl + 16)
	action := protocol.Register
	if i.HasTicket() {
		action = protocol.Recover
	}
	hello, _ := protocol.Hello(action)
	if e = send(handshake, c, protocol.HELLO, hello); e != nil {
		return nil, handshakeError(ctx, e, action, false, class)
	}
	f, e := receive(handshake, c)
	if e != nil {
		return nil, handshakeError(ctx, e, action, false, class)
	}
	if f.Type != protocol.CHALLENGE {
		return nil, protocol.ErrProtocol
	}
	challenge, e := protocol.ParseChallenge(f.Payload)
	if e != nil {
		return nil, e
	}
	var auth []byte
	if action == protocol.Register {
		proof, e := i.RegisterProof(challenge, invite)
		if e != nil {
			return nil, e
		}
		auth = protocol.EncodeRegister(proof)
	} else {
		auth, e = i.RecoveryProof(challenge)
		if e != nil {
			return nil, e
		}
	}
	if e = send(handshake, c, protocol.AUTH, auth); e != nil {
		return nil, handshakeError(ctx, e, action, true, class)
	}
	f, e = receive(handshake, c)
	if e != nil {
		return nil, handshakeError(ctx, e, action, true, class)
	}
	if f.Type != protocol.ACCEPT {
		return nil, protocol.ErrProtocol
	}
	a, e := protocol.ParseAccept(f.Payload)
	if e != nil || a.MaxStreams > protocol.MaxStreams {
		return nil, protocol.ErrProtocol
	}
	if e = i.Accept(challenge, a); e != nil {
		return nil, e
	}
	var epoch *metrics.Epoch
	if len(epochs) > 0 {
		epoch = epochs[0]
	} else {
		var counter metrics.Counter
		epoch = counter.Begin(1, clock.Now())
	}
	if epoch == nil {
		return nil, protocol.ErrProtocol
	}
	defer func() {
		if !handedOff {
			epoch.Retire(clock.Now())
		}
	}()
	if execution != nil {
		copyOptions := *execution
		copyOptions.AdmitChannel = func(ctx context.Context) (func(), error) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			release, ok := epoch.AdmitChannel(protocol.MaxTargetChannels, i.ReportChannels)
			if !ok {
				return nil, protocol.ErrResource
			}
			return release, nil
		}
		execution = &copyOptions
	}
	pool := protocol.NewPool(uint64(d.Limits.RelayBufferBytes))
	// Inner logins are decided by this registration's helper list only.
	gate := newHelperGate(i)
	inner, e := sshserver.NewWithClock(i.admission, gate, d.Session.UnauthenticatedHandshakeTimeout.Duration(), pool, int(d.Limits.MaxPendingHandshakes), clock)
	if e == nil && execution != nil {
		inner, e = sshserver.NewExecution(i.admission, gate, d.Session.UnauthenticatedHandshakeTimeout.Duration(), pool, int(d.Limits.MaxPendingHandshakes), clock, *execution)
	}
	if e != nil {
		return nil, e
	}
	max := int(a.MaxStreams)
	if max > int(d.Limits.MaxConnectionsPerSession) {
		max = int(d.Limits.MaxConnectionsPerSession)
	}
	mux, e := protocol.NewMux(life, c, protocol.MuxOptions{Clock: clock, MaxStreams: max, Heartbeat: d.Session.HeartbeatInterval.Duration(), Failure: d.Session.TransportFailureTimeout.Duration(), Pool: pool, ReceiveHelperKeys: gate.update})
	if e != nil {
		return nil, e
	}
	metadata, e := localMetadata()
	if e != nil {
		go mux.Run()
		mux.Close()
		return nil, e
	}
	if e = mux.SendReport(protocol.Frame{Type: protocol.METADATA, Payload: metadata}); e != nil {
		go mux.Run()
		mux.Close()
		return nil, e
	}
	if e = i.ReportChannels(0); e != nil {
		go mux.Run()
		mux.Close()
		return nil, e
	}
	epoch.Activate()
	r := &Registration{conn: c, cancel: cancel, done: make(chan struct{}), settings: d, mux: mux, sessionID: a.SessionID, hostCertificate: a.HostCertificate, gate: gate}
	if e = i.admission.Go(func(sessionCtx context.Context) {
		defer close(r.done)
		defer func() { epoch.Retire(clock.Now()) }()
		defer func() { cancel(); <-lifeWatch }()
		defer c.CloseNow()
		runDone := make(chan struct{})
		go func() { mux.Run(); close(runDone) }()
		var workers sync.WaitGroup
		workers.Go(func() { i.sendStatus(life, mux, clock) })
		slots := make(chan struct{}, max)
		// No inner connection is accepted before the first helper list.
		select {
		case <-gate.Ready():
		case <-mux.Done():
			goto joined
		case <-life.Done():
			goto joined
		}
		for {
			select {
			case slots <- struct{}{}:
			case <-mux.Done():
				goto joined
			case <-life.Done():
				goto joined
			}
			stream, e := mux.Accept(life)
			if e != nil {
				break
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-slots }()
				_ = inner.ServeAuthenticated(life, &metrics.Conn{Conn: stream, Epoch: epoch}, admit)
			}()
		}

	joined:
		// Loss closes this registration's scope before joining SSH/process work.
		// It does not revoke the process-local admission or stable recovery identity.
		// A worker need not wait for SSH request delivery to observe transport loss.
		cancel()
		mux.Close()
		workers.Wait()
		<-runDone
	}); e != nil {
		go mux.Run()
		mux.Close()
		return nil, e
	}
	handedOff = true
	ok = true
	// The route is not reported online before the first helper list: until it
	// arrives no inner login can succeed, and its absence within the
	// unauthenticated handshake bound is a transport failure.
	var lost error
	select {
	case <-gate.Ready():
		return r, nil
	case <-r.done:
		r.Close()
		lost = r.Err()
	case <-handshake.Done():
		r.Close()
	}
	if ctx.Err() != nil {
		return nil, pe.New(pe.Cancelled)
	}
	if lost != nil {
		return nil, lost
	}
	// ACCEPT already retained the recovery ticket, so this is an ordinary
	// recoverable transport loss, not an incomplete registration.
	return nil, pe.Transport(pe.TransientTransport)
}
func send(ctx context.Context, c *websocket.Conn, kind byte, payload []byte) error {
	b, e := protocol.Encode(protocol.Frame{Type: kind, Payload: payload})
	if e != nil {
		return e
	}
	return c.Write(ctx, websocket.MessageBinary, b)
}
func receive(ctx context.Context, c *websocket.Conn) (protocol.Frame, error) {
	kind, b, e := c.Read(ctx)
	if e != nil {
		return protocol.Frame{}, e
	}
	if kind != websocket.MessageBinary {
		return protocol.Frame{}, protocol.ErrProtocol
	}
	return protocol.Decode(b)
}

// SessionID returns the relay-assigned session ID from this connection's ACCEPT,
// or "" when the relay sent none. A recovered connection may carry a different
// ID after the relay reclaimed or lost the route record; always use the latest.
// It is routing identity for the local `ssh -J` command only: never log it.
func (r *Registration) SessionID() string { return r.sessionID }

// Helpers returns the latest helper names and fingerprints this registration
// received, only while the platform's show_helpers switch is on.
func (r *Registration) Helpers() []HelperDisplay {
	if r.gate == nil {
		return nil
	}
	return r.gate.helpers()
}

// HostCertificate returns a copy of the OpenSSH host certificate from ACCEPT,
// or nil when the relay sent none.
func (r *Registration) HostCertificate() []byte {
	if len(r.hostCertificate) == 0 {
		return nil
	}
	return append([]byte(nil), r.hostCertificate...)
}

// Done closes on loss or cancellation; callers must not replay unknown operations.
func (r *Registration) Done() <-chan struct{} { return r.done }

// Close cancels and joins connection work without independently renewing consent.
func (r *Registration) Close() {
	r.once.Do(func() {
		// The existing mux owns terminal publication and socket closure. Publish
		// local cancellation before cancelling registration work, so CloseNow
		// cannot manufacture a competing reader/writer transport failure.
		r.mux.Close()
		r.cancel()
	})
	<-r.done
}

// Err reports a fixed classified transport outcome after Done. Unknown SSH
// operations remain unknown regardless of whether the transport can reconnect.
func (r *Registration) Err() error {
	return r.mux.Err()
}

func handshakeError(ctx context.Context, e error, action byte, afterAuth bool, class pe.RetryClass) error {
	if ctx.Err() != nil {
		return pe.New(pe.Cancelled)
	}
	switch websocket.CloseStatus(e) {
	case websocket.StatusCode(protocol.InvitationRequiredStatus):
		if action == protocol.Register && afterAuth {
			return ErrInvitationRequired
		}
		return pe.New(pe.Unauthorized)
	case websocket.StatusTryAgainLater:
		if !afterAuth {
			return pe.New(pe.Unauthorized)
		}
		return pe.Transport(class)
	case websocket.StatusNormalClosure, websocket.StatusGoingAway, websocket.StatusAbnormalClosure:
		return pe.Transport(class)
	case websocket.StatusPolicyViolation:
		if action == protocol.Register && afterAuth {
			return ErrRegistrationIncomplete
		}
		return pe.New(pe.Unauthorized)
	case websocket.StatusProtocolError, websocket.StatusUnsupportedData, websocket.StatusInvalidFramePayloadData, websocket.StatusMessageTooBig, websocket.StatusMandatoryExtension:
		return protocol.ErrProtocol
	case -1:
		if errors.Is(e, protocol.ErrProtocol) || errors.Is(e, protocol.ErrTooLarge) {
			return protocol.ErrProtocol
		}
		if errors.Is(e, io.EOF) || errors.Is(e, io.ErrUnexpectedEOF) || errors.Is(e, net.ErrClosed) || errors.Is(e, context.DeadlineExceeded) || errors.Is(e, context.Canceled) {
			return pe.Transport(class)
		}
		var network net.Error
		if errors.As(e, &network) {
			return pe.Transport(class)
		}
		return protocol.ErrProtocol
	default:
		return pe.New(pe.Unauthorized)
	}
}
func dialError(ctx context.Context, e error, resp *http.Response, class pe.RetryClass) error {
	if ctx.Err() != nil {
		return pe.New(pe.Cancelled)
	}
	var certificate *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(e, &certificate) || errors.As(e, &authority) || errors.As(e, &hostname) || errors.As(e, &invalid) {
		return pe.New(pe.Unauthorized)
	}
	if resp != nil {
		switch resp.StatusCode {
		case 429, 502, 503, 504:
			return pe.Transport(class)
		default:
			return pe.New(pe.Unauthorized)
		}
	}
	return handshakeError(ctx, e, protocol.Register, false, class)
}

// LocalDiagnostics returns a detached observation of this existing WSS epoch.
// It neither renews nor reconnects the registration.
func (r *Registration) LocalDiagnostics() protocol.LocalDiagnostics { return r.mux.LocalDiagnostics() }

// relayLatency reads the existing nonce-matched heartbeat observations. A
// completed physical write is the baseline, never queued time or ping age. The
// queue/write/response counts must identify the same sole completed probe. A
// response racing write observation, unfinished/new probe or saturated census
// cannot establish a sample. This is relay post-write latency, not inner SSH RTT.
func relayLatency(d protocol.LocalDiagnostics) metrics.Latency {
	ping, pong := d.Controls[1], d.Controls[2]
	if d.Closed || d.PingOutstanding || ping.Queued == 0 || ping.Queued == ^uint64(0) || ping.Queued != ping.Written || ping.Written != pong.Received || !ping.WrittenAge.Available || !pong.ReceivedAge.Available || ping.WrittenAge.Duration <= 0 || ping.WrittenAge.Duration > 2*metrics.Period || pong.ReceivedAge.Duration > 2*metrics.Period || pong.ReceivedAge.Duration <= 0 {
		return metrics.Latency{}
	}
	elapsed := ping.WrittenAge.Duration - pong.ReceivedAge.Duration
	if elapsed <= 0 {
		return metrics.Latency{}
	}
	return metrics.Latency{Valid: true, Duration: elapsed}
}
