package helperclient

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// ErrHostKey reports a gateway address that the known_hosts lines do not
// cover; OpenSSH with StrictHostKeyChecking would refuse it as well.
var ErrHostKey = errors.New("helperclient: gateway not covered by known_hosts")

// Stage names the hop at which a connection failed.
type Stage string

// Connection stages, in order.
const (
	// StageGateway is TCP connect, gateway host key and helper key authentication.
	StageGateway Stage = "gateway"
	// StageTunnel is the direct-tcpip channel to SESSION-ID:22.
	StageTunnel Stage = "tunnel"
	// StageInner is the end-to-end SSH handshake and authentication.
	StageInner Stage = "inner"
)

// StageError reports which hop refused a connection.
type StageError struct {
	Stage Stage
	Err   error
}

func (e *StageError) Error() string { return "helperclient " + string(e.Stage) + ": " + e.Err.Error() }

func (e *StageError) Unwrap() error { return e.Err }

// FailedAt reports whether err is a connection failure at stage.
func FailedAt(err error, stage Stage) bool {
	var s *StageError
	return errors.As(err, &s) && s.Stage == stage
}

// DefaultUser is the username the client sends. The platform accepts any
// username; only the registered helper key authenticates.
const DefaultUser = "helper"

// DefaultTimeout bounds each handshake and channel open when Config.Timeout
// is zero.
const DefaultTimeout = 10 * time.Second

// hostCertAlgorithms are the only inner host key algorithms offered: a plain
// host key is never accepted for the inner hop.
var hostCertAlgorithms = []string{ssh.CertAlgoED25519v01, ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01, ssh.CertAlgoECDSA521v01, ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01}

// Config is one helper connection. Endpoint and Known come from the target's
// printed line and the platform's /ssh/known_hosts; Signer is the helper's
// registered key. The remaining fields exist for negative tests.
type Config struct {
	Endpoint Endpoint
	Known    KnownHosts
	Signer   ssh.Signer
	// User defaults to DefaultUser.
	User string
	// InnerSigner, when set, replaces Signer for the inner hop only.
	InnerSigner ssh.Signer
	// Principal is the host certificate principal the client requires and the
	// host name it verifies; it defaults to Endpoint.SessionID.
	Principal string
	// GatewayAuth and InnerAuth, when non-nil, replace the key methods.
	GatewayAuth, InnerAuth []ssh.AuthMethod
	// Timeout bounds each handshake; DefaultTimeout when zero.
	Timeout time.Duration
	// Transport, when set, replaces the TCP dial to Endpoint.Gateway for the
	// outer hop (for example a byte-counting or interruptible proxy). The
	// gateway host key is still pinned from Known.
	Transport func(ctx context.Context) (net.Conn, error)
}

func (c Config) timeout() time.Duration {
	if c.Timeout <= 0 {
		return DefaultTimeout
	}
	return c.Timeout
}

func (c Config) user() string {
	if c.User == "" {
		return DefaultUser
	}
	return c.User
}

// observer records everything the remote side initiates toward the helper.
// A helper connection must never receive a channel open: agent, X11,
// forwarded-tcpip, session or any other reverse channel is rejected here and
// counted so that tests can assert none was even attempted.
type observer struct {
	mu       sync.Mutex
	channels []string
	requests []string
	done     chan struct{}
}

func newObserver(chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) *observer {
	o := &observer{done: make(chan struct{})}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for ch := range chans {
			o.mu.Lock()
			o.channels = append(o.channels, ch.ChannelType())
			o.mu.Unlock()
			_ = ch.Reject(ssh.Prohibited, "refused")
		}
	}()
	go func() {
		defer wg.Done()
		for r := range reqs {
			o.mu.Lock()
			o.requests = append(o.requests, r.Type)
			o.mu.Unlock()
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	go func() { wg.Wait(); close(o.done) }()
	return o
}

func (o *observer) snapshot() ([]string, []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.channels...), append([]string(nil), o.requests...)
}

// client wraps one SSH connection whose incoming channels and global
// requests are owned by an observer instead of x/crypto's defaults.
func client(c ssh.Conn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) (*ssh.Client, *observer) {
	o := newObserver(chans, reqs)
	none := make(chan ssh.NewChannel)
	close(none)
	noReqs := make(chan *ssh.Request)
	close(noReqs)
	return ssh.NewClient(c, none, noReqs), o
}

// handshake runs fn with conn closed if ctx ends or timeout passes first.
func handshake(ctx context.Context, conn net.Conn, timeout time.Duration, fn func() error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	e := fn()
	if !stop() {
		// The bound fired and closed conn; the handshake cannot be trusted.
		return errors.Join(ctx.Err(), e)
	}
	return e
}

// Gateway is an authenticated outer connection only. Tests use it to probe
// the gateway directly (arbitrary direct-tcpip targets, sessions, forwards).
type Gateway struct {
	*ssh.Client
	obs *observer
}

// DialGateway authenticates to the gateway with the configured key (or
// GatewayAuth) after verifying the pinned gateway host key.
func DialGateway(ctx context.Context, c Config) (*Gateway, error) {
	if c.Known.GatewayKey == nil || !c.Known.Covers(c.Endpoint.Gateway) {
		return nil, ErrHostKey
	}
	auth := c.GatewayAuth
	if auth == nil {
		if c.Signer == nil {
			return nil, ErrFormat
		}
		auth = []ssh.AuthMethod{ssh.PublicKeys(c.Signer)}
	}
	dctx, cancel := context.WithTimeout(ctx, c.timeout())
	var conn net.Conn
	var e error
	if c.Transport != nil {
		conn, e = c.Transport(dctx)
	} else {
		var d net.Dialer
		conn, e = d.DialContext(dctx, "tcp", c.Endpoint.Gateway)
	}
	cancel()
	if e != nil {
		return nil, &StageError{Stage: StageGateway, Err: e}
	}
	cfg := &ssh.ClientConfig{User: c.user(), Auth: auth, HostKeyCallback: ssh.FixedHostKey(c.Known.GatewayKey), HostKeyAlgorithms: []string{c.Known.GatewayKey.Type()}}
	var sc ssh.Conn
	var chans <-chan ssh.NewChannel
	var reqs <-chan *ssh.Request
	e = handshake(ctx, conn, c.timeout(), func() (e error) {
		sc, chans, reqs, e = ssh.NewClientConn(conn, c.Endpoint.Gateway, cfg)
		return e
	})
	if e != nil {
		_ = conn.Close()
		return nil, &StageError{Stage: StageGateway, Err: e}
	}
	g, o := client(sc, chans, reqs)
	return &Gateway{Client: g, obs: o}, nil
}

// Done is closed when the gateway connection has ended.
func (g *Gateway) Done() <-chan struct{} { return g.obs.done }

// Reverse returns the channel types and global requests the gateway sent.
func (g *Gateway) Reverse() (channels, requests []string) { return g.obs.snapshot() }

// OpenDirect opens one direct-tcpip channel to host:port and closes it at
// once. A refusal is returned as *ssh.OpenChannelError.
func (g *Gateway) OpenDirect(ctx context.Context, host string, port uint16) error {
	c, e := g.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if e != nil {
		return e
	}
	return c.Close()
}

// Client is one complete helper connection: gateway hop plus inner SSH.
type Client struct {
	gateway *Gateway
	inner   *ssh.Client
	obs     *observer
	tunnel  net.Conn
}

// Dial connects like `ssh -J`: gateway authentication, direct-tcpip to
// SESSION-ID:22, then the inner SSH verified by the platform host CA.
func Dial(ctx context.Context, c Config) (*Client, error) {
	g, e := DialGateway(ctx, c)
	if e != nil {
		return nil, e
	}
	cl, e := DialThrough(ctx, g, c)
	if e != nil {
		_ = g.Close()
		return nil, e
	}
	return cl, nil
}

// DialThrough runs the inner hop over an existing gateway connection. The
// returned Client owns g.
func DialThrough(ctx context.Context, g *Gateway, c Config) (*Client, error) {
	if c.Known.HostCA == nil {
		return nil, ErrHostKey
	}
	octx, cancel := context.WithTimeout(ctx, c.timeout())
	tunnel, e := g.DialContext(octx, "tcp", net.JoinHostPort(c.Endpoint.SessionID, "22"))
	cancel()
	if e != nil {
		return nil, &StageError{Stage: StageTunnel, Err: e}
	}
	cfg, principal, e := c.InnerConfig()
	if e != nil {
		_ = tunnel.Close()
		return nil, e
	}
	var sc ssh.Conn
	var chans <-chan ssh.NewChannel
	var reqs <-chan *ssh.Request
	e = handshake(ctx, tunnel, c.timeout(), func() (e error) {
		sc, chans, reqs, e = ssh.NewClientConn(tunnel, net.JoinHostPort(principal, "22"), cfg)
		return e
	})
	if e != nil {
		_ = tunnel.Close()
		return nil, &StageError{Stage: StageInner, Err: e}
	}
	inner, o := client(sc, chans, reqs)
	return &Client{gateway: g, inner: inner, obs: o, tunnel: tunnel}, nil
}

// InnerConfig is the inner-hop client configuration `ssh -J` uses with the
// helper's known_hosts: only a host certificate signed by the platform CA,
// for the principal (the session ID by default), and the helper key (or
// InnerSigner / InnerAuth). It also returns the host name to verify, so
// tests that run the inner handshake over their own transport keep exactly
// the same verification.
func (c Config) InnerConfig() (*ssh.ClientConfig, string, error) {
	if c.Known.HostCA == nil {
		return nil, "", ErrHostKey
	}
	principal := c.Principal
	if principal == "" {
		principal = c.Endpoint.SessionID
	}
	ca := c.Known.HostCA.Marshal()
	known := c.Known
	checker := &ssh.CertChecker{IsHostAuthority: func(auth ssh.PublicKey, address string) bool {
		host, _, e := net.SplitHostPort(address)
		return e == nil && bytes.Equal(auth.Marshal(), ca) && known.MatchesCA(host)
	}}
	auth := c.InnerAuth
	if auth == nil {
		signer := c.InnerSigner
		if signer == nil {
			signer = c.Signer
		}
		if signer == nil {
			return nil, "", ErrFormat
		}
		auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	}
	return &ssh.ClientConfig{User: c.user(), Auth: auth, HostKeyCallback: checker.CheckHostKey, HostKeyAlgorithms: hostCertAlgorithms, Timeout: c.timeout()}, principal, nil
}

// Inner is the end-to-end SSH client to the target.
func (c *Client) Inner() *ssh.Client { return c.inner }

// Gateway is the outer hop. Closing it ends the inner connection too.
func (c *Client) Gateway() *Gateway { return c.gateway }

// InnerDone is closed when the inner SSH connection has ended.
func (c *Client) InnerDone() <-chan struct{} { return c.obs.done }

// GatewayDone is closed when the gateway connection has ended.
func (c *Client) GatewayDone() <-chan struct{} { return c.gateway.Done() }

// Reverse returns every channel type and global request either hop sent
// toward the helper. Channels are always rejected.
func (c *Client) Reverse() (channels, requests []string) {
	ic, ir := c.obs.snapshot()
	gc, gr := c.gateway.obs.snapshot()
	return append(ic, gc...), append(ir, gr...)
}

// Close closes the inner connection and then the gateway connection, and
// waits until both have ended. Closing an already ended connection is not an
// error.
func (c *Client) Close() {
	_ = c.inner.Close()
	_ = c.tunnel.Close()
	_ = c.gateway.Close()
	<-c.obs.done
	<-c.gateway.obs.done
}

// SFTP opens the target's SFTP subsystem over the inner connection.
func (c *Client) SFTP() (*sftp.Client, error) { return sftp.NewClient(c.inner) }

// GlobalRequest sends one inner global request (for example tcpip-forward)
// and reports whether the target accepted it.
func (c *Client) GlobalRequest(name string, payload []byte) (bool, error) {
	ok, _, e := c.inner.SendRequest(name, true, payload)
	return ok, e
}

// SessionRequest opens a fresh session channel, sends one channel request
// (for example auth-agent-req@openssh.com or x11-req) and reports whether
// the target accepted it. The channel is closed afterwards.
func (c *Client) SessionRequest(name string, payload []byte) (bool, error) {
	s, e := c.inner.NewSession()
	if e != nil {
		return false, e
	}
	defer s.Close()
	return s.SendRequest(name, true, payload)
}
