// Package sshserver terminates only target-local, end-to-end SSH authentication.
package sshserver

import (
	"context"
	"encoding/hex"
	"net"
	"sync"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"golang.org/x/crypto/ssh"
)

// Identity supplies the target's host identity and decides inner logins.
type Identity interface {
	Check() error
	HostSigner() (ssh.Signer, error)
	// AuthorizeLogin decides one candidate key. x/crypto also calls it for
	// unsigned probes, so it must have no effects.
	AuthorizeLogin(string, ssh.PublicKey) error
	// TrackLogin commits one signed login by the SHA-256 fingerprint of its
	// key's SSH wire encoding. It must refuse a key that is no longer
	// authorized, and call revoke (from any goroutine, without joining this
	// connection) once the key stops being authorized while the login lives.
	// The returned release ends tracking and is called exactly once.
	TrackLogin(fingerprint [32]byte, revoke func()) (release func(), err error)
}

// loginExtension carries the authenticated key fingerprint (hex) from the
// public key callback to the post-handshake TrackLogin commit.
const loginExtension = "login-fingerprint"

func loginFingerprint(p *ssh.Permissions) (fp [32]byte, ok bool) {
	if p == nil {
		return fp, false
	}
	b, e := hex.DecodeString(p.Extensions[loginExtension])
	if e != nil || len(b) != len(fp) {
		return fp, false
	}
	copy(fp[:], b)
	return fp, true
}

// Server deliberately has no process or filesystem handler in the P02 slice.
type Server struct {
	pool      *protocol.Pool
	pending   chan struct{}
	admission *lifecycle.Session
	identity  Identity
	config    *ssh.ServerConfig
	handshake time.Duration
	clock     lifecycle.Clock
	execution *ExecutionOptions
}

// New requires the live consent boundary even for an authentication-only server.
func New(admission *lifecycle.Session, identity Identity, handshake time.Duration, pool *protocol.Pool, maxPending int) (*Server, error) {
	return NewWithClock(admission, identity, handshake, pool, maxPending, nil)
}

// NewWithClock injects the unauthenticated network deadline clock.
func NewWithClock(admission *lifecycle.Session, identity Identity, handshake time.Duration, pool *protocol.Pool, maxPending int, clock lifecycle.Clock) (*Server, error) {
	if clock == nil {
		clock = lifecycle.RealClock{}
	}
	if e := admission.Check(); e != nil {
		return nil, e
	}
	if e := identity.Check(); e != nil {
		return nil, e
	}
	if pool == nil || handshake <= 0 || maxPending < 1 || maxPending > 65536 {
		return nil, protocol.ErrProtocol
	}
	host, e := identity.HostSigner()
	if e != nil {
		return nil, e
	}
	cfg := &ssh.ServerConfig{MaxAuthTries: 1, PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if e := admission.Check(); e != nil {
			return nil, e
		}
		if e := identity.AuthorizeLogin(meta.User(), key); e != nil {
			return nil, e
		}
		fp := protocol.HelperKeyDigest(key.Marshal())
		return &ssh.Permissions{Extensions: map[string]string{loginExtension: hex.EncodeToString(fp[:])}}, nil
	}}
	cfg.AddHostKey(host)
	return &Server{clock: clock, pool: pool, pending: make(chan struct{}, maxPending), admission: admission, identity: identity, config: cfg, handshake: handshake}, nil
}

// Serve authenticates the signed SSH exchange, then explicitly refuses every
// channel/global request. Exec/shell/SFTP handlers are owned by P03/P04.
func (s *Server) Serve(ctx context.Context, c net.Conn) error {
	return s.ServeAuthenticated(ctx, c, nil)
}

// AuthenticatedAdmission is a bounded local ownership check after real signature
// verification. It must honor cancellation, never join this server, and return
// a nonblocking release. No callback runs for a probe or failed handshake.
type AuthenticatedAdmission func(context.Context) (release func(), err error)

// ServeAuthenticated reports only signed, live-consent connections. Every
// successful admission is released exactly once before Serve returns.
func (s *Server) ServeAuthenticated(ctx context.Context, c net.Conn, admit AuthenticatedAdmission) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer c.Close()
	// Admission loss must interrupt the transport itself: Channel.Close can wait
	// behind the SSH writer under backpressure. This registered watcher is joined
	// by admission.Stop and never joins its own admission owner.
	serveDone := make(chan struct{})
	defer close(serveDone)
	if e := s.admission.Go(func(life context.Context) {
		select {
		case <-life.Done():
			cancel()
			_ = c.Close()
		case <-serveDone:
		}
	}); e != nil {
		return e
	}
	if e := s.admission.Check(); e != nil {
		return e
	}
	select {
	case s.pending <- struct{}{}:
	default:
		return protocol.ErrResource
	}
	pending := true
	defer func() {
		if pending {
			<-s.pending
		}
	}()
	release, e := s.pool.Reserve(protocol.SSHTransportReserve)
	if e != nil {
		return e
	}
	defer release()
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(closed); _ = c.Close() })
	defer func() {
		if !stop() {
			<-closed
		}
	}()
	_ = c.SetDeadline(time.Now().Add(s.handshake))
	handshake, cancelHandshake := lifecycle.WithTimeout(ctx, s.clock, s.handshake)
	stopHandshake := lifecycle.OnCancel(handshake, func() { _ = c.Close() })
	conn, channels, requests, e := ssh.NewServerConn(c, s.config)
	stopHandshake()
	expired := handshake.Err() != nil
	cancelHandshake()
	if e != nil {
		return e
	}
	defer conn.Close()
	if expired {
		return context.DeadlineExceeded
	}
	// Revocation cancels this connection's scope, which closes the transport
	// and so every channel and owned process on it.
	fp, ok := loginFingerprint(conn.Permissions)
	if !ok {
		return protocol.ErrProtocol
	}
	untrack, e := s.identity.TrackLogin(fp, cancel)
	if e != nil {
		return e
	}
	if untrack == nil {
		return protocol.ErrProtocol
	}
	defer untrack()
	<-s.pending
	pending = false
	if e = s.admission.Check(); e != nil {
		return e
	}
	if e = s.identity.Check(); e != nil {
		return e
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if admit != nil {
		release, err := admit(ctx)
		if err != nil {
			return err
		}
		if release == nil {
			return protocol.ErrProtocol
		}
		var once sync.Once
		defer once.Do(release)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := s.admission.Check(); err != nil {
			return err
		}
	}
	_ = c.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for r := range requests {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	if s.execution != nil {
		s.serveChannels(ctx, channels, func() { _ = c.Close() })
	} else {
		for ch := range channels {
			_ = ch.Reject(ssh.Prohibited, "unsupported")
		}
	}
	_ = conn.Close()
	<-done
	return nil
}
