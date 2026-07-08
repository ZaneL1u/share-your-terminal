package relay

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"golang.org/x/crypto/ssh"
)

// sessionMux resolves a helper-typed destination to its online target mux.
// Unknown, offline and malformed names are indistinguishable to the caller.
func (a *Authority) sessionMux(name string) (*protocol.Mux, [32]byte, uint64) {
	route, generation, ok := a.sessionRoute(name)
	if !ok {
		return nil, route, 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.routes[route]
	if a.closed || r == nil || !r.online || r.generation != generation {
		return nil, route, 0
	}
	return r.mux, route, generation
}

// currentMux reports whether route still has generation online on mux.
func (a *Authority) currentMux(route [32]byte, generation uint64, mux *protocol.Mux) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.routes[route]
	return !a.closed && r != nil && r.online && r.generation == generation && r.mux == mux && mux != nil
}

func (o *Ownership) attach(m *protocol.Mux) bool {
	a := o.authority
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.routes[o.route]
	if a.closed || r == nil || !r.online || r.generation != o.generation {
		return false
	}
	r.mux = m
	// Every target learns the current helper list before ACCEPT is followed by
	// any other frame: the mux writer starts only after ACCEPT is written.
	_ = m.SendHelperKeys(a.helpers.list)
	return true
}

// ServeSSH serves the native gateway through exactly the same handler as WSS.
// The caller owns listener lifetime; cancellation closes it and joins handlers.
func (s *Service) ServeSSH(ctx context.Context, l net.Listener) error {
	stop := lifecycle.OnCancel(ctx, func() { _ = l.Close() })
	defer stop()
	stopService := lifecycle.OnCancel(s.ctx, func() { _ = l.Close() })
	defer stopService()
	owner, cancelOwner := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancelOwner(); workers.Wait() }()
	for {
		c, e := l.Accept()
		if e != nil {
			if ctx.Err() != nil || s.ctx.Err() != nil {
				return nil
			}
			return e
		}
		source, _, e := net.SplitHostPort(c.RemoteAddr().String())
		if e != nil || !s.admitKind(source, true) {
			_ = c.Close()
			continue
		}
		s.mu.Lock()
		if s.closed || len(s.gateways) >= protocol.MaxStreams {
			s.mu.Unlock()
			s.releasePending()
			s.wg.Done()
			_ = c.Close()
			continue
		}
		s.gateways[c] = struct{}{}
		s.mu.Unlock()
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer s.wg.Done()
			defer func() { s.mu.Lock(); delete(s.gateways, c); s.mu.Unlock() }()
			s.gateway(owner, c)
		}()
	}
}
func (s *Service) gateway(ctx context.Context, c net.Conn) {
	stopConn := lifecycle.OnCancel(ctx, func() { _ = c.Close() })
	defer stopConn()
	defer c.Close()
	release, e := s.pool.Reserve(protocol.SSHTransportReserve)
	if e != nil {
		s.releasePending()
		return
	}
	defer release()
	_ = c.SetDeadline(time.Now().Add(s.settings.Session.UnauthenticatedHandshakeTimeout.Duration()))
	handshake, cancelHandshake := lifecycle.WithTimeout(ctx, s.clock, s.settings.Session.UnauthenticatedHandshakeTimeout.Duration())
	stopHandshake := lifecycle.OnCancel(handshake, func() { _ = c.Close() })
	conn, channels, requests, e := ssh.NewServerConn(c, s.gatewayConfig)
	stopHandshake()
	expired := handshake.Err() != nil
	cancelHandshake()
	s.releasePending()
	if e != nil {
		return
	}
	defer conn.Close()
	if expired {
		return
	}
	// Authentication is committed only here, after a signed handshake succeeds.
	// The connection is registered by fingerprint so that disabling or deleting
	// the key closes it immediately.
	helper, ok := helperFingerprint(conn.Permissions)
	if !ok {
		return
	}
	releaseHelper, ok := s.authority.admitHelper(helper, func() { _ = conn.Close() })
	if !ok {
		return
	}
	defer releaseHelper()
	_ = c.SetDeadline(time.Time{})
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := lifecycle.OnCancel(child, func() { _ = conn.Close() })
	defer stop()
	var workers sync.WaitGroup
	defer workers.Wait()
	workers.Add(1)
	go func() {
		defer workers.Done()
		for r := range requests {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	slots := make(chan struct{}, s.settings.Limits.MaxChannelsPerConnection)
	for ch := range channels {
		if ch.ChannelType() != "direct-tcpip" {
			_ = ch.Reject(ssh.Prohibited, "unsupported")
			continue
		}
		var dest struct {
			Host       string
			Port       uint32
			Origin     string
			OriginPort uint32
		}
		// Each channel is routed on its own: the destination must be an online
		// session ID on port 22. Any other host, IP, port, or an unknown,
		// offline or malformed session ID receives the same refusal.
		if len(ch.ExtraData()) > 1024 || ssh.Unmarshal(ch.ExtraData(), &dest) != nil || dest.Port != 22 {
			_ = ch.Reject(ssh.Prohibited, "refused")
			continue
		}
		mux, route, generation := s.authority.sessionMux(dest.Host)
		if mux == nil {
			_ = ch.Reject(ssh.Prohibited, "refused")
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = ch.Reject(ssh.ResourceShortage, "busy")
			continue
		}
		// Reserve pinned SSH request queues, receive windows and copy buffers
		// before channel admission, in addition to mux stream memory.
		release, e := s.pool.Reserve(protocol.SSHChannelReserve)
		if e != nil {
			<-slots
			_ = ch.Reject(ssh.ResourceShortage, "busy")
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots; release() }()
			openCtx, stop := lifecycle.WithTimeout(child, s.clock, s.settings.Session.UnauthenticatedHandshakeTimeout.Duration())
			stream, e := mux.Open(openCtx)
			stop()
			if e != nil {
				if !s.authority.currentMux(route, generation, mux) {
					_ = ch.Reject(ssh.Prohibited, "refused")
					return
				}
				_ = ch.Reject(ssh.ResourceShortage, "unavailable")
				return
			}
			defer stream.Close()
			if !s.authority.currentMux(route, generation, mux) || !s.authority.helperEnabled(helper) {
				_ = ch.Reject(ssh.Prohibited, "refused")
				return
			}
			channel, reqs, e := ch.Accept()
			if e != nil {
				return
			}
			defer channel.Close()
			stopStream := lifecycle.OnCancel(child, func() { _ = stream.Close(); _ = channel.Close() })
			defer stopStream()
			reqDone := make(chan struct{})
			go func() {
				defer close(reqDone)
				for r := range reqs {
					if r.WantReply {
						_ = r.Reply(false, nil)
					}
				}
			}()
			copies := make(chan error, 2)
			go func() {
				_, e := io.CopyBuffer(stream, channel, make([]byte, 32<<10))
				if e == nil {
					e = stream.CloseWrite()
				}
				copies <- e
			}()
			go func() {
				_, e := io.CopyBuffer(channel, stream, make([]byte, 32<<10))
				if e == nil {
					e = channel.CloseWrite()
				}
				copies <- e
			}()
			if e := <-copies; e != nil {
				_ = stream.Close()
				_ = channel.Close()
			}
			<-copies
			_ = channel.Close()
			_ = stream.Close()
			<-reqDone

		}()
	}
	cancel()
}
