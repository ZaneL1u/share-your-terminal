package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// listRelay is a synthetic platform with no SSH gateway at all: after ACCEPT
// it runs the relay side of the WSS mux, so a test controls exactly which
// HELPERKEYS lists the target receives and opens inner SSH streams directly,
// as if the gateway had been bypassed.
type listRelay struct {
	server *httptest.Server
	muxes  chan *protocol.Mux
}

func newListRelay(t *testing.T, initial *protocol.HelperKeys) *listRelay {
	t.Helper()
	r := &listRelay{muxes: make(chan *protocol.Mux, 8)}
	var mu sync.Mutex
	var owned []*protocol.Mux
	r.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		c, e := websocket.Accept(w, req, &websocket.AcceptOptions{Subprotocols: []string{protocol.Subprotocol}})
		if e != nil {
			return
		}
		ctx := context.Background()
		if f, e := receive(ctx, c); e != nil || f.Type != protocol.HELLO {
			c.CloseNow()
			return
		}
		var challenge protocol.Challenge
		rand.Read(challenge.DeploymentID[:])
		rand.Read(challenge.Nonce[:])
		if send(ctx, c, protocol.CHALLENGE, protocol.EncodeChallenge(challenge)) != nil {
			c.CloseNow()
			return
		}
		f, e := receive(ctx, c)
		if e != nil || f.Type != protocol.AUTH {
			c.CloseNow()
			return
		}
		proof, e := protocol.ParseRegister(f.Payload)
		if e != nil {
			c.CloseNow()
			return
		}
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		ticket := protocol.SignTicket(protocol.Ticket{DeploymentID: challenge.DeploymentID, Tuple: proof.Tuple, SessionID: "syt-k7m2p9x4qa", SigningKeyID: protocol.IdentityID("key", key.Public().(ed25519.PublicKey))}, key)
		accept, _ := protocol.EncodeAccept(protocol.Accept{Generation: 1, MaxStreams: 8, Ticket: protocol.EncodeTicket(ticket), SessionID: "syt-k7m2p9x4qa"})
		d := config.Defaults()
		m, e := protocol.NewMux(ctx, c, protocol.MuxOptions{Initiator: true, MaxStreams: 8, Heartbeat: d.Session.HeartbeatInterval.Duration(), Failure: d.Session.TransportFailureTimeout.Duration(), Pool: protocol.NewPool(uint64(d.Limits.RelayBufferBytes)), ReceiveReport: func(protocol.Frame) error { return nil }})
		if e != nil {
			c.CloseNow()
			return
		}
		if initial != nil && m.SendHelperKeys(*initial) != nil {
			t.Error("initial helper list refused")
		}
		if send(ctx, c, protocol.ACCEPT, accept) != nil {
			go m.Run()
			m.Close()
			return
		}
		mu.Lock()
		owned = append(owned, m)
		mu.Unlock()
		r.muxes <- m
		m.Run()
	}))
	t.Cleanup(func() {
		mu.Lock()
		for _, m := range owned {
			m.Close()
		}
		mu.Unlock()
		r.server.Close()
	})
	return r
}

func (r *listRelay) mux(t *testing.T) *protocol.Mux {
	t.Helper()
	select {
	case m := <-r.muxes:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("target never registered")
		return nil
	}
}

func helperList(revision uint64, keys ...ssh.Signer) protocol.HelperKeys {
	h := protocol.HelperKeys{Revision: revision, Keys: []protocol.HelperKey{}}
	for _, k := range keys {
		h.Keys = append(h.Keys, protocol.HelperKey{Fingerprint: protocol.HelperKeyDigest(k.PublicKey().Marshal())})
	}
	return h
}

func helperSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, e := ssh.NewSignerFromKey(k)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

// innerLogin opens one relay-side stream straight to the target's inner SSH
// server, with no gateway authentication in front of it.
func innerLogin(t *testing.T, m *protocol.Mux, id *Identity, user string, key ssh.Signer) (*ssh.Client, error) {
	t.Helper()
	host, e := id.HostSigner()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, e := m.Open(ctx)
	if e != nil {
		t.Fatal(e)
	}
	_ = s.SetDeadline(time.Now().Add(5 * time.Second))
	c, chans, reqs, e := ssh.NewClientConn(s, "syt-k7m2p9x4qa:22", &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey())})
	if e != nil {
		_ = s.Close()
		return nil, e
	}
	_ = s.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

func dialList(t *testing.T, r *listRelay, execution bool) (*Identity, *Registration, *protocol.Mux) {
	t.Helper()
	id, _ := identity(t)
	d := config.Defaults()
	d.Server.PublicURL = r.server.URL
	var reg *Registration
	var e error
	if execution {
		o := process.Options{}
		if runtime.GOOS != "windows" {
			o.Shell = "/bin/sh"
		}
		reg, e = id.DialExecutionConfigured(context.Background(), d, [32]byte{}, r.server.Client(), o)
	} else {
		reg, e = id.Dial(context.Background(), r.server.URL, [32]byte{}, r.server.Client())
	}
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(reg.Close)
	return id, reg, r.mux(t)
}

// The inner layer, not only the gateway, decides who logs in: a listed key
// works with any username, and an unlisted key is refused even when the
// gateway is bypassed entirely.
func TestP09InnerLoginRequiresListedHelperKey(t *testing.T) {
	listed, unlisted := helperSigner(t), helperSigner(t)
	list := helperList(1, listed)
	r := newListRelay(t, &list)
	id, _, m := dialList(t, r, false)
	for _, user := range []string{"support", "root", "any-name"} {
		c, e := innerLogin(t, m, id, user, listed)
		if e != nil {
			t.Fatalf("listed helper key refused for %q: %v", user, e)
		}
		c.Close()
	}
	if c, e := innerLogin(t, m, id, "support", unlisted); e == nil {
		c.Close()
		t.Fatal("unlisted key logged in past a bypassed gateway")
	}
	// The host key and route key are not helper keys either.
	for _, key := range []ed25519.PrivateKey{id.host, id.route} {
		s, _ := ssh.NewSignerFromKey(key)
		if c, e := innerLogin(t, m, id, "support", s); e == nil {
			c.Close()
			t.Fatal("target identity key accepted as a helper login")
		}
	}
}

// An empty list grants no access to anyone.
func TestP09EmptyHelperListGrantsNoAccess(t *testing.T) {
	key := helperSigner(t)
	empty := helperList(1)
	r := newListRelay(t, &empty)
	id, _, m := dialList(t, r, false)
	if c, e := innerLogin(t, m, id, "support", key); e == nil {
		c.Close()
		t.Fatal("empty helper list admitted a login")
	}
	// A later non-empty list is honoured on the same registration.
	if e := m.SendHelperKeys(helperList(2, key)); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, e := innerLogin(t, m, id, "support", key)
		if e == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("listed key still refused after list update")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The target is not online (no Waiting state, Dial does not return) before
// the first helper list, and without one the attempt fails as a retryable
// transport failure after the unauthenticated handshake bound.
func TestP09TargetOfflineUntilFirstHelperList(t *testing.T) {
	t.Run("list arrives later", func(t *testing.T) {
		key := helperSigner(t)
		r := newListRelay(t, nil)
		d := config.Defaults()
		d.Server.PublicURL = r.server.URL
		target, e := NewTarget(context.Background(), d, r.server.Client(), nil)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(target.Stop)
		if e = target.Authorize(true, nil); e != nil {
			t.Fatal(e)
		}
		if e = target.Start([32]byte{}); e != nil {
			t.Fatal(e)
		}
		m := r.mux(t)
		hold := time.After(300 * time.Millisecond)
		for waiting := true; waiting; {
			status, changed := target.Snapshot()
			if status.State == Waiting || status.State == Connected {
				t.Fatal("target online before any helper list")
			}
			select {
			case <-changed:
			case <-hold:
				waiting = false
			}
		}
		if e = m.SendHelperKeys(helperList(1, key)); e != nil {
			t.Fatal(e)
		}
		deadline := time.After(5 * time.Second)
		for {
			status, changed := target.Snapshot()
			if status.State == Waiting {
				break
			}
			select {
			case <-changed:
			case <-deadline:
				t.Fatal("target not online after its first helper list", status.State)
			}
		}
		id, e := target.Identity()
		if e != nil {
			t.Fatal(e)
		}
		c, e := innerLogin(t, m, id, "support", key)
		if e != nil {
			t.Fatal(e)
		}
		c.Close()
	})
	t.Run("no list", func(t *testing.T) {
		r := newListRelay(t, nil)
		id, _ := identity(t)
		d := config.Defaults()
		d.Server.PublicURL = r.server.URL
		d.Session.UnauthenticatedHandshakeTimeout = config.Duration(time.Second)
		started := time.Now()
		reg, e := id.DialConfigured(context.Background(), d, [32]byte{}, r.server.Client())
		if e == nil {
			reg.Close()
			t.Fatal("registration online without a helper list")
		}
		if time.Since(started) < time.Second || !pe.CanRetry(e, pe.TransientTransport) {
			t.Fatalf("missing helper list: %v after %v", e, time.Since(started))
		}
	})
}

// A new list closes inner exec and shell connections of removed keys within
// one second, without any gateway involvement; connections of keys still
// listed continue, and the removed key cannot log in again.
func TestP09HelperRemovalClosesInnerConnections(t *testing.T) {
	removed, kept := helperSigner(t), helperSigner(t)
	list := helperList(1, removed, kept)
	r := newListRelay(t, &list)
	id, _, m := dialList(t, r, true)
	long := "sleep 30"
	if runtime.GOOS == "windows" {
		long = "Start-Sleep -Seconds 30"
	}
	start := func(key ssh.Signer, shell bool) (*ssh.Client, chan error) {
		t.Helper()
		c, e := innerLogin(t, m, id, "support", key)
		if e != nil {
			t.Fatal(e)
		}
		s, e := c.NewSession()
		if e != nil {
			t.Fatal(e)
		}
		if shell {
			if e = s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); e != nil {
				t.Fatal(e)
			}
			e = s.Shell()
		} else {
			e = s.Start(long)
		}
		if e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() { done <- s.Wait() }()
		return c, done
	}
	execClient, execDone := start(removed, false)
	shellClient, shellDone := start(removed, true)
	keptClient, keptDone := start(kept, false)
	defer execClient.Close()
	defer shellClient.Close()
	defer keptClient.Close()

	if e := m.SendHelperKeys(helperList(2, kept)); e != nil {
		t.Fatal(e)
	}
	revoked := time.Now()
	for name, done := range map[string]chan error{"exec": execDone, "shell": shellDone} {
		select {
		case <-done:
		case <-time.After(time.Second - time.Since(revoked)):
			t.Fatalf("%s of a removed helper key still running after 1s", name)
		}
	}
	select {
	case e := <-keptDone:
		t.Fatal("listed helper's connection closed by another key's removal", e)
	case <-time.After(200 * time.Millisecond):
	}
	if c, e := innerLogin(t, m, id, "support", removed); e == nil {
		c.Close()
		t.Fatal("removed helper key logged in again")
	}

	// An empty list removes the remaining key too.
	if e := m.SendHelperKeys(helperList(3)); e != nil {
		t.Fatal(e)
	}
	select {
	case <-keptDone:
	case <-time.After(time.Second):
		t.Fatal("connection still running after an empty helper list")
	}
	if c, e := innerLogin(t, m, id, "support", kept); e == nil {
		c.Close()
		t.Fatal("login admitted after an empty helper list")
	}
}

// The gate refuses everything before its first list, and commits a login only
// while its key is listed, so a removal racing the handshake cannot leave an
// untracked connection behind.
func TestP09HelperGateCommit(t *testing.T) {
	id, s := identity(t)
	g := newHelperGate(id)
	key := helperSigner(t)
	fp := protocol.HelperKeyDigest(key.PublicKey().Marshal())
	if g.AuthorizeLogin("support", key.PublicKey()) == nil {
		t.Fatal("login authorized before any helper list")
	}
	if _, e := g.TrackLogin(fp, func() {}); e == nil {
		t.Fatal("login committed before any helper list")
	}
	select {
	case <-g.Ready():
		t.Fatal("ready before any helper list")
	default:
	}
	if e := g.update(helperList(1, key)); e != nil {
		t.Fatal(e)
	}
	<-g.Ready()
	if g.AuthorizeLogin("whoever", key.PublicKey()) != nil {
		t.Fatal("listed key refused")
	}
	var revoked int
	release, e := g.TrackLogin(fp, func() { revoked++ })
	if e != nil {
		t.Fatal(e)
	}
	if e = g.update(helperList(2, key)); e != nil || revoked != 0 {
		t.Fatal("unchanged key revoked")
	}
	if e = g.update(helperList(3)); e != nil || revoked != 1 {
		t.Fatal("removed key not revoked exactly once", revoked)
	}
	release()
	if e = g.update(helperList(4)); e != nil || revoked != 1 {
		t.Fatal("revoked twice")
	}
	if _, e := g.TrackLogin(fp, func() {}); e == nil {
		t.Fatal("removed key committed")
	}
	s.Stop()
	if e := g.update(helperList(5, key)); e != nil {
		t.Fatal(e)
	}
	if g.AuthorizeLogin("support", key.PublicKey()) == nil {
		t.Fatal("helper list bypassed a stopped admission")
	}
	if _, e := g.TrackLogin(fp, func() {}); e == nil {
		t.Fatal("login committed after admission stopped")
	}
}
