package integration

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// p04SampleDiagnostics observes the original direct TLS/WSS/native SSH fixture.
// It stores only eight opaque existing-epoch handles and prints at most twenty
// periodic scalar snapshots within the unchanged ten-minute test budget.
// Direct stdout is deliberate: non-verbose package timeout must retain live
// bounded scalar observations rather than losing testing.T buffered output.
func p04SampleDiagnostics(t *testing.T, f *fixture, reg *session.Registration) {
	t.Helper()
	handles, n, complete := f.service.Authority().LocalDiagnosticHandles()
	if n != 1 || !complete {
		t.Fatalf("direct fixture missing existing mux handle: %d", n)
	}
	stop := make(chan struct{})
	joined := make(chan struct{})
	print := func(stage string) {
		target := reg.LocalDiagnostics()
		var relaySnapshots [relay.LocalDiagnosticHandleLimit]protocol.LocalDiagnostics
		for i := 0; i < n; i++ {
			relaySnapshots[i] = handles[i].LocalDiagnostics()
		}
		fmt.Printf("local mux observation %s target=%+v relay=%+v\n", stage, target, relaySnapshots[:n])
	}
	print("start")
	go func() {
		defer close(joined)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for sample := 0; sample < 20; sample++ {
			select {
			case <-stop:
				return
			case <-reg.Done():
				print("terminal")
				return
			case <-ticker.C:
				print("periodic")
			}
		}
	}()
	t.Cleanup(func() { reg.Close(); close(stop); <-joined; print("final") })
}
func TestP04SFTPDirectLossLocalDiagnostics(t *testing.T) {
	connect, f, reg, transport := p04LossClientsObserved(t)
	handles, n, complete := f.service.Authority().LocalDiagnosticHandles()
	if n != 1 || !complete {
		t.Fatal("missing direct epoch")
	}
	p04SampleDiagnostics(t, f, reg)
	c := connect()
	s := p04SFTP(t, c)
	p04RoundTrip(t, s, filepath.Join(t.TempDir(), "synthetic-direct-loss"), 128<<10)
	before := reg.LocalDiagnostics()
	if before.Closed || before.ReceivedBytes == 0 || before.WrittenBytes == 0 || before.Streams != 1 {
		t.Fatal("no live direct transfer observation", before)
	}
	// Close the real direct target TLS socket before cancelling the service.
	// This causally separates transport failure from parent shutdown intent.
	if e := transport.Close(); e != nil {
		t.Fatal("direct socket close")
	}
	select {
	case <-reg.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("lost registration not joined")
	}
	terminalErr := reg.Err()
	terminal := reg.LocalDiagnostics()
	if !errors.Is(terminalErr, pe.New(pe.TransportLost)) || !terminal.Closed || terminal.SelectedCause != protocol.CauseTransport {
		t.Fatal("direct loss not classified", terminal)
	}
	for range 20 {
		if reg.LocalDiagnostics() != terminal {
			t.Fatal("terminal target drift")
		}
	}
	waitOffline(t, f.service.Authority()) // owner detaches only after mux.Run joins.
	d := handles[0].LocalDiagnostics()
	if !d.Closed || d.ParentCancelled || d.SelectedCause != protocol.CauseTransport || (d.FirstOrigin != protocol.OriginReader && d.FirstOrigin != protocol.OriginWriter) {
		t.Fatal("joined relay transport loss", d)
	}
	f.close() // Later parent cancellation must not rewrite the frozen first cause.
	for range 20 {
		if handles[0].LocalDiagnostics() != d {
			t.Fatal("terminal relay drift after parent cancellation")
		}
	}
	t.Run("causal-terminal-observation", p04CausalTerminalObservation)
	if _, e := s.Stat("synthetic-operation-must-not-replay"); e == nil {
		t.Fatal("lost operation accepted")
	}
}
func TestP04SFTPDirectCompletionLocalDiagnostics(t *testing.T) {
	connect, f, reg := p04ClientsObserved(t, nil, nil)
	p04SampleDiagnostics(t, f, reg)
	c := connect()
	s := p04SFTP(t, c)
	p04RoundTrip(t, s, filepath.Join(t.TempDir(), "synthetic-direct-completion"), 128<<10)
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	d := reg.LocalDiagnostics()
	if d.Closed || d.SelectedCause != protocol.CauseUnknown || d.ReceivedBytes == 0 || d.WrittenBytes == 0 {
		t.Fatal("normal subsystem exit closed transport", d)
	}
	channel, e := c.NewSession()
	if e != nil {
		t.Fatal("completion broke native SSH", e)
	}
	channel.Close()
}

// p04LossClientsObserved composes the same direct TLS/WSS/native-SSH fixture.
// Capturing only its real TCP socket gives this observer a deterministic fault
// trigger; it adds no proxy, buffering, protocol hook or transfer behavior.
func p04LossClientsObserved(t *testing.T) (func() *ssh.Client, *fixture, *session.Registration, net.Conn) {
	t.Helper()
	f := newFixture(t)
	id, _ := target(t)
	d := f.document
	d.Server.PublicURL = f.server.URL
	d.Access.AllowSFTP = true
	o := process.Options{}
	if runtime.GOOS != "windows" {
		o.Shell = "/bin/sh"
	}
	if !d.Access.AllowExec && !d.Access.AllowShell {
		o.Shell = "/does/not/exist"
	}
	client := f.server.Client()
	transport := client.Transport.(*http.Transport).Clone()
	sockets := make(chan net.Conn, 1)
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, e := (&net.Dialer{}).DialContext(ctx, network, address)
		if e != nil {
			return nil, e
		}
		select {
		case sockets <- c:
		default:
			c.Close()
			return nil, fmt.Errorf("unexpected fixture socket")
		}
		return c, nil
	}
	client.Transport = transport
	t.Cleanup(transport.CloseIdleConnections)
	reg, e := id.DialExecutionConfigured(context.Background(), d, f.invite(), client, o)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(reg.Close)
	socket := <-sockets
	t.Cleanup(func() { socket.Close() })
	route := f.route(t, id)
	return func() *ssh.Client {
		t.Helper()
		gs := f.helper.Signer
		g, e := gatewayClient(t, f, route, gs)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { g.Close() })
		ls := f.helper.Signer
		c, e := innerClient(t, g, route, ls)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}, f, reg, socket
}

func p04CausalTerminalObservation(t *testing.T) {
	for _, mode := range []string{"parent-before-run", "transport-before-parent"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			peer := make(chan *websocket.Conn, 1)
			release := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c, e := websocket.Accept(w, r, nil)
				if e != nil {
					return
				}
				peer <- c
				<-release
				c.CloseNow()
			}))
			defer server.Close()
			defer close(release)
			c, _, e := websocket.Dial(context.Background(), "wss"+server.URL[5:], &websocket.DialOptions{HTTPClient: server.Client()})
			if e != nil {
				t.Fatal(e)
			}
			defer c.CloseNow()
			remote := <-peer
			pool := protocol.NewPool(4 << 20)
			mux, e := protocol.NewMux(ctx, c, protocol.MuxOptions{MaxStreams: 1, Heartbeat: time.Second, Failure: 3 * time.Second, Pool: pool})
			if e != nil {
				t.Fatal(e)
			}
			want := pe.Cancelled
			cause := protocol.CauseCancelled
			if mode == "parent-before-run" {
				cancel()
			} else {
				if remote.CloseNow() != nil {
					t.Fatal("peer socket loss")
				}
				want = pe.TransportLost
				cause = protocol.CauseTransport
			}
			go mux.Run()
			select {
			case <-mux.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("causal mux not joined")
			}
			terminalErr := mux.Err()
			d := mux.LocalDiagnostics()
			if !errors.Is(terminalErr, pe.New(want)) || !d.Closed || d.SelectedCause != cause {
				t.Fatal("actual terminal error and observation disagree", d)
			}
			if mode == "parent-before-run" {
				if !d.ParentCancelled || (d.FirstOrigin != protocol.OriginParent && d.FirstOrigin != protocol.OriginReader && d.FirstOrigin != protocol.OriginWriter && d.FirstOrigin != protocol.OriginHeartbeat) {
					t.Fatal("parent cancellation first actor", d)
				}
			} else {
				if d.ParentCancelled || (d.FirstOrigin != protocol.OriginReader && d.FirstOrigin != protocol.OriginWriter) {
					t.Fatal("transport first actor", d)
				}
				cancel()
			}
			mux.Close()
			for range 20 {
				if mux.LocalDiagnostics() != d || !errors.Is(mux.Err(), pe.New(want)) {
					t.Fatal("joined terminal changed with later intent")
				}
			}
			if n, streams := pool.Usage(); n != 0 || streams != 0 {
				t.Fatal("causal mux reservation leak")
			}
		})
	}
}
