package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

func TestP02RelayFlowControl(t *testing.T) {
	t.Run("independent-encrypted-byte-boundary", encryptedTraffic)
	f := newFixture(t)
	f.document.Limits.MaxLoginAttemptsPerMinutePerSource = 1000
	f.restart()
	id, admission := target(t)
	registration, e := id.Dial(context.Background(), f.server.URL, f.invite(), f.server.Client())
	if e != nil {
		t.Fatal(e)
	}
	defer registration.Close()
	baseline, _ := f.service.TransportUsage()
	b := f.route(t, id)
	// One registered helper key authenticates both hops, as with `ssh -J`.
	gatewaySigner := f.helper.Signer
	loginSigner := f.helper.Signer
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	wrongSigner, _ := ssh.NewSignerFromKey(wrong)
	{
		g, e := gatewayClient(t, f, b, gatewaySigner)
		if e != nil {
			t.Fatal("gateway handshake", e)
		}
		inner, e := innerClient(t, g, b, loginSigner)
		if e != nil {
			t.Fatal("inner handshake", e)
		}
		if ch, e := inner.NewSession(); e == nil {
			ch.Close()
			t.Fatal("unimplemented session accepted")
		}
		for _, kind := range []string{"session", "auth-agent@openssh.com", "x11", "forwarded-tcpip", "unknown"} {
			if ch, _, e := g.OpenChannel(kind, nil); e == nil {
				ch.Close()
				t.Fatal("gateway channel accepted", kind)
			}
		}
		for _, kind := range []string{"tcpip-forward", "cancel-tcpip-forward", "streamlocal-forward@openssh.com", "unknown"} {
			ok, _, e := g.SendRequest(kind, true, nil)
			if e != nil || ok {
				t.Fatal("global request accepted", kind, e)
			}
		}
		for _, addr := range []string{"localhost:22", "127.0.0.1:22", "192.0.2.1:443", net.JoinHostPort(b.SessionID, "23")} {
			if c, e := g.Dial("tcp", addr); e == nil {
				c.Close()
				t.Fatal("arbitrary route accepted")
			}
		}
		// An authenticated gateway hop does not authorize the inner login:
		// an unregistered key is refused end to end by the target itself.
		if bad, e := innerClient(t, g, b, wrongSigner); e == nil {
			bad.Close()
			t.Fatal("unregistered key authenticated inner SSH")
		}
		inner.Close()
		g.Close()
	}
	// Wrong key and unsigned probes never acquire stream capacity.
	if c, e := gatewayClient(t, f, b, wrongSigner); e == nil {
		c.Close()
		t.Fatal("wrong gateway key")
	}
	probe := &probeSigner{Signer: gatewaySigner}
	if c, e := gatewayClient(t, f, b, probe); e == nil {
		c.Close()
		t.Fatal("unsigned authentication")
	}
	if !probe.requested {
		t.Fatal("probe did not reach signing boundary")
	}
	waitUsage(t, f.service, baseline, 0)
	admission.Stop()
	select {
	case <-registration.Done():
	case <-time.After(time.Second):
		t.Fatal("stop did not join")
	}
	waitOffline(t, f.service.Authority())
	waitUsage(t, f.service, 0, 0)
}

type probeSigner struct {
	ssh.Signer
	requested bool
}

func (p *probeSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	p.requested = true
	return nil, errors.New("synthetic unsigned probe")
}
func waitStreams(t *testing.T, s *relay.Service, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, n := s.TransportUsage()
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("stream reservation mismatch", n, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestP02RelayWireRejections(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
		code websocket.StatusCode
	}{
		{"zero_window", wire(protocol.WINDOW, 99, []byte{0, 0, 0, 0}), websocket.StatusProtocolError},
		{"future_data", wire(protocol.DATA, 99, []byte{1}), websocket.StatusProtocolError},
		{"repeated_auth", wire(protocol.AUTH, 0, nil), websocket.StatusProtocolError},
		{"oversize", bytes.Repeat([]byte{0}, protocol.MaxMessage+1), websocket.StatusMessageTooBig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			id, _ := target(t)
			c, ch := f.connect(protocol.Register)
			defer c.CloseNow()
			proof, e := id.RegisterProof(ch, f.invite())
			if e != nil {
				t.Fatal(e)
			}
			sendFrame(t, c, protocol.AUTH, protocol.EncodeRegister(proof))
			readAccepted(t, c)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if e := c.Write(ctx, websocket.MessageBinary, tc.raw); e != nil {
				t.Fatal(e)
			}
			_, _, e = c.Read(ctx)
			if websocket.CloseStatus(e) != tc.code {
				t.Fatal("close", websocket.CloseStatus(e), e)
			}
			waitOffline(t, f.service.Authority())
			waitStreams(t, f.service, 0)
		})
	}
}
func wire(kind byte, id uint64, payload []byte) []byte {
	b, _ := protocol.Encode(protocol.Frame{Type: kind, Stream: id, Payload: payload})
	return b
}

func TestP02GatewayListenerOwnership(t *testing.T) {
	for _, unexpected := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "listener_failure"}[unexpected], func(t *testing.T) {
			f := newFixture(t)
			id, _ := target(t)
			reg, e := id.Dial(context.Background(), f.server.URL, f.invite(), f.server.Client())
			if e != nil {
				t.Fatal(e)
			}
			defer reg.Close()
			b := f.route(t, id)
			gs := f.helper.Signer
			ls := f.helper.Signer
			native, e := gatewayClient(t, f, b, gs)
			if e != nil {
				t.Fatal(e)
			}
			defer native.Close()
			inner, e := innerClient(t, native, b, ls)
			if e != nil {
				t.Fatal(e)
			}
			defer inner.Close()
			if unexpected {
				_ = f.native.Close()
			} else {
				f.nativeCancel()
			}
			select {
			case e := <-f.nativeDone:
				if unexpected && e == nil {
					t.Fatal("missing listener error")
				}
				f.nativeDone <- nil
			case <-time.After(time.Second):
				t.Fatal("native owner failed to join active SSH")
			}
			// The listener owner joined its helper connections; the target's
			// independent WSS registration stays admitted.
			select {
			case <-reg.Done():
				t.Fatal("native listener ownership ended the target registration")
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
}

// TestP09ControllerIngressRemoved: helpers reach the gateway only with
// standard OpenSSH, so the retired /v1/controller WSS helper ingress refuses
// the upgrade before any SSH byte, like any other unknown path.
func TestP09ControllerIngressRemoved(t *testing.T) {
	f := newFixture(t)
	for _, subprotocol := range []string{"syt.ssh.v1", protocol.Subprotocol} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		c, response, e := websocket.Dial(ctx, "wss"+f.server.URL[5:]+"/v1/controller", &websocket.DialOptions{HTTPClient: f.server.Client(), Subprotocols: []string{subprotocol}})
		cancel()
		if c != nil {
			c.CloseNow()
		}
		if e == nil || response == nil || response.StatusCode != http.StatusForbidden {
			t.Fatal("retired controller WSS ingress accepted", subprotocol)
		}
		response.Body.Close()
	}
	if _, n := f.service.TransportUsage(); n != 0 {
		t.Fatal("refused ingress acquired stream capacity")
	}
}

func TestP02HTTPTimeoutDoesNotExpireWSS(t *testing.T) {
	f := newFixture(t)
	f.document.Session.UnauthenticatedHandshakeTimeout = 1000000000
	f.restart()
	id, _ := target(t)
	reg, e := id.Dial(context.Background(), f.server.URL, f.invite(), f.server.Client())
	if e != nil {
		t.Fatal(e)
	}
	defer reg.Close()
	tr := f.server.Client().Transport.(*http.Transport)
	raw, e := tls.Dial("tcp", strings.TrimPrefix(f.server.URL, "https://"), tr.TLSClientConfig)
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	if _, e = io.WriteString(raw, "GET /health HTTP/1.1\r\nHost: synthetic\r\nContent-Length: 100\r\n\r\nx"); e != nil {
		t.Fatal(e)
	}
	_, e = io.Copy(io.Discard, raw)
	if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
		t.Fatal("slow request body retained socket beyond HTTP read budget")
	}
	// Wait past the HTTP budget while exercising the upgraded transport's SSH.
	timer := time.NewTimer(1100 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-reg.Done():
		t.Fatal("HTTP deadline expired upgraded WSS")
	case <-timer.C:
	}
	b := f.route(t, id)
	gs := f.helper.Signer
	ls := f.helper.Signer
	g, e := gatewayClient(t, f, b, gs)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	inner, e := innerClient(t, g, b, ls)
	if e != nil {
		t.Fatal(e)
	}
	inner.Close()
}

func waitUsage(t *testing.T, s *relay.Service, wantBytes uint64, wantStreams int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		n, count := s.TransportUsage()
		if n == wantBytes && count == wantStreams {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("transport lease mismatch", n, count, wantBytes, wantStreams)
		}
		time.Sleep(time.Millisecond)
	}
}
func TestP02GatewayCanceledOpenRelease(t *testing.T) {
	f := newFixture(t)
	id, _ := target(t)
	raw, ch := f.connect(protocol.Register)
	defer raw.CloseNow()
	proof, e := id.RegisterProof(ch, f.invite())
	if e != nil {
		t.Fatal(e)
	}
	sendFrame(t, raw, protocol.AUTH, protocol.EncodeRegister(proof))
	accepted := readAccepted(t, raw)
	baseline, _ := f.service.TransportUsage()
	// This raw registration never hands ACCEPT to the identity; the helper
	// reads the session ID from it, as the target would print it.
	b := helperRoute{SessionID: accepted.SessionID, f: f}
	signer := f.helper.Signer
	g, e := gatewayClient(t, f, b, signer)
	if e != nil {
		t.Fatal(e)
	}
	opened := make(chan error, 1)
	go func() {
		c, e := g.Dial("tcp", net.JoinHostPort(b.SessionID, "22"))
		if c != nil {
			c.Close()
		}
		opened <- e
	}()
	frame, e := readFrame(raw)
	if e != nil || frame.Type != protocol.OPEN {
		t.Fatal("no bounded OPEN", e)
	}
	g.Close()
	select {
	case e := <-opened:
		if e == nil {
			t.Fatal("canceled open succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("gateway cancellation not propagated")
	}
	reset, e := readFrame(raw)
	if e != nil || reset.Type != protocol.RESET || reset.Stream != frame.Stream {
		t.Fatal("pending OPEN not canceled", e)
	}
	waitUsage(t, f.service, baseline, 0)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e := raw.Write(ctx, websocket.MessageBinary, wire(protocol.OPENOK, frame.Stream, nil)); e != nil {
		t.Fatal(e)
	}
	// A late expected ACK must leave the unrelated gateway transport usable.
	next, e := gatewayClient(t, f, b, signer)
	if e != nil {
		t.Fatal(e)
	}
	next.Close()
	waitUsage(t, f.service, baseline, 0)
	raw.CloseNow()
	waitOffline(t, f.service.Authority())
	waitUsage(t, f.service, 0, 0)
}
