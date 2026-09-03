package session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

func TestP02HandshakeFailureClassification(t *testing.T) {
	for _, class := range []pe.RetryClass{pe.TransientTransport, pe.IdempotentFetch} {
		for _, e := range []error{io.EOF, io.ErrUnexpectedEOF, &net.OpError{Op: "read", Err: io.EOF}, context.DeadlineExceeded, websocket.CloseError{Code: 1013}, websocket.CloseError{Code: 1001}} {
			got := handshakeError(context.Background(), e, protocol.Recover, true, class)
			if !pe.CanRetry(got, class) {
				t.Fatalf("retryable transport misclassified: %T %v", e, got)
			}
			if pe.CanRetry(got, pe.Never) {
				t.Fatal("operation replay enabled")
			}
		}
		for _, e := range []error{protocol.ErrProtocol, protocol.ErrTooLarge, websocket.CloseError{Code: 1008, Reason: "synthetic-secret"}, websocket.CloseError{Code: 1002}, websocket.CloseError{Code: 1009}, errors.New("synthetic-secret")} {
			got := handshakeError(context.Background(), e, protocol.Recover, true, class)
			if pe.CanRetry(got, class) || got.Error() == e.Error() && e.Error() == "synthetic-secret" {
				t.Fatal("unsafe classification")
			}
		}
	}
	got := handshakeError(context.Background(), websocket.CloseError{Code: 1008}, protocol.Register, true, pe.IdempotentFetch)
	if !errors.Is(got, ErrRegistrationIncomplete) {
		t.Fatal(got)
	}
	got = handshakeError(context.Background(), io.EOF, protocol.Register, true, pe.IdempotentFetch)
	if !pe.CanRetry(got, pe.IdempotentFetch) {
		t.Fatal("lost ACCEPT is same-tuple fetch", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if pe.CanRetry(handshakeError(ctx, io.EOF, protocol.Recover, true, pe.TransientTransport), pe.TransientTransport) {
		t.Fatal("cancel retried")
	}
	for _, e := range []error{x509.UnknownAuthorityError{}, x509.HostnameError{}, x509.CertificateInvalidError{}} {
		if pe.CanRetry(dialError(context.Background(), fmt.Errorf("wrapped: %w", e), nil, pe.TransientTransport), pe.TransientTransport) {
			t.Fatal("TLS trust failure retried")
		}
	}
	for _, status := range []int{301, 400, 401, 403, 404} {
		if pe.CanRetry(dialError(context.Background(), io.EOF, &http.Response{StatusCode: status}, pe.TransientTransport), pe.TransientTransport) {
			t.Fatal("HTTP refusal retried")
		}
	}
}

func TestP02TargetTLSCannotBypassVerification(t *testing.T) {
	var called atomic.Bool
	dial := func(context.Context, string, string) (net.Conn, error) {
		called.Store(true)
		return nil, protocol.ErrProtocol
	}
	transports := []http.RoundTripper{&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: dial}, &http.Transport{TLSClientConfig: &tls.Config{ServerName: "other.example"}, DialContext: dial}, &http.Transport{DialTLSContext: dial}, &http.Transport{DialTLS: func(string, string) (net.Conn, error) { called.Store(true); return nil, protocol.ErrProtocol }}, targetBypass{&called}}
	for _, transport := range transports {
		called.Store(false)
		id, _ := identity(t)
		r, e := id.Dial(context.Background(), "https://synthetic.example", [32]byte{}, &http.Client{Transport: transport})
		if e == nil {
			r.Close()
			t.Fatal("target TLS bypass accepted")
		}
		if !errors.Is(e, protocol.ErrProtocol) || called.Load() {
			t.Fatal("target dialed before rejecting unsafe TLS")
		}
	}
}

type targetBypass struct{ called *atomic.Bool }

func (t targetBypass) RoundTrip(*http.Request) (*http.Response, error) {
	t.called.Store(true)
	return nil, protocol.ErrProtocol
}

// signHost issues a host certificate the way the platform does: the tuple's
// host key, one principal, no lifetime.
func signHost(t *testing.T, ca ed25519.PrivateKey, host [32]byte, principal string) []byte {
	t.Helper()
	key, e := ssh.NewPublicKey(ed25519.PublicKey(host[:]))
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(ca)
	if e != nil {
		t.Fatal(e)
	}
	c := &ssh.Certificate{Key: key, CertType: ssh.HostCert, KeyId: "syt-target", ValidPrincipals: []string{principal}, ValidBefore: ssh.CertTimeInfinity}
	if e = c.SignCert(rand.Reader, signer); e != nil {
		t.Fatal(e)
	}
	return c.Marshal()
}

// sendHelperKeys writes one HELPERKEYS frame the way the relay mux does.
func sendHelperKeys(ctx context.Context, c *websocket.Conn, h protocol.HelperKeys) error {
	b, e := protocol.EncodeHelperKeys(h)
	if e != nil {
		return e
	}
	return send(ctx, c, protocol.HELPERKEYS, b)
}

// acceptRelay completes HELLO/CHALLENGE/AUTH and answers with the ACCEPT
// payload built by ack from a valid Accept for the presented tuple.
func acceptRelay(t *testing.T, ack func(protocol.Accept) []byte) *httptest.Server {
	return acceptRelayTuple(t, func(a protocol.Accept, _ protocol.Tuple) []byte { return ack(a) })
}

// acceptRelayTuple also hands ack the registered tuple, for host certificates.
func acceptRelayTuple(t *testing.T, ack func(protocol.Accept, protocol.Tuple) []byte) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol.Subprotocol}})
		if e != nil {
			return
		}
		defer c.CloseNow()
		ctx := r.Context()
		if f, e := receive(ctx, c); e != nil || f.Type != protocol.HELLO {
			t.Error("HELLO missing")
			return
		}
		var challenge protocol.Challenge
		rand.Read(challenge.DeploymentID[:])
		rand.Read(challenge.Nonce[:])
		if send(ctx, c, protocol.CHALLENGE, protocol.EncodeChallenge(challenge)) != nil {
			return
		}
		f, e := receive(ctx, c)
		if e != nil || f.Type != protocol.AUTH {
			t.Error("AUTH missing")
			return
		}
		proof, e := protocol.ParseRegister(f.Payload)
		if e != nil {
			t.Error("AUTH invalid")
			return
		}
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		ticket := protocol.SignTicket(protocol.Ticket{DeploymentID: challenge.DeploymentID, Tuple: proof.Tuple, SessionID: "syt-k7m2p9x4qa", SigningKeyID: protocol.IdentityID("key", key.Public().(ed25519.PublicKey))}, key)
		if send(ctx, c, protocol.ACCEPT, ack(protocol.Accept{Generation: 1, MaxStreams: 1, Ticket: protocol.EncodeTicket(ticket), SessionID: "syt-k7m2p9x4qa"}, proof.Tuple)) != nil {
			return
		}
		// Like the platform, the first frame after ACCEPT is the helper list.
		if sendHelperKeys(ctx, c, protocol.HelperKeys{Revision: 1, Keys: []protocol.HelperKey{}}) != nil {
			return
		}
		for {
			if _, _, e := c.Read(ctx); e != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func TestP09RegistrationCarriesSessionIDAndCertificate(t *testing.T) {
	const sessionID = "syt-k7m2p9x4qa"
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	var cert []byte
	server := acceptRelayTuple(t, func(a protocol.Accept, tuple protocol.Tuple) []byte {
		cert = signHost(t, ca, tuple.HostPublic, sessionID)
		a.SessionID, a.HostCertificate = sessionID, cert
		b, e := protocol.EncodeAccept(a)
		if e != nil {
			t.Error(e)
		}
		return b
	})
	id, _ := identity(t)
	reg, e := id.Dial(context.Background(), server.URL, [32]byte{}, server.Client())
	if e != nil {
		t.Fatal(e)
	}
	defer reg.Close()
	if reg.SessionID() != sessionID {
		t.Fatalf("session ID %q", reg.SessionID())
	}
	got := reg.HostCertificate()
	if !bytes.Equal(got, cert) {
		t.Fatal("host certificate slot lost")
	}
	got[0] ^= 1
	if !bytes.Equal(reg.HostCertificate(), cert) {
		t.Fatal("host certificate returned by reference")
	}
	if !id.HasTicket() {
		t.Fatal("ticket not retained")
	}
	// The inner SSH server now presents exactly that certificate.
	signer, e := id.HostSigner()
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), cert) {
		t.Fatal("inner host identity is not the platform certificate")
	}
}

// Registration submits the fresh host key, and only a certificate for exactly
// that key and session ID, without a lifetime, is accepted as host identity.
func TestP09RegistrationRejectsWrongHostCertificate(t *testing.T) {
	const sessionID = "syt-k7m2p9x4qa"
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	reissue := func(raw []byte, change func(*ssh.Certificate)) []byte {
		k, _ := ssh.ParsePublicKey(raw)
		c := k.(*ssh.Certificate)
		change(c)
		signer, _ := ssh.NewSignerFromKey(ca)
		if e := c.SignCert(rand.Reader, signer); e != nil {
			t.Fatal(e)
		}
		return c.Marshal()
	}
	otherHost, _, _ := ed25519.GenerateKey(rand.Reader)
	otherKey, _ := ssh.NewPublicKey(otherHost)
	for name, bad := range map[string]func(protocol.Tuple) []byte{
		"other session": func(tu protocol.Tuple) []byte { return signHost(t, ca, tu.HostPublic, "syt-k7m2p9x4qb") },
		"other host key": func(protocol.Tuple) []byte {
			var h [32]byte
			copy(h[:], otherHost)
			return signHost(t, ca, h, sessionID)
		},
		"two principals": func(tu protocol.Tuple) []byte {
			return reissue(signHost(t, ca, tu.HostPublic, sessionID), func(c *ssh.Certificate) { c.ValidPrincipals = append(c.ValidPrincipals, "syt-k7m2p9x4qb") })
		},
		"lifetime": func(tu protocol.Tuple) []byte {
			return reissue(signHost(t, ca, tu.HostPublic, sessionID), func(c *ssh.Certificate) { c.ValidBefore = 1 << 40 })
		},
		"user certificate": func(tu protocol.Tuple) []byte {
			return reissue(signHost(t, ca, tu.HostPublic, sessionID), func(c *ssh.Certificate) { c.CertType = ssh.UserCert })
		},
		"bad signature": func(tu protocol.Tuple) []byte {
			b := signHost(t, ca, tu.HostPublic, sessionID)
			b[len(b)-1] ^= 1
			return b
		},
		"plain key": func(protocol.Tuple) []byte { return otherKey.Marshal() },
		"not a key": func(protocol.Tuple) []byte { return bytes.Repeat([]byte{0x5a}, 320) },
	} {
		t.Run(name, func(t *testing.T) {
			server := acceptRelayTuple(t, func(a protocol.Accept, tuple protocol.Tuple) []byte {
				a.HostCertificate = bad(tuple)
				b, e := protocol.EncodeAccept(a)
				if e != nil {
					t.Error(e)
				}
				return b
			})
			id, _ := identity(t)
			reg, e := id.Dial(context.Background(), server.URL, [32]byte{}, server.Client())
			if e == nil {
				reg.Close()
				t.Fatal("wrong host certificate accepted")
			}
			if !errors.Is(e, protocol.ErrProtocol) || id.HasTicket() {
				t.Fatalf("wrong host certificate: %v ticket=%v", e, id.HasTicket())
			}
		})
	}
	// The registration proof itself carries the fresh host key.
	server := acceptRelayTuple(t, func(a protocol.Accept, tuple protocol.Tuple) []byte {
		b, _ := protocol.EncodeAccept(a)
		return b
	})
	id, _ := identity(t)
	reg, e := id.Dial(context.Background(), server.URL, [32]byte{}, server.Client())
	if e != nil {
		t.Fatal(e)
	}
	defer reg.Close()
	tuple, _ := id.Tuple()
	if tuple.HostPublic == [32]byte{} || !bytes.Equal(tuple.HostPublic[:], id.host.Public().(ed25519.PublicKey)) {
		t.Fatal("tuple does not carry the host key")
	}
	// Without a certificate the plain host key is served; helpers' CA-only
	// known_hosts then refuses it.
	signer, _ := id.HostSigner()
	if _, isCert := signer.PublicKey().(*ssh.Certificate); isCert {
		t.Fatal("certificate invented")
	}
}

// The recovery ticket binds the session ID, so an ACCEPT announcing no ID or
// an ID other than the signed one is refused and no ticket is retained.
func TestP09RegistrationRejectsSessionIDNotInTicket(t *testing.T) {
	for name, announced := range map[string]string{"absent": "", "different": "syt-k7m2p9x4qb"} {
		t.Run(name, func(t *testing.T) {
			server := acceptRelay(t, func(a protocol.Accept) []byte {
				a.SessionID = announced
				b, _ := protocol.EncodeAccept(a)
				return b
			})
			id, _ := identity(t)
			reg, e := id.Dial(context.Background(), server.URL, [32]byte{}, server.Client())
			if e == nil {
				reg.Close()
				t.Fatal("ACCEPT with a session ID outside the ticket registered")
			}
			if id.HasTicket() {
				t.Fatal("ticket retained")
			}
		})
	}
}

func TestP09RegistrationRejectsMalformedSessionAck(t *testing.T) {
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	certLen := 0
	valid := func(a protocol.Accept, tuple protocol.Tuple) []byte {
		cert := signHost(t, ca, tuple.HostPublic, "syt-k7m2p9x4qa")
		certLen = len(cert)
		a.SessionID, a.HostCertificate = "syt-k7m2p9x4qa", cert
		b, e := protocol.EncodeAccept(a)
		if e != nil {
			t.Error(e)
		}
		return b
	}
	sidAt := func(b []byte) int { return 16 + len(b) - (16 + 1 + protocol.SessionIDLength + 2 + certLen) }
	for name, tamper := range map[string]func([]byte) []byte{
		"uppercase":       func(b []byte) []byte { i := sidAt(b); copy(b[i+1:], "SYT-K7M2P9X4QA"); return b },
		"excluded symbol": func(b []byte) []byte { i := sidAt(b); b[i+1+13] = 'o'; return b },
		"non-ascii":       func(b []byte) []byte { i := sidAt(b); b[i+1+13] = 0xc3; return b },
		"length":          func(b []byte) []byte { i := sidAt(b); b[i] = 13; return b },
		"trailing":        func(b []byte) []byte { return append(b, 0) },
		"cert overstated": func(b []byte) []byte { b[len(b)-certLen-1]++; return b },
		"truncated":       func(b []byte) []byte { return b[:len(b)-1] },
		"legacy layout":   func(b []byte) []byte { return b[:sidAt(b)] },
	} {
		t.Run(name, func(t *testing.T) {
			server := acceptRelayTuple(t, func(a protocol.Accept, tuple protocol.Tuple) []byte { return tamper(valid(a, tuple)) })
			id, _ := identity(t)
			reg, e := id.Dial(context.Background(), server.URL, [32]byte{}, server.Client())
			if e == nil {
				reg.Close()
				t.Fatal("malformed ACCEPT registered")
			}
			if !errors.Is(e, protocol.ErrProtocol) || id.HasTicket() {
				t.Fatalf("malformed ACCEPT: %v ticket=%v", e, id.HasTicket())
			}
		})
	}
}
