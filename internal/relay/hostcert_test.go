package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"golang.org/x/crypto/ssh"
)

// parseHostCertificate decodes an ACCEPT certificate slot.
func parseHostCertificate(t *testing.T, raw []byte) *ssh.Certificate {
	t.Helper()
	k, e := ssh.ParsePublicKey(raw)
	if e != nil {
		t.Fatal("host certificate does not parse: ", e)
	}
	c, ok := k.(*ssh.Certificate)
	if !ok {
		t.Fatal("host certificate slot holds a plain key")
	}
	return c
}

// helperChecker is how a helper with only the published CA line verifies a
// target: HostKeyFallback is nil, so a plain host key is never accepted.
func helperChecker(ca ssh.PublicKey) *ssh.CertChecker {
	return &ssh.CertChecker{IsHostAuthority: func(auth ssh.PublicKey, _ string) bool {
		return bytes.Equal(auth.Marshal(), ca.Marshal())
	}}
}

func caPublic(t *testing.T, a *Authority) ssh.PublicKey {
	t.Helper()
	k, e := ssh.NewPublicKey(a.infrastructure.HostCA.Public())
	if e != nil {
		t.Fatal(e)
	}
	return k
}

func checkHost(c *ssh.CertChecker, sessionID string, key ssh.PublicKey) error {
	return c.CheckHostKey(net.JoinHostPort(sessionID, "22"), &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}, key)
}

func TestP09HostCertificateFields(t *testing.T) {
	a := testAuthority(t, 4)
	invite, _ := a.Issue()
	p, auth, _ := registration(t, a, invite)
	accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	if _, e := protocol.EncodeAccept(accepted); e != nil {
		t.Fatal("ACCEPT with certificate not encodable: ", e)
	}
	c := parseHostCertificate(t, accepted.HostCertificate)
	if c.CertType != ssh.HostCert {
		t.Fatal("not a host certificate")
	}
	if len(c.ValidPrincipals) != 1 || c.ValidPrincipals[0] != accepted.SessionID {
		t.Fatalf("principals %q", c.ValidPrincipals)
	}
	if c.ValidAfter != 0 || c.ValidBefore != ssh.CertTimeInfinity {
		t.Fatalf("certificate introduces a lifetime: %d..%d", c.ValidAfter, c.ValidBefore)
	}
	if c.KeyId != HostCertificateKeyID || strings.Contains(c.KeyId, accepted.SessionID) {
		t.Fatalf("key ID %q", c.KeyId)
	}
	if len(c.CriticalOptions) != 0 || len(c.Extensions) != 0 {
		t.Fatal("host certificate carries options or extensions")
	}
	host, _ := ssh.NewPublicKey(ed25519.PublicKey(auth.Tuple.HostPublic[:]))
	if !bytes.Equal(c.Key.Marshal(), host.Marshal()) {
		t.Fatal("certificate certifies a key other than the registered host key")
	}
	ca := caPublic(t, a)
	if !bytes.Equal(c.SignatureKey.Marshal(), ca.Marshal()) {
		t.Fatal("certificate not signed by the host CA")
	}
	if e := checkHost(helperChecker(ca), accepted.SessionID, c); e != nil {
		t.Fatal("helper rejected a correct certificate: ", e)
	}
	// The ticket binds the certified host key for later re-issue.
	ticket, e := protocol.ParseTicket(accepted.Ticket)
	if e != nil || ticket.Tuple.HostPublic != auth.Tuple.HostPublic {
		t.Fatal("ticket does not bind the host key")
	}
}

func TestP09HelperRejectsWrongHostIdentity(t *testing.T) {
	a := testAuthority(t, 4)
	ca := caPublic(t, a)
	register := func() protocol.Accept {
		invite, _ := a.Issue()
		p, auth, _ := registration(t, a, invite)
		accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(owner.Close)
		return accepted
	}
	first, second := register(), register()
	cert := parseHostCertificate(t, first.HostCertificate)
	checker := helperChecker(ca)
	if e := checkHost(checker, first.SessionID, cert); e != nil {
		t.Fatal(e)
	}
	// Another session's valid certificate does not vouch for this session.
	if e := checkHost(checker, second.SessionID, cert); e == nil {
		t.Fatal("certificate for another session ID accepted")
	}
	// A principal that is not this session ID, signed by the right CA.
	signer, _ := ssh.NewSignerFromKey(a.infrastructure.HostCA)
	wrong := *cert
	wrong.ValidPrincipals = []string{"syt-aaaaaaaaaa"}
	if e := wrong.SignCert(rand.Reader, signer); e != nil {
		t.Fatal(e)
	}
	if e := checkHost(checker, first.SessionID, &wrong); e == nil {
		t.Fatal("wrong principal accepted")
	}
	// The right principal signed by a different CA.
	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	rogueSigner, _ := ssh.NewSignerFromKey(rogue)
	forged := *cert
	if e := forged.SignCert(rand.Reader, rogueSigner); e != nil {
		t.Fatal(e)
	}
	if e := checkHost(checker, first.SessionID, &forged); e == nil {
		t.Fatal("certificate from a wrong CA accepted")
	}
	// The plain host key, without its certificate.
	if e := checkHost(checker, first.SessionID, cert.Key); e == nil {
		t.Fatal("plain host key accepted")
	}
	// A user certificate is not a host certificate.
	user := *cert
	user.CertType = ssh.UserCert
	if e := user.SignCert(rand.Reader, signer); e != nil {
		t.Fatal(e)
	}
	if e := checkHost(checker, first.SessionID, &user); e == nil {
		t.Fatal("user certificate accepted as host identity")
	}
}

// Recovery, including after a platform restart that lost every record,
// re-issues a certificate for the same session ID and host key.
func TestP09HostCertificateSurvivesRecoveryAndRestart(t *testing.T) {
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	infra := Infrastructure{Signing: s, Gateway: g, HostCA: ca}
	before, e := NewAuthority(infra, AuthLimits{4, 4, 8})
	if e != nil {
		t.Fatal(e)
	}
	invite, _ := before.Issue()
	p, auth, key := registration(t, before, invite)
	accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	owner.Close()
	checker := helperChecker(caPublic(t, before))
	same := func(name string, got protocol.Accept) {
		t.Helper()
		c := parseHostCertificate(t, got.HostCertificate)
		if got.SessionID != accepted.SessionID || c.ValidPrincipals[0] != accepted.SessionID || !bytes.Equal(c.Key.Marshal(), parseHostCertificate(t, accepted.HostCertificate).Key.Marshal()) {
			t.Fatal(name, ": certificate changed session or key")
		}
		if e := checkHost(checker, accepted.SessionID, c); e != nil {
			t.Fatal(name, ": ", e)
		}
	}
	recovered, owner, e := recoverRoute(t, before, key, accepted.Ticket)
	if e != nil {
		t.Fatal(e)
	}
	same("recovery", recovered)
	owner.Close()
	before.Close()
	after, e := NewAuthority(infra, AuthLimits{4, 4, 8})
	if e != nil {
		t.Fatal(e)
	}
	defer after.Close()
	restored, owner, e := recoverRoute(t, after, key, accepted.Ticket)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	same("platform restart", restored)
}

func TestP09HostCertificateRequiresConfiguredCA(t *testing.T) {
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	// A configuration created before the host CA existed issues no certificate.
	a, e := NewAuthority(Infrastructure{Signing: s, Gateway: g}, AuthLimits{4, 4, 8})
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	invite, _ := a.Issue()
	p, auth, _ := registration(t, a, invite)
	accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	owner.Close()
	if len(accepted.HostCertificate) != 0 {
		t.Fatal("certificate issued without a host CA")
	}
	if _, e := (Infrastructure{Signing: s, Gateway: g}).KnownHosts("relay.example", 22); !errors.Is(e, ErrHostCA) {
		t.Fatal("known_hosts rendered without a host CA")
	}
	// The host CA is a distinct infrastructure identity.
	_, short, _ := ed25519.GenerateKey(rand.Reader)
	for name, ca := range map[string]ed25519.PrivateKey{"signing": s, "gateway": g, "malformed": short[:32], "empty": {}} {
		if b, e := NewAuthority(Infrastructure{Signing: s, Gateway: g, HostCA: ca}, AuthLimits{4, 4, 8}); e == nil {
			b.Close()
			t.Fatal("host CA reusing or malformed accepted: ", name)
		}
	}
}

func TestP09KnownHostsFormat(t *testing.T) {
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	i := Infrastructure{Signing: s, Gateway: g, HostCA: ca}
	caKey, _ := ssh.NewPublicKey(ca.Public())
	gwKey, _ := ssh.NewPublicKey(g.Public())
	caText := base64.StdEncoding.EncodeToString(caKey.Marshal())
	gwText := base64.StdEncoding.EncodeToString(gwKey.Marshal())
	for _, c := range []struct {
		host string
		port uint16
		want string
	}{
		{"relay.example", 22, "relay.example"},
		{"Relay.Example", 2222, "[relay.example]:2222"},
		{"203.0.113.7", 22, "203.0.113.7"},
		{"203.0.113.7", 2200, "[203.0.113.7]:2200"},
		{"2001:db8::1", 2222, "[2001:db8::1]:2222"},
	} {
		b, e := i.KnownHosts(c.host, c.port)
		if e != nil {
			t.Fatal(c.host, e)
		}
		want := "@cert-authority share-your-terminal-*,syt-* ssh-ed25519 " + caText + "\n" + c.want + " ssh-ed25519 " + gwText + "\n"
		if string(b) != want {
			t.Fatalf("known_hosts for %s:%d:\n%s\nwant:\n%s", c.host, c.port, b, want)
		}
		// Parseable by the standard known_hosts reader as one CA and one host line.
		rest := b
		var markers []string
		for len(rest) > 0 {
			marker, hosts, _, _, next, e := ssh.ParseKnownHosts(rest)
			if e != nil {
				t.Fatal(e)
			}
			markers = append(markers, marker+":"+strings.Join(hosts, ","))
			rest = next
		}
		if len(markers) != 2 || markers[0] != "cert-authority:share-your-terminal-*,syt-*" || markers[1] != ":"+c.want {
			t.Fatalf("parsed %q", markers)
		}
	}
	for _, host := range []string{"", "a b", "a,b", "*", "relay\n", "[relay]"} {
		if _, e := i.KnownHosts(host, 22); e == nil {
			t.Fatalf("host %q accepted", host)
		}
	}
	if _, e := i.KnownHosts("relay.example", 0); e == nil {
		t.Fatal("port 0 accepted")
	}
}

func TestP09KnownHostsFromConfiguration(t *testing.T) {
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	ca, e := config.NewHostCAPrivateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	d := config.Defaults()
	d.Server.RoutingTicketSigningKey = base64.StdEncoding.EncodeToString(s)
	d.Server.GatewayHostPrivateKey = base64.StdEncoding.EncodeToString(g)
	d.Server.SSHAdvertiseHost = "gw.example"
	d.Server.SSHAdvertisePort = 22
	if _, e := KnownHosts(d); !errors.Is(e, ErrHostCA) {
		t.Fatal("configuration without a host CA rendered known_hosts", e)
	}
	d.Infrastructure.HostCAPrivateKey = ca
	b, e := KnownHosts(d)
	if e != nil {
		t.Fatal(e)
	}
	key, _ := d.Infrastructure.HostCA()
	want, _ := Infrastructure{Signing: s, Gateway: g, HostCA: key}.KnownHosts("gw.example", 22)
	if !bytes.Equal(b, want) || !bytes.Contains(b, []byte("\ngw.example ssh-ed25519 ")) {
		t.Fatalf("known_hosts %q", b)
	}
	for _, secret := range []string{ca, d.Server.GatewayHostPrivateKey, d.Server.RoutingTicketSigningKey} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatal("known_hosts exposes a private key")
		}
	}
}

func TestP09KnownHostsEndpoint(t *testing.T) {
	alice := newTestHelper(t, "alice")
	f := newGatewayFixture(t, gatewayDocument(alice.entry(true)))
	tt := f.target()
	want, e := f.service.Authority().infrastructure.KnownHosts(f.doc.Server.SSHAdvertiseHost, f.doc.Server.SSHAdvertisePort)
	if e != nil {
		t.Fatal(e)
	}
	client := f.server.Client()
	get := func(method, path string) (*http.Response, []byte) {
		t.Helper()
		r, e := http.NewRequestWithContext(context.Background(), method, f.server.URL+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		resp, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	resp, body := get(http.MethodGet, KnownHostsPath)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" || !bytes.Equal(body, want) {
		t.Fatalf("known_hosts %d %q %q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	// Platform public keys only: no session ID or target host key, ever.
	host := base64.StdEncoding.EncodeToString(parseHostCertificate(t, tt.accepted.HostCertificate).Key.Marshal())
	if bytes.Contains(body, []byte(tt.sessionID)) || bytes.Contains(body, []byte(host)) || bytes.Count(body, []byte("\n")) != 2 {
		t.Fatal("known_hosts carries session material")
	}
	for _, c := range []struct{ method, path string }{{http.MethodPost, KnownHostsPath}, {http.MethodGet, KnownHostsPath + "?x=1"}, {http.MethodDelete, KnownHostsPath}} {
		if resp, _ := get(c.method, c.path); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s: %d", c.method, c.path, resp.StatusCode)
		}
	}
	// Without a host CA the endpoint is unavailable, never partial.
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	bare, e := NewService(gatewayDocument(), Infrastructure{Signing: s, Gateway: g})
	if e != nil {
		t.Fatal(e)
	}
	defer bare.Close()
	server := httptest.NewTLSServer(bare)
	defer server.Close()
	r, e := server.Client().Get(server.URL + KnownHostsPath)
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusServiceUnavailable {
		t.Fatal("known_hosts without host CA", r.StatusCode)
	}
}
