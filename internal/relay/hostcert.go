package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// ErrHostCA reports that no host certificate authority is configured, so no
// helper known_hosts can be published and no host certificate can be issued.
var ErrHostCA = errors.New("host certificate authority not configured")

// HostCertificateKeyID is the fixed certificate key ID. It names the product,
// never a session, route or target, because OpenSSH clients may log it.
const HostCertificateKeyID = "share-your-terminal-target"

// KnownHostsPattern matches every session ID and nothing else, so the host CA
// is trusted only for this product's sessions.
const KnownHostsPattern = protocol.HelperNamePrefix + "*," + protocol.SessionIDPrefix + "*"

// hostCertificate signs an OpenSSH host certificate for one target's fresh
// per-launch host key. Both names identify only that session. Validity
// is unbounded (ValidAfter 0, ValidBefore CertTimeInfinity): the certificate
// introduces no session lifetime. Without a host CA it returns no certificate.
func (i Infrastructure) hostCertificate(sessionID string, host [32]byte, fullName bool) ([]byte, error) {
	if i.HostCA == nil {
		return nil, nil
	}
	if !protocol.ValidSessionID(sessionID) || host == [32]byte{} {
		return nil, ErrAuthorization
	}
	key, e := ssh.NewPublicKey(ed25519.PublicKey(host[:]))
	if e != nil {
		return nil, ErrAuthorization
	}
	signer, e := ssh.NewSignerFromKey(i.HostCA)
	if e != nil {
		return nil, ErrAuthorization
	}
	c := &ssh.Certificate{Key: key, CertType: ssh.HostCert, KeyId: HostCertificateKeyID, ValidPrincipals: []string{sessionID}, ValidAfter: 0, ValidBefore: ssh.CertTimeInfinity}
	if fullName {
		c.ValidPrincipals = append(c.ValidPrincipals, protocol.HelperName(sessionID))
	}
	if e = c.SignCert(rand.Reader, signer); e != nil {
		return nil, ErrAuthorization
	}
	b := c.Marshal()
	if len(b) > protocol.MaxHostCertificate {
		return nil, ErrAuthorization
	}
	return b, nil
}

// KnownHosts renders the helper's one-time known_hosts lines from platform
// public keys only: the host CA for every session ID, then the gateway host
// key under the address helpers pass to `ssh -J` (the bare host for port 22,
// otherwise [host]:port). It contains no session ID or target key.
func (i Infrastructure) KnownHosts(host string, port uint16) ([]byte, error) {
	if i.HostCA == nil {
		return nil, ErrHostCA
	}
	if i.validate() != nil || host == "" || port == 0 || strings.ContainsAny(host, " \t\r\n,*?!#@[]") {
		return nil, ErrAuthorization
	}
	ca, e := ssh.NewPublicKey(i.HostCA.Public())
	if e != nil {
		return nil, ErrAuthorization
	}
	gateway, e := ssh.NewPublicKey(i.Gateway.Public())
	if e != nil {
		return nil, ErrAuthorization
	}
	address := knownhosts.Normalize(net.JoinHostPort(strings.ToLower(host), strconv.Itoa(int(port))))
	text := "@cert-authority " + KnownHostsPattern + " " + authorizedKey(ca) + "\n" + knownhosts.Line([]string{address}, gateway) + "\n"
	return []byte(text), nil
}

func authorizedKey(k ssh.PublicKey) string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
}

// KnownHostsPath is the public, unauthenticated helper known_hosts endpoint.
const KnownHostsPath = "/ssh/known_hosts"

// serveKnownHosts publishes the fixed helper known_hosts lines. They hold
// platform public keys only, are identical for every caller and session, and
// the request is neither logged nor counted.
func (s *Service) serveKnownHosts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "refused", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed || len(s.knownHosts) == 0 {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(s.knownHosts)))
	_, _ = w.Write(s.knownHosts)
}

// infrastructureKeys decodes the configured infrastructure identities without
// reading TLS material. It never generates or persists keys.
func infrastructureKeys(d config.Document) (Infrastructure, error) {
	var i Infrastructure
	if d.Validate() != nil {
		return i, ErrAuthorization
	}
	signing, e := decodePrivate(d.Server.RoutingTicketSigningKey)
	if e != nil {
		return i, e
	}
	gateway, e := decodePrivate(d.Server.GatewayHostPrivateKey)
	if e != nil {
		return i, e
	}
	i = Infrastructure{Signing: signing, Gateway: gateway}
	if d.Infrastructure.HostCAPrivateKey != "" {
		if i.HostCA, e = d.Infrastructure.HostCA(); e != nil {
			return Infrastructure{}, ErrAuthorization
		}
	}
	if i.validate() != nil {
		return Infrastructure{}, ErrAuthorization
	}
	return i, nil
}

// KnownHosts renders the helper known_hosts lines for one validated
// configuration: its infrastructure keys and advertised gateway address.
func KnownHosts(d config.Document) ([]byte, error) {
	i, e := infrastructureKeys(d)
	if e != nil {
		return nil, e
	}
	return i.KnownHosts(d.Server.SSHAdvertiseHost, d.Server.SSHAdvertisePort)
}
