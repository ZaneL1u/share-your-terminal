// Package session owns consent-gated ephemeral target identities and registration.
package session

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"

	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"golang.org/x/crypto/ssh"
)

// ErrIdentity is safe to display without disclosing identity fields.
var ErrIdentity = errors.New("session identity unavailable")

// Identity must not be copied. All private purposes remain target-local.
// Each process generates only a fresh host key and route-recovery key: helpers
// authenticate with platform-registered keys at both the gateway and the inner
// SSH layer, so no per-session controller login or gateway key exists.
type Identity struct {
	mu          sync.Mutex
	admission   *lifecycle.Session
	tuple       protocol.Tuple
	host, route ed25519.PrivateKey
	ticket      []byte
	// certificate is the platform host certificate for host under the current
	// session ID, from the latest ACCEPT; nil when the platform sent none.
	certificate      *ssh.Certificate
	reportedChannels uint32
}

// New checks the live P01 boundary before generating any identity material.
func New(admission *lifecycle.Session) (*Identity, error) {
	if e := admission.Check(); e != nil {
		return nil, e
	}
	i := &Identity{admission: admission}
	for _, key := range []*ed25519.PrivateKey{&i.host, &i.route} {
		_, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return nil, ErrIdentity
		}
		*key = k
	}
	if _, e := rand.Read(i.tuple.RouteID[:]); e != nil {
		return nil, ErrIdentity
	}
	if _, e := rand.Read(i.tuple.ProcessNonce[:]); e != nil {
		return nil, ErrIdentity
	}
	copy(i.tuple.RoutePublic[:], i.route.Public().(ed25519.PublicKey))
	copy(i.tuple.HostPublic[:], i.host.Public().(ed25519.PublicKey))
	if e := admission.Check(); e != nil {
		return nil, e
	}
	return i, nil
}

// Check is required again at registration and each later SSH admission.
func (i *Identity) Check() error {
	if i == nil {
		return ErrIdentity
	}
	return i.admission.Check()
}

// Tuple returns only the public relay authorization tuple.
func (i *Identity) Tuple() (protocol.Tuple, error) {
	if e := i.Check(); e != nil {
		return protocol.Tuple{}, e
	}
	return i.tuple, nil
}

// RegisterProof signs only while the original local admission remains live.
func (i *Identity) RegisterProof(c protocol.Challenge, invite [32]byte) (protocol.RegisterAuth, error) {
	if e := i.Check(); e != nil {
		return protocol.RegisterAuth{}, e
	}
	a := protocol.RegisterAuth{Invitation: invite, Tuple: i.tuple}
	copy(a.Signature[:], ed25519.Sign(i.route, protocol.RegisterTranscript(c, i.tuple)))
	return a, nil
}

// RecoveryProof uses the retained ticket with a new connection challenge.
func (i *Identity) RecoveryProof(c protocol.Challenge) ([]byte, error) {
	if e := i.Check(); e != nil {
		return nil, e
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.ticket) == 0 {
		return nil, ErrIdentity
	}
	var sig [64]byte
	copy(sig[:], ed25519.Sign(i.route, protocol.RecoverTranscript(c, i.ticket)))
	return protocol.EncodeRecover(i.ticket, sig)
}

// Accept validates every tuple field before retaining a TLS-delivered ticket.
// The relay signature is checked by the relay on recovery; TLS authenticates
// delivery here because v1 does not distribute a ticket signing public key.
// A host certificate, when present, must certify exactly this process's host
// key for exactly the announced session ID, without a lifetime; it replaces
// any earlier one. The CA itself is the helper's trust anchor, not the target's.
func (i *Identity) Accept(c protocol.Challenge, a protocol.Accept) error {
	if e := i.Check(); e != nil {
		return e
	}
	t, e := protocol.ParseTicket(a.Ticket)
	if e != nil || t.Tuple != i.tuple || t.DeploymentID != c.DeploymentID || t.SessionID != a.SessionID || a.Generation == 0 || a.MaxStreams == 0 || a.MaxStreams > 65536 {
		return protocol.ErrProtocol
	}
	var certificate *ssh.Certificate
	if len(a.HostCertificate) != 0 {
		if certificate, e = hostCertificate(a.HostCertificate, i.host.Public().(ed25519.PublicKey), a.SessionID); e != nil {
			return protocol.ErrProtocol
		}
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if e := i.Check(); e != nil {
		return e
	}
	i.ticket = append([]byte(nil), a.Ticket...)
	i.certificate = certificate
	return nil
}

// hostCertificate accepts only an OpenSSH host certificate for host whose
// principals identify exactly sessionID, valid from 0 to CertTimeInfinity (no session
// lifetime), without critical options or extensions, and self-consistently
// signed by its stated authority.
func hostCertificate(raw []byte, host ed25519.PublicKey, sessionID string) (*ssh.Certificate, error) {
	k, e := ssh.ParsePublicKey(raw)
	if e != nil {
		return nil, ErrIdentity
	}
	c, ok := k.(*ssh.Certificate)
	if !ok || c.CertType != ssh.HostCert || !validPrincipals(c.ValidPrincipals, sessionID) || c.ValidAfter != 0 || c.ValidBefore != ssh.CertTimeInfinity || len(c.CriticalOptions) != 0 || len(c.Extensions) != 0 || c.SignatureKey == nil {
		return nil, ErrIdentity
	}
	expected, e := ssh.NewPublicKey(host)
	if e != nil || !bytes.Equal(c.Key.Marshal(), expected.Marshal()) {
		return nil, ErrIdentity
	}
	checker := ssh.CertChecker{}
	if checker.CheckCert(sessionID, c) != nil {
		return nil, ErrIdentity
	}
	return c, nil
}

// HasTicket distinguishes registration-incomplete from recoverable disconnection.
func (i *Identity) HasTicket() bool { i.mu.Lock(); defer i.mu.Unlock(); return len(i.ticket) != 0 }

// HostSigner exposes a signer only to a currently admitted target SSH server.
// With a platform host certificate the server presents only the certificate,
// so helpers verify it against the host CA in their known_hosts.
func (i *Identity) HostSigner() (ssh.Signer, error) {
	if e := i.Check(); e != nil {
		return nil, e
	}
	signer, e := ssh.NewSignerFromKey(i.host)
	if e != nil {
		return nil, e
	}
	i.mu.Lock()
	certificate := i.certificate
	i.mu.Unlock()
	if certificate == nil {
		return signer, nil
	}
	return ssh.NewCertSigner(certificate, signer)
}

// MarshalJSON refuses accidental persistence of target identity state.
func (*Identity) MarshalJSON() ([]byte, error) { return nil, ErrIdentity }

func validPrincipals(names []string, id string) bool {
	return protocol.ValidSessionID(id) && len(names) > 0 && names[0] == id && (len(names) == 1 || len(names) == 2 && names[1] == protocol.HelperName(id))
}

// A legacy platform signs only the ticket name. Never offer a destination
// unless the accepted host certificate also covers it.
func (i *Identity) helperName(id string) string {
	i.mu.Lock()
	defer i.mu.Unlock()
	if c := i.certificate; c != nil && len(c.ValidPrincipals) == 2 && c.ValidPrincipals[0] == id {
		return c.ValidPrincipals[1]
	}
	return id
}
