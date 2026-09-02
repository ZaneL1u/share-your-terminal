package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"golang.org/x/crypto/ssh"
	"testing"
)

func identity(t *testing.T) (*Identity, *lifecycle.Session) {
	t.Helper()
	g, e := consent.Request(context.Background(), true, nil)
	if e != nil {
		t.Fatal(e)
	}
	s, e := lifecycle.Admit(context.Background(), g)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Stop)
	i, e := New(s)
	if e != nil {
		t.Fatal(e)
	}
	return i, s
}
func TestP02IdentityConsent(t *testing.T) {
	if _, e := New(nil); e == nil {
		t.Fatal("no admission accepted")
	}
	a, s := identity(t)
	b, _ := identity(t)
	if a.tuple == b.tuple {
		t.Fatal("new process reused tuple")
	}
	keys := []ed25519.PrivateKey{a.host, a.route, b.host, b.route}
	for i := range keys {
		for j := 0; j < i; j++ {
			if keys[i].Equal(keys[j]) {
				t.Fatal("purposes reused")
			}
		}
	}
	if _, e := json.Marshal(a); e == nil {
		t.Fatal("persisted")
	}
	s.Stop()
	if _, e := a.RegisterProof(protocol.Challenge{}, [32]byte{}); e == nil {
		t.Fatal("late register")
	}
	if _, e := a.HostSigner(); e == nil {
		t.Fatal("late SSH admission")
	}
}
func TestP02AcceptTuple(t *testing.T) {
	i, _ := identity(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	c := protocol.Challenge{}
	rand.Read(c.DeploymentID[:])
	ticket := protocol.Ticket{DeploymentID: c.DeploymentID, Tuple: i.tuple, SessionID: "syt-k7m2p9x4qa", SigningKeyID: protocol.IdentityID("key", key.Public().(ed25519.PublicKey))}
	ticket = protocol.SignTicket(ticket, key)
	a := protocol.Accept{Generation: 1, MaxStreams: 8, Ticket: protocol.EncodeTicket(ticket), SessionID: ticket.SessionID}
	if i.Accept(c, a) != nil {
		t.Fatal("valid accept")
	}
	for n := 0; n < 5; n++ {
		bad := ticket
		switch n {
		case 0:
			bad.Tuple.RouteID[0] ^= 1
		case 1:
			bad.Tuple.RoutePublic[0] ^= 1
		case 2:
			// The ticket's signed session ID must be the one ACCEPT announces.
			bad.SessionID = "syt-k7m2p9x4qb"
		case 3:
			bad.Tuple.ProcessNonce[0] ^= 1
		case 4:
			bad.Tuple.HostPublic[0] ^= 1
		}
		a.Ticket = protocol.EncodeTicket(bad)
		if i.Accept(c, a) == nil {
			t.Fatal("substituted tuple")
		}
	}
}

// Each ACCEPT's certificate replaces the previous host identity: a recovery
// re-issue is served from then on, and an ACCEPT without one falls back to the
// plain key rather than keeping a certificate the platform no longer vouches for.
func TestP09HostIdentityFollowsLatestAccept(t *testing.T) {
	i, _ := identity(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	c := protocol.Challenge{}
	rand.Read(c.DeploymentID[:])
	ticket := protocol.SignTicket(protocol.Ticket{DeploymentID: c.DeploymentID, Tuple: i.tuple, SessionID: "syt-k7m2p9x4qa", SigningKeyID: protocol.IdentityID("key", key.Public().(ed25519.PublicKey))}, key)
	a := protocol.Accept{Generation: 1, MaxStreams: 8, Ticket: protocol.EncodeTicket(ticket), SessionID: ticket.SessionID}
	served := func() []byte {
		t.Helper()
		s, e := i.HostSigner()
		if e != nil {
			t.Fatal(e)
		}
		return s.PublicKey().Marshal()
	}
	plain, _ := ssh.NewPublicKey(i.host.Public())
	for round, cert := range [][]byte{signHost(t, ca, i.tuple.HostPublic, ticket.SessionID), signHost(t, ca, i.tuple.HostPublic, ticket.SessionID), nil} {
		a.HostCertificate = cert
		if e := i.Accept(c, a); e != nil {
			t.Fatal(round, e)
		}
		want := cert
		if want == nil {
			want = plain.Marshal()
		}
		if got := served(); string(got) != string(want) {
			t.Fatal("served host identity is not the latest ACCEPT's", round)
		}
	}
	// A rejected ACCEPT changes nothing.
	good := signHost(t, ca, i.tuple.HostPublic, ticket.SessionID)
	a.HostCertificate = good
	if e := i.Accept(c, a); e != nil {
		t.Fatal(e)
	}
	a.HostCertificate = signHost(t, ca, i.tuple.HostPublic, "syt-k7m2p9x4qb")
	if i.Accept(c, a) == nil {
		t.Fatal("certificate for another session accepted")
	}
	if string(served()) != string(good) {
		t.Fatal("rejected ACCEPT replaced the host identity")
	}
}
