package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/coder/websocket"
)

// registerAgain builds a fresh challenge proof for an existing tuple, as a
// target re-registering after a lost ACCEPT does.
func registerAgain(t *testing.T, a *Authority, auth protocol.RegisterAuth, key ed25519.PrivateKey) (protocol.Accept, *Ownership, error) {
	t.Helper()
	attempt, e := a.Begin(protocol.Register)
	if e != nil {
		t.Fatal(e)
	}
	copy(auth.Signature[:], ed25519.Sign(key, protocol.RegisterTranscript(attempt.Challenge(), auth.Tuple)))
	return attempt.Authenticate(protocol.EncodeRegister(auth))
}

func authenticate(attempt *Attempt, auth protocol.RegisterAuth) (protocol.Accept, *Ownership, error) {
	return attempt.Authenticate(protocol.EncodeRegister(auth))
}

func randomInvitation() (v [32]byte) {
	rand.Read(v[:])
	return v
}

// TestP09InvitationRequiredModeRejects covers FR-059 "required": missing,
// invalid and reused invitations are refused, an issued one is consumed once.
func TestP09InvitationRequiredModeRejects(t *testing.T) {
	a := testAuthority(t, 4)
	if !a.RequireInvitation() {
		t.Fatal("authority primitive must fail closed")
	}
	attempt, auth, _ := registration(t, a, protocol.NoInvitation)
	if _, _, e := authenticate(attempt, auth); !errors.Is(e, ErrInvitationRequired) {
		t.Fatal("missing invitation", e)
	}
	attempt, auth, _ = registration(t, a, randomInvitation())
	if _, _, e := authenticate(attempt, auth); !errors.Is(e, ErrAuthorization) || errors.Is(e, ErrInvitationRequired) {
		t.Fatal("invalid invitation", e)
	}
	// A forged proof never learns the policy.
	attempt, auth, _ = registration(t, a, protocol.NoInvitation)
	auth.Signature[0] ^= 1
	if _, _, e := authenticate(attempt, auth); !errors.Is(e, ErrAuthorization) {
		t.Fatal("unproven registration learned the policy", e)
	}
	invite, e := a.Issue()
	if e != nil || invite == protocol.NoInvitation {
		t.Fatal("issue", e)
	}
	attempt, auth, key := registration(t, a, invite)
	first, owner, e := authenticate(attempt, auth)
	if e != nil {
		t.Fatal(e)
	}
	attempt, other, _ := registration(t, a, invite)
	if _, _, e := authenticate(attempt, other); !errors.Is(e, ErrAuthorization) {
		t.Fatal("reused invitation", e)
	}
	// The owner's lost-ACK refetch with its own invitation still works.
	owner.Close()
	again, owner, e := registerAgain(t, a, auth, key)
	if e != nil || string(again.Ticket) != string(first.Ticket) || again.SessionID != first.SessionID {
		t.Fatal("invited refetch", e)
	}
	owner.Close()
	issued, routes, _, _ := a.Counts()
	if issued != 0 || routes != 1 {
		t.Fatal("counts", issued, routes)
	}
}

// TestP09OpenRegistrationAdmitsWithoutInvitation covers FR-033: with the
// default policy no invitation is needed, the route cap still bounds
// concurrent ownership, and an issued invitation is still single use.
func TestP09OpenRegistrationAdmitsWithoutInvitation(t *testing.T) {
	a := testAuthority(t, 2)
	a.SetRequireInvitation(false)
	attempt, auth, key := registration(t, a, protocol.NoInvitation)
	first, owner, e := authenticate(attempt, auth)
	if e != nil || first.SessionID == "" || len(first.Ticket) == 0 {
		t.Fatal("open registration", e)
	}
	// A different tuple claiming the same route ID is refused.
	_, hijack, hijackKey := registration(t, a, protocol.NoInvitation)
	hijack.Tuple.RouteID = auth.Tuple.RouteID
	if _, _, e := registerAgain(t, a, hijack, hijackKey); !errors.Is(e, ErrAuthorization) {
		t.Fatal("route hijack", e)
	}
	// A live owner is never displaced; its lost-ACK refetch works once offline.
	if _, _, e := registerAgain(t, a, auth, key); !errors.Is(e, ErrOwnerBusy) {
		t.Fatal("online owner displaced", e)
	}
	owner.Close()
	again, owner, e := registerAgain(t, a, auth, key)
	if e != nil || string(again.Ticket) != string(first.Ticket) || again.SessionID != first.SessionID {
		t.Fatal("open refetch", e)
	}
	// An unissued (stale or forged) value is ignored, not consumed.
	attempt, stale, _ := registration(t, a, randomInvitation())
	_, second, e := authenticate(attempt, stale)
	if e != nil {
		t.Fatal("stale invitation in open mode", e)
	}
	// Concurrency cap: both routes are online, so a third is refused and
	// never displaces an online owner.
	attempt, third, _ := registration(t, a, protocol.NoInvitation)
	if _, _, e := authenticate(attempt, third); !errors.Is(e, ErrAuthorization) {
		t.Fatal("route cap not enforced", e)
	}
	_, routes, online, _ := a.Counts()
	if routes != 2 || online != 2 {
		t.Fatal("counts", routes, online)
	}
	owner.Close()
	second.Close()
	a.ReclaimDisconnected()
	// An issued invitation presented in open mode is still consumed once.
	invite, _ := a.Issue()
	attempt, invited, _ := registration(t, a, invite)
	if _, o, e := authenticate(attempt, invited); e != nil {
		t.Fatal(e)
	} else {
		o.Close()
	}
	if issued, _, _, _ := a.Counts(); issued != 0 {
		t.Fatal("issued invitation not consumed")
	}
}

// TestP09RegistrationPolicyFlipAffectsNewRegistrationsOnly checks that a flip
// in either direction never touches admitted routes, their recovery or their
// lost-ACK refetch.
func TestP09RegistrationPolicyFlipAffectsNewRegistrationsOnly(t *testing.T) {
	a := testAuthority(t, 4)
	a.SetRequireInvitation(false)
	attempt, open, openKey := registration(t, a, protocol.NoInvitation)
	openAccept, openOwner, e := authenticate(attempt, open)
	if e != nil {
		t.Fatal(e)
	}
	a.SetRequireInvitation(true)
	if _, _, online, _ := a.Counts(); online != 1 {
		t.Fatal("flip disconnected an admitted route")
	}
	attempt, fresh, _ := registration(t, a, protocol.NoInvitation)
	if _, _, e := authenticate(attempt, fresh); !errors.Is(e, ErrInvitationRequired) {
		t.Fatal("flip not applied to new registrations", e)
	}
	openOwner.Close()
	refetch, owner, e := registerAgain(t, a, open, openKey)
	if e != nil || refetch.SessionID != openAccept.SessionID {
		t.Fatal("admitted open route stranded by flip", e)
	}
	owner.Close()
	recovered, owner, e := recoverRoute(t, a, openKey, openAccept.Ticket)
	if e != nil || recovered.SessionID != openAccept.SessionID {
		t.Fatal("recovery consulted the registration policy", e)
	}
	owner.Close()
	// Invited routes keep their refetch after flipping back to open.
	invite, _ := a.Issue()
	attempt, invited, invitedKey := registration(t, a, invite)
	invitedAccept, owner, e := authenticate(attempt, invited)
	if e != nil {
		t.Fatal(e)
	}
	owner.Close()
	a.SetRequireInvitation(false)
	again, owner, e := registerAgain(t, a, invited, invitedKey)
	if e != nil || again.SessionID != invitedAccept.SessionID {
		t.Fatal("invited refetch after flip", e)
	}
	owner.Close()
	attempt, fresh, _ = registration(t, a, protocol.NoInvitation)
	if _, o, e := authenticate(attempt, fresh); e != nil {
		t.Fatal("open flip not applied", e)
	} else {
		o.Close()
	}
}

// wssRegister performs one real WSS registration and returns the close
// status, or -1 with a live connection on ACCEPT.
func wssRegister(t *testing.T, url string, client *http.Client, invite [32]byte) (websocket.StatusCode, *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, r, e := websocket.Dial(ctx, "wss"+url[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{protocol.Subprotocol}})
	if r != nil && r.Body != nil {
		r.Body.Close()
	}
	if e != nil {
		if r != nil {
			return websocket.StatusCode(-r.StatusCode), nil
		}
		t.Fatal(e)
	}
	hello, _ := protocol.Hello(protocol.Register)
	if e = writeFrame(ctx, c, protocol.HELLO, hello); e != nil {
		t.Fatal(e)
	}
	f, e := readFrame(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	challenge, e := protocol.ParseChallenge(f.Payload)
	if e != nil {
		t.Fatal(e)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	var tuple protocol.Tuple
	rand.Read(tuple.RouteID[:])
	rand.Read(tuple.ProcessNonce[:])
	copy(tuple.RoutePublic[:], pub)
	host, _, _ := ed25519.GenerateKey(rand.Reader)
	copy(tuple.HostPublic[:], host)
	auth := protocol.RegisterAuth{Invitation: invite, Tuple: tuple}
	copy(auth.Signature[:], ed25519.Sign(key, protocol.RegisterTranscript(challenge, tuple)))
	if e = writeFrame(ctx, c, protocol.AUTH, protocol.EncodeRegister(auth)); e != nil {
		t.Fatal(e)
	}
	f, e = readFrame(ctx, c)
	if e != nil {
		c.CloseNow()
		return websocket.CloseStatus(e), nil
	}
	if f.Type != protocol.ACCEPT {
		t.Fatal("unexpected frame", f.Type)
	}
	t.Cleanup(func() { c.CloseNow() })
	return -1, c
}

// TestP09ServiceRegistrationPolicy drives the WSS endpoint: the default open
// policy admits without an invitation under the per-source rate cap, and the
// hot "required" policy refuses explicitly, for new registrations only.
func TestP09ServiceRegistrationPolicy(t *testing.T) {
	d := config.Defaults()
	if d.Registration.RequireInvitation {
		t.Fatal("default must not require an invitation")
	}
	d.Limits.MaxRegistrationAttemptsPerMinutePerSource = 3
	s, server := testService(t, d)
	if s.Authority().RequireInvitation() {
		t.Fatal("service did not apply the configured policy")
	}
	status, live := wssRegister(t, server.URL, server.Client(), protocol.NoInvitation)
	if status != -1 || live == nil {
		t.Fatal("open registration refused", status)
	}
	required := d
	required.Registration.RequireInvitation = true
	s.UpdateRegistration(required)
	if status, _ = wssRegister(t, server.URL, server.Client(), protocol.NoInvitation); status != protocol.InvitationRequiredStatus {
		t.Fatal("missing invitation status", status)
	}
	if status, _ = wssRegister(t, server.URL, server.Client(), randomInvitation()); status != websocket.StatusPolicyViolation {
		t.Fatal("invalid invitation status", status)
	}
	// The per-source rate cap still applies (3 attempts per minute).
	if status, _ = wssRegister(t, server.URL, server.Client(), protocol.NoInvitation); status != -http.StatusTooManyRequests {
		t.Fatal("rate cap not enforced", status)
	}
	// The running route survived the flip.
	if _, routes, online, _ := s.Authority().Counts(); routes != 1 || online != 1 {
		t.Fatal("flip touched the running route", routes, online)
	}
}

// TestP09ServiceRequiredPolicyFromConfig starts in "required" mode and
// follows a committed flip to open.
func TestP09ServiceRequiredPolicyFromConfig(t *testing.T) {
	d := config.Defaults()
	d.Registration.RequireInvitation = true
	s, server := testService(t, d)
	if status, _ := wssRegister(t, server.URL, server.Client(), protocol.NoInvitation); status != protocol.InvitationRequiredStatus {
		t.Fatal("required policy not applied at start", status)
	}
	invite, e := s.Authority().Issue()
	if e != nil {
		t.Fatal(e)
	}
	if status, _ := wssRegister(t, server.URL, server.Client(), invite); status != -1 {
		t.Fatal("issued invitation refused", status)
	}
	if status, _ := wssRegister(t, server.URL, server.Client(), invite); status != websocket.StatusPolicyViolation {
		t.Fatal("reused invitation", status)
	}
	open := d
	open.Registration.RequireInvitation = false
	s.ApplyConfig(open)
	if status, _ := wssRegister(t, server.URL, server.Client(), protocol.NoInvitation); status != -1 {
		t.Fatal("open flip not applied", status)
	}
}
