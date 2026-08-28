package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
)

func recoverRoute(t *testing.T, a *Authority, key ed25519.PrivateKey, ticket []byte) (protocol.Accept, *Ownership, error) {
	t.Helper()
	attempt, e := a.Begin(protocol.Recover)
	if e != nil {
		t.Fatal(e)
	}
	var sig [64]byte
	copy(sig[:], ed25519.Sign(key, protocol.RecoverTranscript(attempt.Challenge(), ticket)))
	raw, _ := protocol.EncodeRecover(ticket, sig)
	return attempt.Authenticate(raw)
}

func TestP09SessionIDAssignedAndRouted(t *testing.T) {
	a := testAuthority(t, 4)
	invite, _ := a.Issue()
	p, auth, key := registration(t, a, invite)
	accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	id := accepted.SessionID
	if !protocol.ValidSessionID(id) {
		t.Fatalf("ACCEPT session ID %q not canonical", id)
	}
	if _, e := protocol.EncodeAccept(accepted); e != nil {
		t.Fatal("ACCEPT with session ID not encodable", e)
	}
	for _, name := range []string{id, strings.ToUpper(id), "SYT-" + id[4:]} {
		route, generation, ok := a.sessionRoute(name)
		if !ok || route != auth.Tuple.RouteID || generation != accepted.Generation {
			t.Fatalf("%q did not route to its own online route", name)
		}
	}
	for _, name := range []string{"", id[:13], id + "a", " " + id[1:], id[:13] + "i", "syt-0000000000", "syt-" + strings.Repeat("z", 10)} {
		if name == id {
			continue
		}
		if _, _, ok := a.sessionRoute(name); ok {
			t.Fatalf("%q routed", name)
		}
	}
	// Disconnected routes are not routable, but keep their session ID.
	owner.Close()
	if _, _, ok := a.sessionRoute(id); ok {
		t.Fatal("offline route routable")
	}
	recovered, current, e := recoverRoute(t, a, key, accepted.Ticket)
	if e != nil {
		t.Fatal(e)
	}
	if recovered.SessionID != id {
		t.Fatal("network recovery changed the session ID of a retained route")
	}
	if _, generation, ok := a.sessionRoute(id); !ok || generation != recovered.Generation {
		t.Fatal("recovered route not routable at its new generation")
	}
	// A reclaimed record frees its session ID; recovery re-registers the ID
	// signed into the ticket, so the line the user already sent stays valid.
	current.Close()
	a.ReclaimDisconnected()
	if _, _, ok := a.sessionRoute(id); ok {
		t.Fatal("reclaimed session ID still routable")
	}
	a.mu.Lock()
	left := len(a.sessions)
	a.mu.Unlock()
	if left != 0 {
		t.Fatal("reclaim leaked session IDs")
	}
	again, owner, e := recoverRoute(t, a, key, accepted.Ticket)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	if again.SessionID != id {
		t.Fatalf("recovery after reclaim changed the session ID to %q", again.SessionID)
	}
	if route, _, ok := a.sessionRoute(id); !ok || route != auth.Tuple.RouteID {
		t.Fatal("recovered session ID not routed")
	}
}

// A platform restart keeps the persisted ticket signing key but loses every
// route record. Recovery with the signed ticket restores the same session ID.
func TestP09SessionIDSurvivesPlatformRestart(t *testing.T) {
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	before, e := NewAuthority(Infrastructure{Signing: s, Gateway: g}, AuthLimits{4, 4, 8})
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
	before.Close()
	after, e := NewAuthority(Infrastructure{Signing: s, Gateway: g}, AuthLimits{4, 4, 8})
	if e != nil {
		t.Fatal(e)
	}
	defer after.Close()
	recovered, owner, e := recoverRoute(t, after, key, accepted.Ticket)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	if recovered.SessionID != accepted.SessionID {
		t.Fatal("platform restart changed the session ID")
	}
	if route, _, ok := after.sessionRoute(accepted.SessionID); !ok || route != auth.Tuple.RouteID {
		t.Fatal("restored session ID not routed")
	}
	// A different deployment's signing key does not accept the ticket.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	foreign, _ := NewAuthority(Infrastructure{Signing: other, Gateway: g}, AuthLimits{4, 4, 8})
	defer foreign.Close()
	if _, _, e := recoverRoute(t, foreign, key, accepted.Ticket); e == nil {
		t.Fatal("foreign deployment accepted the ticket")
	}
}

// If the signed session ID is held by another route when a reclaimed target
// recovers, recovery is refused explicitly and the holder is not displaced.
func TestP09SessionIDRecoveryConflictRefused(t *testing.T) {
	a := testAuthority(t, 4)
	invite, _ := a.Issue()
	p, auth, key := registration(t, a, invite)
	accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	owner.Close()
	a.ReclaimDisconnected()
	// Another registration draws the freed ID.
	var block []byte
	for _, c := range []byte(accepted.SessionID[len(protocol.SessionIDPrefix):]) {
		block = append(block, byte(strings.IndexByte(protocol.SessionIDAlphabet, c)))
	}
	a.mu.Lock()
	a.random = repeatReader{block}
	a.mu.Unlock()
	invite, _ = a.Issue()
	q, other, _ := registration(t, a, invite)
	holder, holderOwner, e := q.Authenticate(protocol.EncodeRegister(other))
	if e != nil || holder.SessionID != accepted.SessionID {
		t.Fatal("setup: freed ID not reused", e)
	}
	defer holderOwner.Close()
	a.mu.Lock()
	a.random = rand.Reader
	a.mu.Unlock()
	for _, online := range []bool{true, false} {
		if !online {
			holderOwner.Close()
		}
		if _, next, e := recoverRoute(t, a, key, accepted.Ticket); !errors.Is(e, ErrSessionConflict) || next != nil {
			t.Fatalf("conflicting recovery (holder online=%v): %v", online, e)
		}
		a.mu.Lock()
		route := a.sessions[accepted.SessionID]
		_, recreated := a.routes[auth.Tuple.RouteID]
		a.mu.Unlock()
		if route != other.Tuple.RouteID || recreated {
			t.Fatal("conflicting recovery displaced the holder")
		}
	}
}

// A ticket whose session ID was altered fails the relay signature.
func TestP09SessionIDTicketForgeryRefused(t *testing.T) {
	a := testAuthority(t, 4)
	invite, _ := a.Issue()
	p, auth, key := registration(t, a, invite)
	accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	owner.Close()
	a.ReclaimDisconnected()
	ticket, e := protocol.ParseTicket(accepted.Ticket)
	if e != nil || ticket.SessionID != accepted.SessionID {
		t.Fatal("ticket does not bind the session ID", e)
	}
	ticket.SessionID = "syt-zzzzzzzzzz"
	if _, _, e := recoverRoute(t, a, key, protocol.EncodeTicket(ticket)); e == nil {
		t.Fatal("forged session ID recovered")
	}
	if _, _, ok := a.sessionRoute("syt-zzzzzzzzzz"); ok {
		t.Fatal("forged session ID routable")
	}
}

func TestP09SessionIDLostAckRetryKeepsID(t *testing.T) {
	a := testAuthority(t, 2)
	invite, _ := a.Issue()
	p, auth, key := registration(t, a, invite)
	first, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	owner.Close()
	retry, e := a.Begin(protocol.Register)
	if e != nil {
		t.Fatal(e)
	}
	copy(auth.Signature[:], ed25519.Sign(key, protocol.RegisterTranscript(retry.Challenge(), auth.Tuple)))
	second, owner, e := retry.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	if second.SessionID != first.SessionID {
		t.Fatal("same-tuple ACCEPT retry changed the session ID")
	}
}

func TestP09SessionIDUniquePerProcess(t *testing.T) {
	const n = 64
	a := testAuthority(t, n)
	seen := map[string]bool{}
	for range n {
		invite, _ := a.Issue()
		p, auth, _ := registration(t, a, invite)
		accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(owner.Close)
		if seen[accepted.SessionID] {
			t.Fatal("duplicate session ID")
		}
		seen[accepted.SessionID] = true
	}
}

// repeatReader returns the same block forever, forcing session ID collisions.
type repeatReader struct{ block []byte }

func (r repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.block[i%len(r.block)]
	}
	return len(p), nil
}

func TestP09SessionIDCollisionRetryAndRefusal(t *testing.T) {
	a := testAuthority(t, 4)
	block := bytes.Repeat([]byte{3}, protocol.SessionIDSymbols)
	a.mu.Lock()
	a.random = repeatReader{block}
	a.mu.Unlock()
	invite, _ := a.Issue()
	p, auth, _ := registration(t, a, invite)
	first, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	// Every candidate collides: admission is refused without any state change.
	invite, _ = a.Issue()
	p, auth, _ = registration(t, a, invite)
	if _, _, e := p.Authenticate(protocol.EncodeRegister(auth)); e == nil {
		t.Fatal("colliding session ID admitted")
	}
	issued, routes, online, _ := a.Counts()
	if issued != 1 || routes != 1 || online != 1 {
		t.Fatal("refused collision mutated state", issued, routes, online)
	}
	// A collision followed by a fresh draw is retried and admitted.
	fresh := bytes.Repeat([]byte{5}, protocol.SessionIDSymbols)
	a.mu.Lock()
	a.random = io.MultiReader(bytes.NewReader(block), bytes.NewReader(fresh))
	a.mu.Unlock()
	p, auth, _ = registration(t, a, invite)
	second, owner2, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	defer owner2.Close()
	if second.SessionID == first.SessionID || second.SessionID != protocol.SessionIDPrefix+strings.Repeat("5", 10) {
		t.Fatalf("collision retry produced %q", second.SessionID)
	}
	// A failing entropy source refuses admission instead of producing an ID.
	a.mu.Lock()
	a.random = bytes.NewReader(nil)
	a.mu.Unlock()
	invite, _ = a.Issue()
	p, auth, _ = registration(t, a, invite)
	if _, _, e := p.Authenticate(protocol.EncodeRegister(auth)); e == nil {
		t.Fatal("admitted without session ID entropy")
	}
	a.mu.Lock()
	a.random = rand.Reader
	a.mu.Unlock()
}

func TestP09SessionIDNeverInManagementProjection(t *testing.T) {
	a := testAuthority(t, 2)
	invite, _ := a.Issue()
	p, auth, _ := registration(t, a, invite)
	accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	views := a.Sessions()
	raw, _ := json.Marshal(views)
	text := fmt.Sprintf("%+v %#v %s", views, views, raw)
	id := accepted.SessionID
	for _, s := range []string{id, strings.ToUpper(id), id[len(protocol.SessionIDPrefix):]} {
		if strings.Contains(text, s) {
			t.Fatal("session ID reached the management projection")
		}
	}
	if len(views) != 1 || views[0].DisplayID == "" || strings.HasPrefix(views[0].DisplayID, protocol.SessionIDPrefix) {
		t.Fatal("display ID must be unrelated to the session ID")
	}
}

func TestP09SessionIDRefusalDoesNotReclaim(t *testing.T) {
	a := testAuthority(t, 1)
	invite, _ := a.Issue()
	p, auth, key := registration(t, a, invite)
	accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	owner.Close()
	// Reproduce the existing ID: each symbol is drawn from its alphabet index.
	var block []byte
	for _, c := range []byte(accepted.SessionID[len(protocol.SessionIDPrefix):]) {
		block = append(block, byte(strings.IndexByte(protocol.SessionIDAlphabet, c)))
	}
	a.mu.Lock()
	a.random = repeatReader{block}
	a.mu.Unlock()
	invite, _ = a.Issue()
	p, other, _ := registration(t, a, invite)
	if _, _, e := p.Authenticate(protocol.EncodeRegister(other)); e == nil {
		t.Fatal("colliding session ID admitted at capacity")
	}
	if _, routes, _, _ := a.Counts(); routes != 1 {
		t.Fatal("refused admission reclaimed the disconnected route")
	}
	a.mu.Lock()
	a.random = rand.Reader
	a.mu.Unlock()
	recovered, owner, e := recoverRoute(t, a, key, accepted.Ticket)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	if recovered.SessionID != accepted.SessionID {
		t.Fatal("retained route lost its session ID")
	}
}
