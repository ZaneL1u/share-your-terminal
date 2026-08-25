package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"sync"
	"testing"
)

func testAuthority(t *testing.T, limit int) *Authority {
	t.Helper()
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	a, e := NewAuthority(Infrastructure{Signing: s, Gateway: g, HostCA: ca}, AuthLimits{limit, limit, 8})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(a.Close)
	return a
}
func registration(t *testing.T, a *Authority, invite [32]byte) (*Attempt, protocol.RegisterAuth, ed25519.PrivateKey) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	var tuple protocol.Tuple
	rand.Read(tuple.RouteID[:])
	rand.Read(tuple.ProcessNonce[:])
	copy(tuple.RoutePublic[:], pub)
	hostPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	copy(tuple.HostPublic[:], hostPublic)
	attempt, e := a.Begin(protocol.Register)
	if e != nil {
		t.Fatal(e)
	}
	auth := protocol.RegisterAuth{Invitation: invite, Tuple: tuple}
	copy(auth.Signature[:], ed25519.Sign(key, protocol.RegisterTranscript(attempt.Challenge(), tuple)))
	return attempt, auth, key
}
func TestP02ChallengeConsumption(t *testing.T) {
	a := testAuthority(t, 2)
	invite, _ := a.Issue()
	attempt, auth, _ := registration(t, a, invite)
	valid := protocol.EncodeRegister(auth)
	bad := append([]byte(nil), valid...)
	bad[len(bad)-1] ^= 1
	if _, _, e := attempt.Authenticate(bad); e == nil {
		t.Fatal("wrong proof")
	}
	if _, _, e := attempt.Authenticate(valid); e == nil {
		t.Fatal("failed AUTH did not consume challenge")
	}
	issued, routes, _, _ := a.Counts()
	if issued != 1 || routes != 0 {
		t.Fatal("failed auth mutated invitation")
	}
}
func TestP02AtomicInvitationAndQuota(t *testing.T) {
	a := testAuthority(t, 1)
	invite, _ := a.Issue()
	if _, e := a.Issue(); e == nil {
		t.Fatal("invitation quota")
	}
	p1, a1, _ := registration(t, a, invite)
	p2, a2, _ := registration(t, a, invite)
	var wg sync.WaitGroup
	success := make(chan *Ownership, 2)
	for _, job := range []struct {
		p *Attempt
		a protocol.RegisterAuth
	}{{p1, a1}, {p2, a2}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, owner, e := job.p.Authenticate(protocol.EncodeRegister(job.a))
			if e == nil {
				success <- owner
			}
		}()
	}
	wg.Wait()
	close(success)
	count := 0
	for o := range success {
		count++
		o.Close()
	}
	if count != 1 {
		t.Fatal("not single use", count)
	}
	_, routes, _, _ := a.Counts()
	if routes != 1 {
		t.Fatal("route quota")
	}
	a.ReclaimDisconnected()
	_, routes, _, _ = a.Counts()
	if routes != 0 {
		t.Fatal("reclaim")
	}
	p3, a3, _ := registration(t, a, invite)
	if _, _, e := p3.Authenticate(protocol.EncodeRegister(a3)); e == nil {
		t.Fatal("consumed invitation reissued")
	}
}
func TestP02RevocationAndGeneration(t *testing.T) {
	a := testAuthority(t, 1)
	invite, _ := a.Issue()
	p, auth, key := registration(t, a, invite)
	accepted, old, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	old.Close()
	recoverAttempt, _ := a.Begin(protocol.Recover)
	var sig [64]byte
	copy(sig[:], ed25519.Sign(key, protocol.RecoverTranscript(recoverAttempt.Challenge(), accepted.Ticket)))
	raw, _ := protocol.EncodeRecover(accepted.Ticket, sig)
	_, current, e := recoverAttempt.Authenticate(raw)
	if e != nil {
		t.Fatal(e)
	}
	defer current.Close()
	old.Close()
	_, _, online, _ := a.Counts()
	if online != 1 {
		t.Fatal("old owner removed new generation")
	}
	if a.Revoke(auth.Tuple.RouteID) != nil {
		t.Fatal("reserved revocation capacity")
	}
	attempt, _ := a.Begin(protocol.Recover)
	copy(sig[:], ed25519.Sign(key, protocol.RecoverTranscript(attempt.Challenge(), accepted.Ticket)))
	raw, _ = protocol.EncodeRecover(accepted.Ticket, sig)
	if _, _, e = attempt.Authenticate(raw); e == nil {
		t.Fatal("revoked recover")
	}
	invite, _ = a.Issue()
	p, newAuth, _ := registration(t, a, invite)
	if _, _, e = p.Authenticate(protocol.EncodeRegister(newAuth)); e == nil {
		t.Fatal("admitted without revocation capacity")
	}
}

// A route tuple carries no gateway credential, and a second route can never
// take over a live one by reusing any of its public fields.
func TestP09RouteBindingUniqueness(t *testing.T) {
	a := testAuthority(t, 3)
	first, _ := a.Issue()
	p, auth, _ := registration(t, a, first)
	accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	second, _ := a.Issue()
	q, conflict, key := registration(t, a, second)
	conflict.Tuple.RouteID = auth.Tuple.RouteID
	copy(conflict.Signature[:], ed25519.Sign(key, protocol.RegisterTranscript(q.Challenge(), conflict.Tuple)))
	if _, _, e := q.Authenticate(protocol.EncodeRegister(conflict)); e == nil {
		t.Fatal("conflicting route binding accepted")
	}
	issued, routes, online, _ := a.Counts()
	if issued != 1 || routes != 1 || online != 1 {
		t.Fatal("conflict mutated original authorization", issued, routes, online)
	}
	a.mu.Lock()
	original := a.routes[auth.Tuple.RouteID]
	unchanged := original != nil && original.tuple == auth.Tuple && original.generation == owner.generation && original.sessionID == accepted.SessionID
	a.mu.Unlock()
	if !unchanged {
		t.Fatal("original binding changed")
	}
}

func TestP02AuthenticatedOwnerBusy(t *testing.T) {
	a := testAuthority(t, 2)
	invite, _ := a.Issue()
	p, auth, key := registration(t, a, invite)
	accepted, owner, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	for _, action := range []byte{protocol.Register, protocol.Recover} {
		for _, valid := range []bool{false, true} {
			attempt, _ := a.Begin(action)
			var raw []byte
			if action == protocol.Register {
				copy(auth.Signature[:], ed25519.Sign(key, protocol.RegisterTranscript(attempt.Challenge(), auth.Tuple)))
				raw = protocol.EncodeRegister(auth)
			} else {
				var sig [64]byte
				copy(sig[:], ed25519.Sign(key, protocol.RecoverTranscript(attempt.Challenge(), accepted.Ticket)))
				raw, _ = protocol.EncodeRecover(accepted.Ticket, sig)
			}
			if !valid {
				raw[len(raw)-1] ^= 1
			}
			_, next, e := attempt.Authenticate(raw)
			if next != nil || valid && e != ErrOwnerBusy || !valid && e != ErrAuthorization {
				t.Fatal("owner conflict classification", valid, e)
			}
			_, _, online, _ := a.Counts()
			if online != 1 {
				t.Fatal("live owner displaced")
			}
		}
	}
	owner.Close()
	attempt, _ := a.Begin(protocol.Recover)
	var sig [64]byte
	copy(sig[:], ed25519.Sign(key, protocol.RecoverTranscript(attempt.Challenge(), accepted.Ticket)))
	raw, _ := protocol.EncodeRecover(accepted.Ticket, sig)
	next, current, e := attempt.Authenticate(raw)
	if e != nil || next.Generation <= accepted.Generation {
		t.Fatal("not recovered", e)
	}
	defer current.Close()
	owner.Close()
	_, _, online, _ := a.Counts()
	if online != 1 {
		t.Fatal("old callback removed new owner")
	}
}
