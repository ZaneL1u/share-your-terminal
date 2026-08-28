package relay

import (
	"crypto/ed25519"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"testing"
	"time"
)

func TestP02ReportOwnershipAndCounters(t *testing.T) {
	a := testAuthority(t, 2)
	clock := clocktest.New()
	a.configureReports(clock, 17)
	invite, _ := a.Issue()
	attempt, auth, key := registration(t, a, invite)
	accepted, owner, e := attempt.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	metadata, _ := protocol.EncodeMetadata(protocol.Metadata{OS: 2, Arch: 1, Version: "test-1"})
	if e = owner.receiveReport(protocol.Frame{Type: protocol.METADATA, Payload: metadata}); e != nil {
		t.Fatal(e)
	}
	status, _ := protocol.EncodeStatus(protocol.TargetStatus{Sequence: 1, Channels: 17})
	if e = owner.receiveReport(protocol.Frame{Type: protocol.STATUS, Payload: status}); e != nil {
		t.Fatal(e)
	}
	owner.observeData(true, 11)
	owner.observeData(false, 19)
	v := a.Sessions()[0]
	if v.TXBytes != 11 || v.RXBytes != 19 || v.TargetChannels == nil || *v.TargetChannels != 17 {
		t.Fatal("counter direction")
	}
	clock.Advance(protocol.StatusFreshness - time.Nanosecond)
	if a.Sessions()[0].StatusStale {
		t.Fatal("early staleness")
	}
	clock.Advance(time.Nanosecond)
	if !a.Sessions()[0].StatusStale || a.Sessions()[0].TargetChannels != nil {
		t.Fatal("missing staleness")
	}
	display := v.DisplayID
	owner.Close()
	if !a.Sessions()[0].StatusStale || a.Sessions()[0].State != "disconnected" {
		t.Fatal("disconnect freshness")
	}
	recover, _ := a.Begin(protocol.Recover)
	var sig [64]byte
	copy(sig[:], ed25519.Sign(key, protocol.RecoverTranscript(recover.Challenge(), accepted.Ticket)))
	proof, _ := protocol.EncodeRecover(accepted.Ticket, sig)
	_, current, e := recover.Authenticate(proof)
	if e != nil {
		t.Fatal(e)
	}
	if owner.receiveReport(protocol.Frame{Type: protocol.METADATA, Payload: metadata}) == nil || owner.observeData(true, 100) == nil {
		t.Fatal("old owner accepted")
	}
	owner.Close()
	v = a.Sessions()[0]
	if v.DisplayID != display || v.TXBytes != 11 || v.RXBytes != 19 || v.State != "active" || !v.StatusStale {
		t.Fatal("reconnect lifetime")
	}
	if current.receiveReport(protocol.Frame{Type: protocol.METADATA, Payload: metadata}) != nil {
		t.Fatal("new generation metadata")
	}
	a.mu.Lock()
	a.routes[auth.Tuple.RouteID].reports.tx = ^uint64(0) - 1
	a.mu.Unlock()
	if current.observeData(true, 2) != nil {
		t.Fatal("counter saturation terminated transport")
	}
	if a.Sessions()[0].TXBytes != ^uint64(0) {
		t.Fatal("counter wrapped")
	}
	current.Close()
	a.ReclaimDisconnected()
	recover, _ = a.Begin(protocol.Recover)
	copy(sig[:], ed25519.Sign(key, protocol.RecoverTranscript(recover.Challenge(), accepted.Ticket)))
	proof, _ = protocol.EncodeRecover(accepted.Ticket, sig)
	_, current, e = recover.Authenticate(proof)
	if e != nil {
		t.Fatal(e)
	}
	defer current.Close()
	v = a.Sessions()[0]
	if v.DisplayID == display || v.RXBytes != 0 || v.TXBytes != 0 {
		t.Fatal("reclaim retained counters")
	}
}

type zeroReportClock struct{ now time.Time }

func (c *zeroReportClock) Now() time.Time { return c.now }
func (c *zeroReportClock) NewTimer(d time.Duration) lifecycle.Timer {
	return lifecycle.RealClock{}.NewTimer(d)
}
func TestP02ZeroClockRateBound(t *testing.T) {
	a := testAuthority(t, 1)
	a.configureReports(&zeroReportClock{}, 4)
	invite, _ := a.Issue()
	p, auth, _ := registration(t, a, invite)
	_, o, e := p.Authenticate(protocol.EncodeRegister(auth))
	if e != nil {
		t.Fatal(e)
	}
	metadata, _ := protocol.EncodeMetadata(protocol.Metadata{OS: 1, Arch: 1, Version: "dev"})
	if o.receiveReport(protocol.Frame{Type: protocol.METADATA, Payload: metadata}) != nil {
		t.Fatal("metadata")
	}
	status, _ := protocol.EncodeStatus(protocol.TargetStatus{Sequence: 1})
	for range 2 {
		if o.receiveReport(protocol.Frame{Type: protocol.STATUS, Payload: status}) != nil {
			t.Fatal("allowed status")
		}
	}
	if o.receiveReport(protocol.Frame{Type: protocol.STATUS, Payload: status}) == nil {
		t.Fatal("zero clock reset rate budget")
	}
}
