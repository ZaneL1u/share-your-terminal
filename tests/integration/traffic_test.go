package integration

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// encryptedTraffic observes the same inner SSH byte stream independently at
// the controller channel. Outer SSH/WSS/TLS bytes never enter these totals.
func encryptedTraffic(t *testing.T) {
	f := newFixture(t)
	id, _ := target(t)
	r, e := id.Dial(context.Background(), f.server.URL, f.invite(), f.server.Client())
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	route := f.route(t, id)
	// One registered helper key authenticates both hops, as with `ssh -J`.
	gs := f.helper.Signer
	ls := f.helper.Signer
	g, e := gatewayClient(t, f, route, gs)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	stream, e := g.Dial("tcp", route.SessionID+":22")
	if e != nil {
		t.Fatal(e)
	}
	var read, written atomic.Uint64
	counted := &countedConn{Conn: stream, read: &read, written: &written}
	inner, e := route.innerOver(counted, ls)
	if e != nil {
		t.Fatal("measured inner handshake failed")
	}
	// A real rejected request exercises additional encrypted packets in both
	// directions; no execution/output is fabricated for P02.
	if session, e := inner.NewSession(); e == nil {
		session.Close()
		t.Fatal("unimplemented channel accepted")
	}
	inner.Close()
	g.Close()
	waitStreams(t, f.service, 0)
	deadline := time.After(3 * time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		v := f.service.Authority().Sessions()[0]
		if v.TXBytes == read.Load() && v.RXBytes == written.Load() {
			if v.RXBytes == 0 || v.TXBytes == 0 {
				t.Fatal("no encrypted traffic observed")
			}
			break
		}
		select {
		case <-deadline:
			t.Fatalf("encrypted boundary totals differ relay rx=%d tx=%d independent rx=%d tx=%d", v.RXBytes, v.TXBytes, written.Load(), read.Load())
		case <-tick.C:
		}
	}
}
