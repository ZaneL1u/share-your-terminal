package session

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/coder/websocket"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestP02StatusSenderCadenceAndJoin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := clocktest.New()
	observed := make(chan protocol.Frame, 8)
	relayDone := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(relayDone)
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		m, e := protocol.NewMux(ctx, c, protocol.MuxOptions{Initiator: true, MaxStreams: 1, Heartbeat: time.Minute, Failure: 2 * time.Minute, Pool: protocol.NewPool(4 << 20), ReceiveReport: func(f protocol.Frame) error { observed <- f; return nil }})
		if e != nil {
			t.Error(e)
			return
		}
		m.Run()
	}))
	defer server.Close()
	c, _, e := websocket.Dial(ctx, "wss"+server.URL[5:], &websocket.DialOptions{HTTPClient: server.Client()})
	if e != nil {
		t.Fatal(e)
	}
	m, e := protocol.NewMux(ctx, c, protocol.MuxOptions{MaxStreams: 1, Heartbeat: time.Minute, Failure: 2 * time.Minute, Pool: protocol.NewPool(4 << 20), Clock: clock})
	if e != nil {
		t.Fatal(e)
	}
	go m.Run()
	i := &Identity{reportedChannels: 3}
	done := make(chan struct{})
	go func() { defer close(done); i.sendStatus(ctx, m, clock) }()
	receive := func(seq uint64) {
		t.Helper()
		select {
		case f := <-observed:
			s, e := protocol.ParseStatus(f.Payload)
			if e != nil || s.Sequence != seq || s.Channels != 3 {
				t.Fatal("status sender mismatch")
			}
		case <-time.After(time.Second):
			t.Fatal("status missing")
		}
	}
	receive(1)
	waitTimer := func() {
		t.Helper()
		limit := time.After(time.Second)
		for {
			ds, ch := clock.Snapshot()
			for _, d := range ds {
				if d == 2*time.Second {
					return
				}
			}
			select {
			case <-ch:
			case <-limit:
				t.Fatal("cadence timer missing")
			}
		}
	}
	waitTimer()
	clock.Advance(2 * time.Second)
	receive(2)
	waitTimer()
	clock.Advance(2 * time.Second)
	receive(3)
	cancel()
	m.Close()
	<-done
	<-relayDone
	if timers, _ := clock.Snapshot(); len(timers) != 0 {
		t.Fatal("status timers leaked")
	}
}
