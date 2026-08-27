package relay

import (
	"context"
	"encoding/json"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/coder/websocket"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestP02RelayLocalDiagnosticHandlesCappedDetachedAndReadOnly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peer := make(chan *protocol.Mux, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		m, e := protocol.NewMux(ctx, c, protocol.MuxOptions{Initiator: true, MaxStreams: 1, Heartbeat: time.Minute, Failure: 2 * time.Minute, Pool: protocol.NewPool(4 << 20)})
		if e != nil {
			t.Error(e)
			return
		}
		peer <- m
		m.Run()
	}))
	defer server.Close()
	c, _, e := websocket.Dial(ctx, "wss"+server.URL[5:], &websocket.DialOptions{HTTPClient: server.Client()})
	if e != nil {
		t.Fatal(e)
	}
	m, e := protocol.NewMux(ctx, c, protocol.MuxOptions{MaxStreams: 1, Heartbeat: time.Minute, Failure: 2 * time.Minute, Pool: protocol.NewPool(4 << 20)})
	if e != nil {
		t.Fatal(e)
	}
	go m.Run()
	other := <-peer
	defer other.Close()
	defer m.Close()
	a := testAuthority(t, 16)
	for i := range 16 {
		var key [32]byte
		key[0] = byte(i)
		a.routes[key] = &record{mux: m, ticket: []byte("synthetic-secret-ticket")}
	}
	handles, n, complete := a.LocalDiagnosticHandles()
	if n != LocalDiagnosticHandleLimit || complete {
		t.Fatal("handle cap", n)
	}
	raw, _ := json.Marshal(handles)
	if strings.Contains(string(raw), "synthetic-secret") || string(raw) != "[{},{},{},{},{},{},{},{}]" {
		t.Fatal("opaque handles serialized", string(raw))
	}
	a.mu.Lock()
	for _, r := range a.routes {
		r.mux = nil
	}
	a.mu.Unlock()
	if _, n, complete := a.LocalDiagnosticHandles(); n != 0 || !complete {
		t.Fatal("authority retained epoch history")
	}
	m.Close()
	d := handles[0].LocalDiagnostics()
	if !d.Closed || d.FirstOrigin != protocol.OriginLocalClose {
		t.Fatal("detached snapshot lost", d)
	}
	for _, h := range handles {
		if h.LocalDiagnostics() != d {
			t.Fatal("detached terminal changed")
		}
	}
}

func TestP02RelayLocalDiagnosticDetachedScanBound(t *testing.T) {
	a := testAuthority(t, 128)
	a.mu.Lock()
	for i := range 128 {
		var key [32]byte
		key[0] = byte(i)
		a.routes[key] = &record{}
	}
	a.mu.Unlock()
	handles, n, complete := a.LocalDiagnosticHandles()
	if n != 0 || complete {
		t.Fatal("detached scan not explicitly partial", n, complete)
	}
	for _, h := range handles {
		if h.LocalDiagnostics() != (protocol.LocalDiagnostics{}) {
			t.Fatal("absent handle fabricated state")
		}
	}
}
