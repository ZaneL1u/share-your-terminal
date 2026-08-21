package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/coder/websocket"
)

func muxPair(t *testing.T) (*Mux, *Mux, *Pool, *Pool) {
	t.Helper()
	poolA, poolB := NewPool(16<<20), NewPool(16<<20)
	ctx, cancel := context.WithCancel(context.Background())
	serverMux := make(chan *Mux, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
		if e != nil {
			return
		}
		m, e := NewMux(ctx, c, MuxOptions{Initiator: true, MaxStreams: 8, Heartbeat: time.Second, Failure: 3 * time.Second, Pool: poolA})
		if e != nil {
			t.Error(e)
			return
		}
		serverMux <- m
		m.Run()
	}))
	c, _, e := websocket.Dial(ctx, "wss"+server.URL[5:], &websocket.DialOptions{HTTPClient: server.Client(), Subprotocols: []string{Subprotocol}})
	if e != nil {
		t.Fatal(e)
	}
	b, e := NewMux(ctx, c, MuxOptions{MaxStreams: 8, Heartbeat: time.Second, Failure: 3 * time.Second, Pool: poolB})
	if e != nil {
		t.Fatal(e)
	}
	go b.Run()
	a := <-serverMux
	t.Cleanup(func() {
		cancel()
		a.Close()
		b.Close()
		server.Close()
		for _, p := range []*Pool{poolA, poolB} {
			if used, streams := p.Usage(); used != 0 || streams != 0 {
				t.Errorf("leaked %d bytes %d streams", used, streams)
			}
		}
	})
	return a, b, poolA, poolB
}
func openPair(t *testing.T, a, b *Mux) (*Stream, *Stream) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result := make(chan *Stream, 1)
	go func() {
		s, e := b.Accept(ctx)
		if e != nil {
			t.Error(e)
		}
		result <- s
	}()
	s, e := a.Open(ctx)
	if e != nil {
		t.Fatal(e)
	}
	return s, <-result
}

func TestP02MuxFairFINAndCredit(t *testing.T) {
	a, b, pa, pb := muxPair(t)
	slow, blocked := openPair(t, a, b)
	defer slow.Close()
	defer blocked.Close()
	// A full receive window must not prevent another stream, PING or FIN.
	payload := bytes.Repeat([]byte{0, 1, 2, 255}, Credit/4)
	if n, e := slow.Write(payload); e != nil || n != len(payload) {
		t.Fatal(n, e)
	}
	_ = slow.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
	if _, e := slow.Write([]byte{1}); !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal("credit not enforced", e)
	}
	left, right := openPair(t, a, b)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, e := left.Write(payload); e != nil {
			t.Error(e)
		}
		if e := left.CloseWrite(); e != nil {
			t.Error(e)
		}
	}()
	if e := right.CloseWrite(); e != nil {
		t.Fatal(e)
	}
	got, e := io.ReadAll(right)
	if e != nil || !bytes.Equal(got, payload) {
		t.Fatal("FIN overtook queued DATA", len(got), e)
	}
	var one [1]byte
	if _, e := left.Read(one[:]); e != io.EOF {
		t.Fatal(e)
	}
	wg.Wait()
	left.Close()
	right.Close()
	slow.Close()
	blocked.Close()
	deadline := time.Now().Add(time.Second)
	for {
		_, ca := pa.Usage()
		_, cb := pb.Usage()
		if ca == 0 && cb == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stream budget leaked", ca, cb)
		}
		time.Sleep(time.Millisecond)
	}
}
func TestP02PendingCancelAndConcurrentOpen(t *testing.T) {
	a, b, _, _ := muxPair(t)
	// Hold the target owner so OPEN remains pending deterministically.
	b.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, e := a.Open(ctx); done <- e }()
	deadline := time.Now().Add(time.Second)
	for {
		a.mu.Lock()
		n := a.pending
		a.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			b.mu.Unlock()
			t.Fatal("no pending open")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if e := <-done; !errors.Is(e, context.Canceled) {
		b.mu.Unlock()
		t.Fatal(e)
	}
	b.mu.Unlock()
	// Drain canceled stream admission, then accept the next live stream.
	ctx2, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	accepted := make(chan *Stream, 1)
	go func() {
		for {
			s, e := b.Accept(ctx2)
			if e != nil {
				return
			}
			if s.id == 1 {
				s.Close()
				continue
			}
			accepted <- s
			return
		}
	}()
	left, e := a.Open(ctx2)
	if e != nil {
		t.Fatal(e)
	}
	right := <-accepted
	defer left.Close()
	defer right.Close()
	if _, e := left.Write([]byte("live")); e != nil {
		t.Fatal(e)
	}
	got := make([]byte, 4)
	if _, e := io.ReadFull(right, got); e != nil || string(got) != "live" {
		t.Fatal(e)
	}
}
func TestP02StateRejectionAndRetiredIDs(t *testing.T) {
	// Direct state tests supplement the TLS flow test with exact invalid cases.
	for _, tc := range []struct {
		name  string
		frame Frame
	}{
		{"future", Frame{Type: DATA, Stream: 2}},
		{"before_ack", Frame{Type: DATA, Stream: 1, Payload: []byte{1}}},
		{"window_before_ack", Frame{Type: WINDOW, Stream: 1, Payload: binary.BigEndian.AppendUint32(nil, 1)}},
		{"auth_after_accept", Frame{Type: HELLO}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &Mux{opt: MuxOptions{Initiator: true, MaxStreams: 8, Pool: NewPool(8 << 20)}, streams: map[uint64]*Stream{}, changed: make(chan struct{}), high: 1}
			s, e := m.allocate(1)
			if e != nil {
				t.Fatal(e)
			}
			if m.handle(tc.frame) {
				t.Fatal("accepted invalid frame")
			}
			m.retire(s, ErrUnknown)
		})
	}
	m := &Mux{opt: MuxOptions{Initiator: true, MaxStreams: 8, Pool: NewPool(8 << 20)}, streams: map[uint64]*Stream{}, changed: make(chan struct{}), high: 1}
	s, _ := m.allocate(1)
	s.ready = true
	m.pending--
	if m.handle(Frame{Type: WINDOW, Stream: 1, Payload: binary.BigEndian.AppendUint32(nil, 1)}) {
		t.Fatal("credit overflow accepted")
	}
	m.retire(s, ErrUnknown)
	for _, kind := range []byte{DATA, WINDOW, FIN, RESET} {
		if !m.handle(Frame{Type: kind, Stream: 1}) {
			t.Fatal("retired frame not discarded")
		}
	}
	if len(m.streams) != 0 {
		t.Fatal("resurrection")
	}
}
func TestP02TypedFrameBounds(t *testing.T) {
	for _, f := range []Frame{{Type: WINDOW, Stream: 1, Payload: make([]byte, 4)}, {Type: WINDOW, Stream: 1, Payload: []byte{1}}, {Type: OPEN, Stream: 1, Payload: make([]byte, 8)}, {Type: FIN, Stream: 1, Payload: []byte{1}}, {Type: RESET, Stream: 1, Payload: []byte{0, 5}}, {Type: PING, Payload: make([]byte, 9)}} {
		if b, _ := Encode(f); func() bool { _, e := Decode(b); return e == nil }() {
			t.Fatal("invalid typed frame accepted")
		}
	}
	good, _ := Encode(Frame{Type: DATA, Stream: 1, Payload: make([]byte, 65536)})
	if len(good) != MaxMessage {
		t.Fatal(len(good))
	}
	if _, e := Decode(good); e != nil {
		t.Fatal(e)
	}
	for _, pos := range []int{0, 1, 2, 3, 12} {
		b := append([]byte(nil), good...)
		b[pos] = 255
		if _, e := Decode(b); e == nil {
			t.Fatal("invalid header accepted", pos)
		}
	}
	if _, e := Decode(append(good, 0)); e == nil {
		t.Fatal("oversize")
	}
}

func stateMux(initiator bool) *Mux {
	return &Mux{opt: MuxOptions{Initiator: initiator, MaxStreams: 8, Pool: NewPool(16 << 20), Clock: lifecycle.RealClock{}}, streams: map[uint64]*Stream{}, canceled: map[uint64]struct{}{}, changed: make(chan struct{}), accept: make(chan *Stream, 8)}
}
func TestP02OpenACKWireBarrier(t *testing.T) {
	m := stateMux(false)
	for range 12 {
		m.queue(Frame{Type: PONG, Payload: make([]byte, 8)})
	}
	if !m.handle(Frame{Type: OPEN, Stream: 1, Payload: binary.BigEndian.AppendUint64(nil, 1)}) {
		t.Fatal("open rejected")
	}
	s := m.streams[1]
	ringWrite(s.out, 0, 0, []byte("SSH-banner"))
	s.outN = 10
	s.localFIN = true
	burst := 0
	acked := false
	data := false
	for range 16 {
		f, ok := m.next(&burst)
		if !ok {
			break
		}
		if f.Type == OPENOK {
			acked = true
		}
		if f.Type == DATA || f.Type == FIN {
			if !acked {
				t.Fatal("data/FIN overtook OPEN_OK")
			}
			if f.Type == DATA {
				data = true
			}
		}
	}
	if !acked || !data {
		t.Fatal("scheduler starved ack/data")
	}
	m.retire(s, ErrUnknown)
}
func TestP02CancellationControlOrderingAndQuota(t *testing.T) {
	for _, sent := range []bool{false, true} {
		t.Run(map[bool]string{false: "before_wire", true: "after_wire"}[sent], func(t *testing.T) {
			m := stateMux(true)
			m.high = 1
			s, _ := m.allocate(1)
			m.queue(Frame{Type: OPEN, Stream: 1, Payload: binary.BigEndian.AppendUint64(nil, 1)})
			burst := 0
			if sent {
				f, _ := m.next(&burst)
				if f.Type != OPEN {
					t.Fatal("not OPEN")
				}
			}
			s.Close()
			if len(m.canceled) != 1 {
				t.Fatal("missing cancellation handshake")
			}
			if !sent {
				f, _ := m.next(&burst)
				if f.Type != OPEN {
					t.Fatal("RESET overtook OPEN")
				}
			}
			f, _ := m.next(&burst)
			if f.Type != RESET {
				t.Fatal("no RESET")
			}
			if !m.handle(Frame{Type: OPENOK, Stream: 1}) {
				t.Fatal("expected canceled ack refused")
			}
			if m.handle(Frame{Type: OPENOK, Stream: 1}) {
				t.Fatal("repeated retired ack accepted")
			}
			if _, n := m.opt.Pool.Usage(); n != 0 {
				t.Fatal("buffer not released")
			}
		})
	}
	m := stateMux(true)
	for n := uint64(1); n <= 8; n++ {
		m.high = n
		s, e := m.allocate(n)
		if e != nil {
			t.Fatal(e)
		}
		s.Close()
	}
	if _, e := m.allocate(9); !errors.Is(e, ErrResource) {
		t.Fatal("canceled handshake quota bypass")
	}
	if len(m.canceled) != 8 || m.pending != 0 {
		t.Fatal("unbounded pending state")
	}
	if !m.handle(Frame{Type: RESET, Stream: 1, Payload: []byte{0, 1}}) {
		t.Fatal("cancel reset refused")
	}
	s, e := m.allocate(9)
	if e != nil {
		t.Fatal("quota not returned")
	}
	m.retire(s, ErrUnknown)
	if m.handle(Frame{Type: OPENOK, Stream: 100}) {
		t.Fatal("future ack accepted")
	}
}
func TestP02AggregateAdmissionAndReset(t *testing.T) {
	p := NewPool(1 << 30)
	for range MaxStreams {
		if !p.take(2*Credit, true) {
			t.Fatal("early global cap")
		}
	}
	if p.take(2*Credit, true) {
		t.Fatal("global stream cap")
	}
	for range MaxStreams {
		p.give(2*Credit, true)
	}
	if n, c := p.Usage(); n != 0 || c != 0 {
		t.Fatal("global release")
	}
	m := stateMux(true)
	s, _ := m.allocate(1)
	s.ready = true
	s.wireReady = true
	m.pending--
	m.high = 1
	if !m.handle(Frame{Type: DATA, Stream: 1, Payload: []byte{1, 2, 3}}) {
		t.Fatal("valid data refused")
	}
	if !m.handle(Frame{Type: RESET, Stream: 1, Payload: []byte{0, 1}}) {
		t.Fatal("reset refused")
	}
	if _, e := s.Read(make([]byte, 3)); !errors.Is(e, ErrUnknown) {
		t.Fatal("RESET retained queued data", e)
	}
	s.Close()
	s.Close()
	if n, c := m.opt.Pool.Usage(); n != 0 || c != 0 {
		t.Fatal("double release")
	}
}
