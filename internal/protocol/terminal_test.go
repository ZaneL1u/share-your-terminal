package protocol

import (
	"bytes"
	"context"
	"errors"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/coder/websocket"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestP02MuxTerminalClassification(t *testing.T) {
	for _, tc := range []struct {
		err   error
		code  pe.Code
		retry bool
	}{
		{io.EOF, pe.TransportLost, true}, {io.ErrUnexpectedEOF, pe.TransportLost, true},
		{context.DeadlineExceeded, pe.TransportLost, true}, {context.Canceled, pe.Cancelled, false},
		{websocket.CloseError{Code: 1013, Reason: "synthetic-secret"}, pe.TransportLost, true},
		{websocket.CloseError{Code: 1008, Reason: "synthetic-secret"}, pe.Unauthorized, false},
		{websocket.CloseError{Code: 1002, Reason: "synthetic-secret"}, pe.ProtocolVersion, false},
		{websocket.CloseError{Code: 1009, Reason: "synthetic-secret"}, pe.ProtocolVersion, false},
		{websocket.CloseError{Code: 1011, Reason: "synthetic-secret"}, pe.Internal, false},
		{websocket.ErrMessageTooBig, pe.ProtocolVersion, false},
		{ErrResource, pe.ResourceLimit, false}, {ErrProtocol, pe.ProtocolVersion, false},
		{errors.New("synthetic-secret"), pe.Internal, false},
	} {
		e := TerminalError(tc.err)
		if !errors.Is(e, pe.New(tc.code)) || pe.CanRetry(e, pe.TransientTransport) != tc.retry || strings.Contains(e.Error(), "synthetic-secret") {
			t.Fatal("unsafe terminal classification", e)
		}
	}
}
func TestP02MuxFirstCauseAndUnknown(t *testing.T) {
	for _, cause := range []error{pe.Transport(pe.TransientTransport), pe.New(pe.Unauthorized), pe.New(pe.ProtocolVersion), pe.New(pe.ResourceLimit)} {
		a, b, _, _ := muxPair(t)
		s, _ := openPair(t, a, b)
		if a.Err() != nil {
			t.Fatal("live mux has cause")
		}
		a.shutdown(cause)
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() { a.shutdown(context.Canceled); a.Close() })
		}
		wg.Wait()
		if !errors.Is(a.Err(), cause) {
			t.Fatal("first cause overwritten", a.Err())
		}
		if _, e := s.Write([]byte("synthetic request")); !errors.Is(e, pe.New(pe.OperationUnknown)) || pe.CanRetry(e, pe.TransientTransport) {
			t.Fatal("lost stream replayable", e)
		}
		if _, e := s.Read(make([]byte, 1)); !errors.Is(e, pe.New(pe.OperationUnknown)) {
			t.Fatal(e)
		}
	}
	a, _, _, _ := muxPair(t)
	a.Close()
	if !errors.Is(a.Err(), pe.New(pe.Cancelled)) {
		t.Fatal("local close", a.Err())
	}
}
func TestP02HeartbeatClockAndCancellation(t *testing.T) {
	for _, stop := range []bool{false, true} {
		clock := clocktest.New()
		ctx, cancel := context.WithCancel(context.Background())
		m := &Mux{ctx: ctx, opt: MuxOptions{Clock: clock, Heartbeat: 20 * time.Second, Failure: 90 * time.Second}, changed: make(chan struct{})}
		result := make(chan error, 1)
		go func() { result <- m.heartbeat() }()
		waitTimer := func(d time.Duration) {
			t.Helper()
			limit := time.After(time.Second)
			for {
				ds, ch := clock.Snapshot()
				for _, got := range ds {
					if got == d {
						return
					}
				}
				select {
				case <-ch:
				case <-limit:
					t.Fatal("timer missing", d)
				}
			}
		}
		waitTimer(20 * time.Second)
		clock.Advance(20 * time.Second)
		waitTimer(90 * time.Second)
		if stop {
			cancel()
		} else {
			clock.Advance(90 * time.Second)
		}
		e := <-result
		cancel()
		if stop && !errors.Is(e, context.Canceled) || !stop && !pe.CanRetry(e, pe.TransientTransport) {
			t.Fatal(e)
		}
		if ds, _ := clock.Snapshot(); len(ds) != 0 {
			t.Fatal("timer leak", ds)
		}
	}
}

func TestP02MuxRealPeerTerminalCauses(t *testing.T) {
	for _, tc := range []struct {
		code websocket.StatusCode
		want pe.Code
	}{{1008, pe.Unauthorized}, {1002, pe.ProtocolVersion}, {1009, pe.ProtocolVersion}, {1011, pe.Internal}, {1013, pe.TransportLost}} {
		t.Run(string(tc.want)+tc.code.String(), func(t *testing.T) {
			a, b, _, _ := muxPair(t)
			closed := make(chan struct{})
			go func() { _ = b.c.Close(tc.code, "synthetic-secret"); close(closed) }()
			select {
			case <-a.Done():
			case <-time.After(time.Second):
				t.Fatal("terminal cause not joined")
			}
			<-closed
			if !errors.Is(a.Err(), pe.New(tc.want)) || strings.Contains(a.Err().Error(), "synthetic-secret") {
				t.Fatal("real close misclassified", a.Err())
			}
		})
	}
	a, b, _, _ := muxPair(t)
	if e := b.c.Write(context.Background(), websocket.MessageBinary, []byte("synthetic malformed secret")); e != nil {
		t.Fatal(e)
	}
	select {
	case <-a.Done():
	case <-time.After(time.Second):
		t.Fatal("malformed connection not joined")
	}
	if !errors.Is(a.Err(), pe.New(pe.ProtocolVersion)) {
		t.Fatal("protocol cause overwritten by cancellation", a.Err())
	}
}

func TestP02MuxLocalOversizeCause(t *testing.T) {
	a, b, _, _ := muxPair(t)
	_ = b.c.Write(context.Background(), websocket.MessageBinary, bytes.Repeat([]byte{0}, MaxMessage+1))
	select {
	case <-a.Done():
	case <-time.After(time.Second):
		t.Fatal("oversized connection not joined")
	}
	if !errors.Is(a.Err(), pe.New(pe.ProtocolVersion)) {
		t.Fatal("local oversized read misclassified", a.Err())
	}
}

func TestP02ActiveWriterTerminalClassification(t *testing.T) {
	for _, kind := range []string{"oversized", "malformed", "policy"} {
		t.Run(kind, func(t *testing.T) {
			for trial := 0; trial < 20; trial++ {
				a, b, _, _ := muxPair(t)
				left, right := openPair(t, a, b)
				progress := make(chan struct{})
				writerDone := make(chan struct{})
				readerDone := make(chan struct{})
				go func() {
					defer close(writerDone)
					p := bytes.Repeat([]byte{17}, 65536)
					first := true
					for {
						if _, e := left.Write(p); e != nil {
							return
						}
						if first {
							close(progress)
							first = false
						}
					}
				}()
				go func() { defer close(readerDone); _, _ = io.Copy(io.Discard, right) }()
				<-progress
				want := pe.ProtocolVersion
				switch kind {
				case "oversized":
					_ = b.c.Write(context.Background(), websocket.MessageBinary, make([]byte, MaxMessage+1))
				case "malformed":
					_ = b.c.Write(context.Background(), websocket.MessageBinary, []byte("malformed"))
				case "policy":
					want = pe.Unauthorized
					_ = b.c.Close(websocket.StatusPolicyViolation, "")
				}
				select {
				case <-a.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("workers did not join")
				}
				b.Close()
				<-writerDone
				<-readerDone
				if !errors.Is(a.Err(), pe.New(want)) {
					t.Fatalf("active %s trial %d misclassified: %v", kind, trial, a.Err())
				}
			}
		})
	}
}

func TestP02ReaderReconciliationPreservesCancellation(t *testing.T) {
	for _, caller := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		m := &Mux{parent: ctx, terminal: pe.Transport(pe.TransientTransport)}
		if caller {
			cancel()
		} else {
			m.localClose = true
		}
		m.reconcileReader(websocket.CloseError{Code: websocket.StatusPolicyViolation})
		if !pe.CanRetry(m.Err(), pe.TransientTransport) {
			t.Fatal("explicit cancellation overridden")
		}
		cancel()
	}
}

func TestP02MuxParentDeadlineBeforeRunAndValues(t *testing.T) {
	type valueKey struct{}
	parent := context.WithValue(context.Background(), valueKey{}, true)
	// A deadline already reached before Run must still publish and join. This is
	// caller cancellation metadata, not a new mux/session lifetime policy.
	parent, cancel := context.WithDeadline(parent, time.Now().Add(-time.Second))
	defer cancel()
	clock := newStopPublicationClock()
	m, _, _ := stopCausalMux(t, parent, clock)
	diagnosticsJoined(t, m)
	if m.ctx.Value(valueKey{}) != true {
		t.Fatal("parent context value lost")
	}
	d := m.LocalDiagnostics()
	if parent.Err() != context.DeadlineExceeded || d.FirstOrigin != OriginParent || d.SelectedCause != CauseCancelled || !d.ParentCancelled {
		t.Fatal("pre-Run parent deadline publication", d)
	}
}
