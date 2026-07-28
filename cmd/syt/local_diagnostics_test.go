package main

import (
	"bufio"
	"context"
	"encoding/json"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

func TestP04LocalObserver(t *testing.T) {
	v := localObservation{Version: 1, Role: 1, Phase: 0}
	t.Run("disabled", func(t *testing.T) {
		read, write, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		defer read.Close()
		o := newLocalObserver(false, write)
		if o != nil || o.emit(v) {
			t.Fatal("enabled")
		}
		o.close()
		write.Close()
		var one [1]byte
		if n, _ := read.Read(one[:]); n != 0 {
			t.Fatal("output")
		}
	})
	t.Run("actual-pipe-detached", func(t *testing.T) {
		read, write, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		defer read.Close()
		defer write.Close()
		o := newLocalObserver(true, write)
		if !o.emit(v) {
			t.Fatal("admission")
		}
		v.Phase = 1
		line, e := bufio.NewReader(read).ReadString('\n')
		if e != nil {
			t.Fatal(e)
		}
		parsed, e := result.ParseCompiledObservation(line)
		if e != nil || parsed.Role != 1 || parsed.Phase != 0 {
			t.Fatal("detachment", e)
		}
		o.close()
	})
	t.Run("blocked-saturated-finite-join", func(t *testing.T) {
		read, write, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		defer read.Close()
		defer write.Close()
		o := newLocalObserver(true, write)
		v.Phase = 0
		start := time.Now()
		accepted := 0
		for range 100000 {
			if o.emit(v) {
				accepted++
			}
		}
		if accepted > localObservationCount || time.Since(start) > 5*time.Second {
			t.Fatal("unbounded admission")
		}
		done := make(chan struct{})
		go func() { o.close(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("observer failed join")
		}
		if o.emit(v) {
			t.Fatal("after close")
		}
	})
	t.Run("no-arbitrary-writer", func(t *testing.T) {
		if observerFrom(context.Background()) != nil {
			t.Fatal("ambient observer")
		}
	})
}

func TestP04LocalObserverMaximumRecord(t *testing.T) {
	// Both detached generations and all five controls are present; saturating
	// counters use their largest representable values. Legitimate maxima must fit.
	var transport protocol.LocalDiagnostics
	transport.Closed = true
	transport.FirstOrigin = protocol.OriginReader
	transport.SelectedCause = protocol.CauseTransport
	transport.Streams = 65536
	transport.Pending = 32768
	transport.CancelledOpen = 32768
	transport.ControlDepth = 65536
	transport.InboundBuffered = 4 << 30
	transport.OutboundBuffered = 4 << 30
	transport.QueuedWindow = 65536 * (256 << 10)
	transport.SendCredit = 65536 * (256 << 10)
	transport.ReceiveCredit = 65536 * (256 << 10)
	transport.ReceivedBytes = ^uint64(0)
	transport.WrittenBytes = ^uint64(0)
	transport.PingOutstanding = true
	transport.PingAge = protocol.DiagnosticAge{Available: true, Duration: time.Duration(1<<63 - 1)}
	for j := range transport.Controls {
		transport.Controls[j] = protocol.ControlDiagnostic{Queued: ^uint64(0), Written: ^uint64(0), Received: ^uint64(0), QueuedAge: transport.PingAge, WrittenAge: transport.PingAge, ReceivedAge: transport.PingAge}
	}
	record := localObservation{Version: 1, Role: 1, Phase: 2, Target: session.TargetLocalDiagnostics{Current: session.TargetTransportDiagnostics{Generation: ^uint64(0), Available: true, Transport: transport}, Last: session.TargetTransportDiagnostics{Generation: ^uint64(0) - 1, Available: true, Transport: transport}}}
	raw, e := json.Marshal(record)
	if e != nil {
		t.Fatal(e)
	}
	read, write, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer read.Close()
	defer write.Close()
	o := newLocalObserver(true, write)
	admitted := o.emit(record)
	if len(raw)+len(localObservationPrefix)+1 > localObservationSize || !admitted {
		t.Fatal("maximum legitimate fixed schema does not fit")
	}
	line, e := bufio.NewReader(read).ReadString('\n')
	if e != nil {
		t.Fatal(e)
	}
	if _, e := result.ParseCompiledObservation(line); e != nil {
		t.Fatal("maximum legitimate record rejected", e)
	}
	if _, e := result.ParseCompiledObservation(line + strings.Repeat(" ", localObservationSize)); e == nil {
		t.Fatal("over-limit record accepted")
	}

	o.close()
	t.Logf("maximum fixed schema record bytes=%d limit=%d admitted=%t", len(raw)+len(localObservationPrefix)+1, localObservationSize, admitted)
}
