package metrics

import (
	"sync"
	"testing"
	"time"
)

func TestCounterGenerationAndCensus(t *testing.T) {
	var c Counter
	now := time.Now()
	e := c.Begin(1, now)
	if c.Begin(1, now) != nil {
		t.Fatal("duplicate generation")
	}
	e.bytes(7, false)
	e.bytes(11, true)
	var report uint32
	release, ok := e.AdmitChannel(1, func(n uint32) error { report = n; return nil })
	if !ok || report != 1 {
		t.Fatal("admission")
	}
	if _, ok := e.AdmitChannel(1, nil); ok {
		t.Fatal("census limit")
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(release)
	}
	wg.Wait()
	if report != 0 || c.Snapshot(now).Channels != 0 {
		t.Fatal("duplicate release")
	}
	oldRelease, _ := e.AdmitChannel(2, nil)
	e.Retire(now)
	e.Retire(now)
	next := c.Begin(2, now)
	next.Activate()
	next.bytes(13, false)
	oldRelease()
	e.bytes(900, true)
	s := c.Snapshot(now)
	if s.Received != 20 || s.Sent != 11 || !s.Connected || s.Generation != 2 || s.Channels != 0 {
		t.Fatalf("snapshot %+v", s)
	}
	next.Retire(now)
	if c.Snapshot(now).Connected {
		t.Fatal("retirement")
	}
}
func TestCounterSaturates(t *testing.T) {
	var c Counter
	e := c.Begin(1, time.Now())
	c.value.Received = ^uint64(0) - 1
	e.bytes(2, false)
	if s := c.Snapshot(time.Now()); s.Received != ^uint64(0) || !s.Invalid {
		t.Fatal(s)
	}
}
