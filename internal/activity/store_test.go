package activity

import (
	"math"
	"strings"
	"testing"
)

func TestStoreBoundsAndGaps(t *testing.T) {
	s := NewStore()
	sub := s.Subscribe()
	s.TryPublish(Event{Kind: Exited, HasExit: true, Exit: 37, ExecutionID: "terminal"})
	for range 100000 {
		s.TryPublish(Event{Kind: Chunk, Data: strings.Repeat("x", 1024)})
	}
	st := s.Stats()
	if st.Bytes > MaxBytes || st.Entries > MaxEntries || st.Evicted == 0 || st.Dropped == 0 {
		t.Fatal(st)
	}
	d, ok := sub.Next()
	if !ok || d.Gap == 0 {
		t.Fatal("gap absent")
	}
	if s.Results()[0].Exit != 37 {
		t.Fatal("terminal meaning lost")
	}
	s.TryPublish(Event{Kind: Chunk, Data: strings.Repeat("x", MaxEntry*2)})
	for _, e := range s.events {
		if size(e) > MaxEntry {
			t.Fatal("entry bounds")
		}
	}
	sub.Close()
	sub.Close()
	s.seq = math.MaxUint64
	if s.TryPublish(Event{Kind: Started}) || !s.Stats().Exhausted || s.seq != math.MaxUint64 {
		t.Fatal("sequence rollover")
	}
}
func TestSubscriberBounds(t *testing.T) {
	s := NewStore()
	for range MaxSubscribers {
		if s.Subscribe() == nil {
			t.Fatal("subscriber refusal")
		}
	}
	if s.Subscribe() != nil {
		t.Fatal("unbounded subscriber")
	}
}
func TestHugeTerminalAndNonwaiting(t *testing.T) {
	s := NewStore()
	for range MaxSubscribers {
		s.Subscribe()
	}
	for range 1000 {
		s.TryPublish(Event{Kind: Exited, Data: strings.Repeat("x", MaxEntry)})
	}
	if s.Stats().Bytes > MaxBytes {
		t.Fatal("result/subscriber budget overflow")
	}
	s.mu.Lock()
	if s.TryPublish(Event{Kind: Exited, Exit: 19, HasExit: true, ExecutionID: "contended"}) {
		t.Fatal("contended event accepted")
	}
	s.mu.Unlock()
	r := s.Results()
	if r[len(r)-1].Exit != 19 || !r[len(r)-1].Truncated {
		t.Fatal("dropped terminal meaning absent")
	}
}
