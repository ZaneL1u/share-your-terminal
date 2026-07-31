package activity

import (
	"math"
	"testing"
)

func TestWindowPaginationAndBounds(t *testing.T) {
	s := NewStore()
	for i := 0; i < 600; i++ {
		if !s.TryPublish(Event{Kind: Chunk, Data: "value"}) {
			t.Fatal("publish")
		}
	}
	var after uint64
	count := 0
	for {
		w := s.ReadWindow(after, 77)
		if len(w.Events) > 77 {
			t.Fatal("count")
		}
		for _, e := range w.Events {
			if e.Seq <= after {
				t.Fatal("order")
			}
			after = e.Seq
			count++
		}
		if !w.More {
			break
		}
	}
	if count != 600 {
		t.Fatal(count)
	}
	if !s.TryPublish(Event{Kind: Started}) {
		t.Fatal("reader held lock")
	}
	s.drops.Add(1)
	s.producerDrops.Add(1)
	w := s.ReadWindow(0, 1)
	if w.Dropped != 1 || w.First != 1 || w.Last != 601 {
		t.Fatal(w)
	}
}
func TestWindowLastSequenceDoesNotWrap(t *testing.T) {
	s := NewStore()
	s.seq = math.MaxUint64 - 2
	if !s.TryPublish(Event{Kind: Started}) || !s.TryPublish(Event{Kind: Exited}) {
		t.Fatal("final values")
	}
	w := s.ReadWindow(math.MaxUint64-2, 256)
	if len(w.Events) != 2 || w.Events[1].Seq != math.MaxUint64 {
		t.Fatal(w)
	}
	if len(s.ReadWindow(math.MaxUint64, 256).Events) != 0 {
		t.Fatal("end")
	}
	if s.TryPublish(Event{Kind: Started}) {
		t.Fatal("overflow")
	}
}
func TestWindowBytesAndEviction(t *testing.T) {
	s := NewStore()
	for i := 0; i < MaxEntries+2; i++ {
		s.TryPublish(Event{Kind: Chunk, Data: "x"})
	}
	w := s.ReadWindow(0, MaxWindow)
	if w.First <= 1 || w.Evicted == 0 || len(w.Events) > MaxWindow {
		t.Fatal(w.First, w.Evicted, len(w.Events))
	}
	big := NewStore()
	for i := 0; i < 20; i++ {
		big.TryPublish(Event{Kind: Chunk, Data: string(make([]byte, MaxEntry))})
	}
	w = big.ReadWindow(0, MaxWindow)
	sum := 0
	for _, e := range w.Events {
		sum += size(e)
	}
	if sum > MaxWindowBytes || !w.More {
		t.Fatal(sum, w.More)
	}
}
