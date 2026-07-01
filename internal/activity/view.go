package activity

// MaxWindow bounds each observation read by both count and payload size. Views
// must release the returned values after rendering; they are not a second store.
const MaxWindow = 256

// MaxWindowBytes bounds the combined payload and entry overhead of one page.
const MaxWindowBytes = 256 << 10

// Window is a sequence-aware read-only page of the current store generation.
// First/Last describe retained observations, not a fabricated complete history.
type Window struct {
	Events                        []Event
	First, Last, Dropped, Evicted uint64
	Exhausted                     bool
	More                          bool
}

// ReadWindow returns events strictly after after, sharing immutable store strings.
// No subscriber queue is allocated and publication never waits for this reader.
// Each call holds the lock for at most MaxWindow bounded event values.
func (s *Store) ReadWindow(after uint64, limit int) Window {
	if limit < 1 || limit > MaxWindow {
		limit = MaxWindow
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	w := Window{First: s.first, Last: s.seq, Dropped: s.producerDrops.Load(), Evicted: s.evicted, Exhausted: s.exhausted}
	if s.count == 0 {
		w.First = 0
		return w
	}
	start := s.first
	if after >= start {
		if after >= s.seq {
			return w
		}
		start = after + 1
	}
	bytes := 0
	for offset := uint64(0); offset <= s.seq-start; offset++ {
		seq := start + offset
		e := s.events[seq%MaxEntries]
		if e.Seq != seq {
			continue
		}
		n := size(e)
		if len(w.Events) >= limit || len(w.Events) > 0 && bytes+n > MaxWindowBytes {
			w.More = true
			break
		}
		w.Events = append(w.Events, e)
		bytes += n
	}
	return w
}
