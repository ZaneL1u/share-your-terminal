package activity

import (
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"
)

const MaxEntries = 10000
const MaxBytes = 16 << 20
const MaxEntry = 64 << 10
const SubscriberQueue = 128
const MaxSubscribers = 32
const MaxResults = 256

// Covers both indexed event values and container overhead. A reserved entry
// covers publication's temporary bounded clone; terminal fallback is metadata.
const eventOverhead = 1024
const storeReserve = 2*MaxEntry + 4096 + (MaxEntries+MaxResults)*int(unsafe.Sizeof(Event{}))

// Stats counts store-owned display payloads, indexes, results and subscriber
// queues. Delivered immutable strings are shared; consumer retention is external.
type Stats struct {
	Entries, Bytes, Subscribers, Results int
	Dropped, Evicted                     uint64
	Exhausted                            bool
}
type Delivery struct {
	Event     Event
	Gap       uint64
	Exhausted bool
}
type Store struct {
	mu            sync.Mutex
	seq           uint64
	events        [MaxEntries]Event
	count         int
	first         uint64
	bytes         int
	evicted       uint64
	drops         atomic.Uint64
	producerDrops atomic.Uint64
	exhaustedFast atomic.Bool
	subs          map[*Subscription]struct{}
	results       []Event
	exhausted     bool
	fallback      atomic.Pointer[Event]
	fallbackMu    sync.Mutex
}

func NewStore() *Store {
	return &Store{subs: make(map[*Subscription]struct{})}
}
func validKind(k Kind) bool {
	switch k {
	case Started, Chunk, Exited, Cancelled, FileOperation, FileProgress, FileResult:
		return true
	}
	return false
}
func terminal(e Event) bool { return e.Kind == Exited || e.Kind == Cancelled || e.Kind == FileResult }
func size(e Event) int {
	return eventOverhead + len(e.ExecutionID) + len(e.OperationID) + len(e.ConnectionID) + len(e.ChannelID) + len(e.Command) + len(e.Data) + len(e.Path) + len(e.Operation) + len(e.Direction) + len(e.Result) + len(e.Stream) + len(e.Signal) + len(e.Code) + len(e.Observation)
}
func bounded(e Event) Event {
	e.Observation = ExecutionObservation(e.Kind, e.PTY, e.Stream)
	remaining := MaxEntry - eventOverhead - len(e.Observation)
	fields := []*string{&e.ExecutionID, &e.OperationID, &e.ConnectionID, &e.ChannelID, &e.Operation, &e.Direction, &e.Result, &e.Stream, &e.Signal, &e.Code, &e.Command, &e.Path, &e.Data}
	for _, s := range fields {
		n := len(*s)
		if n > remaining {
			n = remaining
			e.Truncated = true
		}
		*s = strings.Clone((*s)[:n])
		remaining -= n
	}
	return e
}
func short(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.Clone(s)
}
func (s *Store) evictEvent() {
	slot := s.first % MaxEntries
	e := s.events[slot]
	s.bytes -= size(e)
	s.events[slot] = Event{}
	s.first++
	s.count--
	s.evicted++
}
func (s *Store) evictResult() {
	s.bytes -= size(s.results[0])
	copy(s.results, s.results[1:])
	s.results[len(s.results)-1] = Event{}
	s.results = s.results[:len(s.results)-1]
	s.evicted++
}

// TryPublish does not wait even for a subscriber holding the store lock. Rejected
// observations increment explicit gaps. On contended terminal publication, one
// bounded last-result metadata record preserves meaning alongside the gap count.
func (s *Store) TryPublish(e Event) bool {
	if s.exhaustedFast.Load() || !validKind(e.Kind) {
		return false
	}
	if !s.mu.TryLock() {
		s.drops.Add(1)
		s.producerDrops.Add(1)
		if terminal(e) && s.fallbackMu.TryLock() {
			s.fallback.Store(&Event{ExecutionID: short(e.ExecutionID, 64), OperationID: short(e.OperationID, 192), ConnectionID: short(e.ConnectionID, 64), ChannelID: short(e.ChannelID, 64), Kind: e.Kind, Observation: ExecutionObservation(e.Kind, e.PTY, e.Stream), Cancelled: e.Cancelled, Code: short(e.Code, 32), PTY: e.PTY, Bytes: e.Bytes, Result: short(e.Result, 32), Exit: e.Exit, HasExit: e.HasExit, Signal: short(e.Signal, 32), At: e.At, Duration: e.Duration, Truncated: true})
			s.fallbackMu.Unlock()
		}
		return false
	}
	defer s.mu.Unlock()
	if s.exhausted {
		return false
	}
	if s.seq == math.MaxUint64 {
		s.exhausted = true
		s.exhaustedFast.Store(true)
		return false
	}
	s.seq++
	e = bounded(e)
	e.Seq = s.seq
	n := size(e)
	need := n
	if terminal(e) {
		need += n
		if len(s.results) == MaxResults {
			s.evictResult()
		}
	}
	for s.count > 0 && (s.count >= MaxEntries || s.bytes+need > MaxBytes-storeReserve) {
		s.evictEvent()
	}
	for len(s.results) > 0 && s.bytes+need > MaxBytes-storeReserve {
		s.evictResult()
	}
	if s.bytes+need > MaxBytes-storeReserve {
		s.drops.Add(1)
		s.producerDrops.Add(1)
		return false
	}
	if terminal(e) {
		s.results = append(s.results, e)
		s.bytes += n
	}
	if s.count == 0 {
		s.first = e.Seq
	}
	s.events[e.Seq%MaxEntries] = e
	s.count++
	s.bytes += n
	for sub := range s.subs {
		if sub.count == SubscriberQueue {
			sub.gap++
			s.drops.Add(1)
			continue
		}
		sub.queue[(sub.head+sub.count)%SubscriberQueue] = e.Seq
		sub.count++
	}
	return true
}
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{s.count, s.bytes + storeReserve, len(s.subs), len(s.results), s.drops.Load(), s.evicted, s.exhausted}
}

// Results returns recent terminal display meaning; fallback Seq=0/Truncated
// explicitly denotes a dropped observation, never a fabricated complete history.
func (s *Store) Results() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := append([]Event(nil), s.results...)
	if e := s.fallback.Load(); e != nil {
		v = append(v, *e)
	}
	return v
}

type Subscription struct {
	s              *Store
	queue          [SubscriberQueue]uint64
	head, count    int
	gap, seenDrops uint64
	closed         bool
}

func (s *Store) Subscribe() *Subscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.subs) >= MaxSubscribers || s.bytes+SubscriberQueue*8+128 > MaxBytes-storeReserve {
		return nil
	}
	sub := &Subscription{s: s, seenDrops: s.producerDrops.Load()}
	s.subs[sub] = struct{}{}
	s.bytes += SubscriberQueue*8 + 128
	return sub
}
func (sub *Subscription) Next() (Delivery, bool) {
	s := sub.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if sub.closed {
		return Delivery{}, false
	}
	drops := s.producerDrops.Load()
	gap := sub.gap + drops - sub.seenDrops
	sub.seenDrops = drops
	sub.gap = 0
	for sub.count > 0 {
		seq := sub.queue[sub.head]
		sub.head = (sub.head + 1) % SubscriberQueue
		sub.count--
		if e := s.events[seq%MaxEntries]; e.Seq == seq {
			return Delivery{Event: e, Gap: gap, Exhausted: s.exhausted}, true
		}
		gap++
	}
	if gap > 0 || s.exhausted {
		return Delivery{Gap: gap, Exhausted: s.exhausted}, true
	}
	return Delivery{}, false
}
func (sub *Subscription) Close() {
	s := sub.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if !sub.closed {
		sub.closed = true
		delete(s.subs, sub)
		s.bytes -= SubscriberQueue*8 + 128
		sub.count = 0
	}
}
