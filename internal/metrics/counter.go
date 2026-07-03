package metrics

import (
	"sync"
	"time"
)

// Counter owns process totals across registration generations. It is safe for
// concurrent streams. The zero value is usable; generations must be nonzero.
type Counter struct {
	mu    sync.Mutex
	value Snapshot
}

// Begin rejects stale/duplicate ownership without resetting process totals.
// The preceding epoch must be joined before starting another registration.
func (c *Counter) Begin(generation uint64, now time.Time) *Epoch {
	c.mu.Lock()
	defer c.mu.Unlock()
	if generation == 0 || generation <= c.value.Generation {
		return nil
	}
	c.value.Generation = generation
	c.value.Connected = false
	c.value.Channels = 0
	c.value.Observed = now
	return &Epoch{counter: c, generation: generation}
}

// Epoch binds accounting and census updates to one registration. Retire is
// idempotent; late writes/releases cannot affect the next registration.
type Epoch struct {
	counter    *Counter
	generation uint64
	retired    bool
}

func add(value *uint64, n uint64) bool {
	if n > ^uint64(0)-*value {
		*value = ^uint64(0)
		return false
	}
	*value += n
	return true
}
func (e *Epoch) bytes(n int, sent bool) {
	if e == nil || n <= 0 {
		return
	}
	c := e.counter
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.retired || c.value.Generation != e.generation {
		return
	}
	value := &c.value.Received
	if sent {
		value = &c.value.Sent
	}
	if !add(value, uint64(n)) {
		c.value.Invalid = true
	}
}

// AdmitChannel increments only a real admitted SSH channel. Releases are
// exactly once and stale releases are ignored. report runs under the census
// lock and must be nonblocking; it reuses the existing local STATUS producer.
func (e *Epoch) AdmitChannel(max uint32, report func(uint32) error) (func(), bool) {
	if e == nil {
		return nil, false
	}
	c := e.counter
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.retired || c.value.Generation != e.generation || c.value.Channels >= max {
		return nil, false
	}
	c.value.Channels++
	if report != nil && report(c.value.Channels) != nil {
		c.value.Channels--
		return nil, false
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if e.retired || c.value.Generation != e.generation {
				return
			}
			c.value.Channels--
			if report != nil {
				_ = report(c.value.Channels)
			}
		})
	}, true
}

// Retire runs after stream/channel workers join. It removes active state once.
func (e *Epoch) Retire(now time.Time) {
	if e == nil {
		return
	}
	c := e.counter
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.retired {
		return
	}
	e.retired = true
	if c.value.Generation == e.generation {
		c.value.Connected = false
		c.value.Channels = 0
		c.value.Observed = now
	}
}

// Snapshot copies totals without retaining connection owners or session data.
func (c *Counter) Snapshot(now time.Time) Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.value
	s.Observed = now
	return s
}

// Activate publishes transport readiness after the actual registration handshake.
func (e *Epoch) Activate() {
	if e == nil {
		return
	}
	c := e.counter
	c.mu.Lock()
	defer c.mu.Unlock()
	if !e.retired && c.value.Generation == e.generation {
		c.value.Connected = true
	}
}
