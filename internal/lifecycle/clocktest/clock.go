// Package clocktest provides a deterministic monotonic clock for fault tests.
package clocktest

import (
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"sync"
	"time"
)

// Clock keeps only currently owned timers, never an event history.
type Clock struct {
	mu      sync.Mutex
	now     time.Time
	timers  map[*timer]struct{}
	changed chan struct{}
}

// New starts at a real monotonic timestamp; advancing adds durations only.
func New() *Clock {
	return &Clock{now: time.Now(), timers: make(map[*timer]struct{}), changed: make(chan struct{})}
}
func (c *Clock) signal()        { close(c.changed); c.changed = make(chan struct{}) }
func (c *Clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *Clock) NewTimer(d time.Duration) lifecycle.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &timer{clock: c, at: c.now.Add(d), ch: make(chan time.Time, 1)}
	c.timers[t] = struct{}{}
	c.signal()
	return t
}

// Snapshot reports outstanding timer delays and an atomic next-change signal.
func (c *Clock) Snapshot() ([]time.Duration, <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ds := make([]time.Duration, 0, len(c.timers))
	for t := range c.timers {
		ds = append(ds, t.at.Sub(c.now))
	}
	return ds, c.changed
}

// Advance fires due timers once. Negative advances panic to expose bad tests.
func (c *Clock) Advance(d time.Duration) {
	if d < 0 {
		panic("negative monotonic advance")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	for t := range c.timers {
		if !t.at.After(c.now) {
			t.ch <- c.now
			delete(c.timers, t)
		}
	}
	c.signal()
}

type timer struct {
	clock *Clock
	at    time.Time
	ch    chan time.Time
}

func (t *timer) C() <-chan time.Time { return t.ch }
func (t *timer) Stop() bool {
	c := t.clock
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.timers[t]
	delete(c.timers, t)
	c.signal()
	return ok
}
