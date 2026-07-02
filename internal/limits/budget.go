// Package limits provides cancel-safe bounded resources without business TTLs.
package limits

import (
	"context"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"math"
	"sync"
)

// Budget is a concurrency-safe count or byte budget. Its zero value is disabled.
// Waiters use caller goroutines, not an unbounded internal queue. Scheduling is
// opportunistic, not FIFO. Owners must also bound concurrent request admission.
type Budget struct {
	mu             sync.Mutex
	capacity, used uint64
	changed        chan struct{}
}

// New accepts a positive capacity at most MaxInt64 for safe downstream accounting.
func New(capacity uint64) (*Budget, error) {
	if capacity == 0 || capacity > math.MaxInt64 {
		return nil, pe.New(pe.ResourceLimit)
	}
	return &Budget{capacity: capacity, changed: make(chan struct{})}, nil
}

// Used returns currently leased units.
func (b *Budget) Used() uint64 { b.mu.Lock(); defer b.mu.Unlock(); return b.used }

// Acquire waits for capacity or cancellation. Cancellation returns all acquired
// units automatically. The caller must stop use when ctx is cancelled or Done
// closes; Close must be called when work finishes earlier. Zero-sized leases are
// rejected. Capacity subtraction prevents addition overflow.
func (b *Budget) Acquire(ctx context.Context, n uint64) (*Lease, error) {
	for {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		b.mu.Lock()
		if n == 0 || n > b.capacity {
			b.mu.Unlock()
			return nil, pe.New(pe.ResourceLimit)
		}
		if n <= b.capacity-b.used {
			b.used += n
			b.mu.Unlock()
			l := &Lease{budget: b, n: n, done: make(chan struct{})}
			stop := context.AfterFunc(ctx, func() { _ = l.Close() })
			l.mu.Lock()
			if l.closed {
				stop()
			} else {
				l.stop = stop
			}
			l.mu.Unlock()
			if e := ctx.Err(); e != nil {
				l.Close()
				return nil, e
			}
			return l, nil
		}
		changed := b.changed
		b.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}

// Lease owns exactly one acquisition. Do not copy a Lease. Close is concurrent,
// idempotent and also triggered by context cancellation.
type Lease struct {
	mu     sync.Mutex
	budget *Budget
	n      uint64
	closed bool
	stop   func() bool
	done   chan struct{}
}

// Done closes after capacity is returned, including on cancellation.
func (l *Lease) Done() <-chan struct{} { return l.done }

// Close returns capacity exactly once and wakes blocked acquirers.
func (l *Lease) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.stop != nil {
		l.stop()
	}
	if l.budget != nil {
		b := l.budget
		b.mu.Lock()
		b.used -= l.n
		close(b.changed)
		b.changed = make(chan struct{})
		b.mu.Unlock()
	}
	if l.done != nil {
		close(l.done)
	}
	return nil
}
