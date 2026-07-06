// Package lifecycle owns cancellable goroutines, joins and monotonic wait clocks.
package lifecycle

import (
	"context"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"sync"
	"time"
)

// Owner owns a child context and all goroutines started through Go. It must not
// be copied. Workers must honor context cancellation; Close joins them without
// inventing a business timeout. Workers must not call Close on their own owner.
type Owner struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	closed bool
}

// New creates an owner beneath the caller's cancellation context.
func New(parent context.Context) *Owner {
	ctx, cancel := context.WithCancel(parent)
	return &Owner{ctx: ctx, cancel: cancel}
}

// Context returns the owner's cancellation signal.
func (o *Owner) Context() context.Context { return o.ctx }

// Go registers a worker before launch, rejecting work once closing or cancelled.
func (o *Owner) Go(fn func(context.Context)) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.ctx.Err() != nil || fn == nil {
		return pe.New(pe.Cancelled)
	}
	o.wg.Add(1)
	go func() { defer o.wg.Done(); fn(o.ctx) }()
	return nil
}

// Close cancels and joins all registered work. Concurrent duplicate calls join too.
func (o *Owner) Close() { o.mu.Lock(); o.closed = true; o.cancel(); o.mu.Unlock(); o.wg.Wait() }

// Clock provides time.Time values with a monotonic component and owned timers.
// Implementations must advance monotonically; wall timestamps are not deadlines.
type Clock interface {
	Now() time.Time
	NewTimer(time.Duration) Timer
}

// Timer is stopped by the owner after cancellation or completion.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

// RealClock is the standard library monotonic clock.
type RealClock struct{}

// Now returns a timestamp carrying Go's process-local monotonic component.
func (RealClock) Now() time.Time { return time.Now() }

// NewTimer creates one owned timer.
func (RealClock) NewTimer(d time.Duration) Timer { return realTimer{time.NewTimer(d)} }

type realTimer struct{ *time.Timer }

func (t realTimer) C() <-chan time.Time { return t.Timer.C }

// Wait is an interruptible network/backoff wait, never a session lifetime policy.
func Wait(ctx context.Context, clock Clock, d time.Duration) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if d < 0 {
		return pe.New(pe.ResourceLimit)
	}
	timer := clock.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C():
		return ctx.Err()
	}
}
