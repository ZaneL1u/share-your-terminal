package lifecycle

import (
	"context"
	"sync"
	"time"
)

// WithTimeout bounds one network operation with an owned, injectable timer.
// Cancel stops its timer and joins the watcher. It is not an authorization TTL.
func WithTimeout(parent context.Context, clock Clock, d time.Duration) (context.Context, context.CancelFunc) {
	if clock == nil {
		clock = RealClock{}
	}
	ctx, cancel := context.WithCancel(parent)
	timer := clock.NewTimer(d)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
		case <-timer.C():
			cancel()
		}
		timer.Stop()
	}()
	var once sync.Once
	return ctx, func() { once.Do(cancel); <-done }
}

// OnCancel registers a bounded cleanup callback. The returned stop function
// prevents a callback that has not started, otherwise joins it. Never call that
// stop function from the callback itself.
func OnCancel(ctx context.Context, fn func()) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); fn() })
	var once sync.Once
	return func() {
		once.Do(func() {
			if stop() {
				close(done)
			}
		})
		<-done
	}
}
