package lifecycle

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestOwnerJoin(t *testing.T) {
	o := New(context.Background())
	entered := make(chan struct{})
	exited := make(chan struct{})
	if e := o.Go(func(ctx context.Context) { close(entered); <-ctx.Done(); close(exited) }); e != nil {
		t.Fatal(e)
	}
	<-entered
	var w sync.WaitGroup
	for range 8 {
		w.Go(o.Close)
	}
	w.Wait()
	select {
	case <-exited:
	default:
		t.Fatal("close did not join")
	}
	if e := o.Go(func(context.Context) {}); e == nil {
		t.Fatal("accepted after close")
	}
}

type fakeTimer struct {
	ch      chan time.Time
	stopped bool
}

func (f *fakeTimer) C() <-chan time.Time { return f.ch }
func (f *fakeTimer) Stop() bool          { f.stopped = true; return true }

type fakeClock struct {
	timer   *fakeTimer
	entered chan struct{}
}

func (f fakeClock) Now() time.Time               { return time.Unix(0, 0) }
func (f fakeClock) NewTimer(time.Duration) Timer { close(f.entered); return f.timer }
func TestWaitCancellation(t *testing.T) {
	f := fakeClock{&fakeTimer{ch: make(chan time.Time)}, make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- Wait(ctx, f, time.Hour) }()
	<-f.entered
	cancel()
	if e := <-done; e != context.Canceled || !f.timer.stopped {
		t.Fatal("cancel did not stop wait")
	}
}
