package limits

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"testing/synctest"
)

func TestBudgetCancellationAndRelease(t *testing.T) {
	b, e := New(2)
	if e != nil {
		t.Fatal(e)
	}
	l, e := b.Acquire(context.Background(), 2)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { _, e := b.Acquire(ctx, 1); done <- e }()
	cancel()
	if !errors.Is(<-done, context.Canceled) {
		t.Fatal("wait did not cancel")
	}
	l.Close()
	l.Close()
	if b.Used() != 0 {
		t.Fatal("double release")
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, e = b.Acquire(ctx, 1); !errors.Is(e, context.Canceled) || b.Used() != 0 {
		t.Fatal("acquired after cancel")
	}
	if _, e = b.Acquire(context.Background(), math.MaxUint64); e == nil {
		t.Fatal("overflow accepted")
	}
}
func TestBudgetWakeup(t *testing.T) {
	b, _ := New(1)
	l, _ := b.Acquire(context.Background(), 1)
	done := make(chan *Lease)
	go func() {
		x, e := b.Acquire(context.Background(), 1)
		if e != nil {
			t.Error(e)
		}
		done <- x
	}()
	l.Close()
	next := <-done
	next.Close()
	if b.Used() != 0 {
		t.Fatal("leak")
	}
}
func TestLeaseAutoReturnsOnCancel(t *testing.T) {
	b, _ := New(1)
	ctx, cancel := context.WithCancel(context.Background())
	l, _ := b.Acquire(ctx, 1)
	cancel()
	<-l.Done()
	if b.Used() != 0 {
		t.Fatal("cancel leak")
	}
	l.Close()
}

func TestCancellationDuringBlockedAcquire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, _ := New(1)
		first, _ := b.Acquire(context.Background(), 1)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error)
		go func() { _, e := b.Acquire(ctx, 1); done <- e }()
		synctest.Wait() // Acquire has reached its blocked select, not merely been launched.
		cancel()
		if e := <-done; e != context.Canceled {
			t.Fatal(e)
		}
		first.Close()
		if b.Used() != 0 {
			t.Fatal("cancelled waiter consumed capacity")
		}
	})
}
func TestConcurrentExactlyOnceRelease(t *testing.T) {
	b, _ := New(1)
	ctx, cancel := context.WithCancel(context.Background())
	lease, _ := b.Acquire(ctx, 1)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { lease.Close() })
	}
	wg.Go(cancel)
	wg.Wait()
	<-lease.Done()
	if b.Used() != 0 {
		t.Fatal("released twice")
	}
	next, e := b.Acquire(context.Background(), 1)
	if e != nil {
		t.Fatal(e)
	}
	next.Close()
	for _, n := range []uint64{0, math.MaxUint64} {
		if _, e := New(n); e == nil {
			t.Fatal("invalid capacity")
		}
	}
}
