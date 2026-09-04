package session

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"sync"
	"testing"
	"time"
)

func TestP02TargetConsentGenerationsAndStop(t *testing.T) {
	clock := clocktest.New()
	target, e := NewTarget(context.Background(), config.Defaults(), nil, clock)
	if e != nil {
		t.Fatal(e)
	}
	if s, _ := target.Snapshot(); s.State != Created {
		t.Fatal(s)
	}
	calls := 0
	if e = target.Authorize(false, func(ctx context.Context) (consent.Decision, error) { calls++; return consent.Yes, nil }); e != nil {
		t.Fatal(e)
	}
	id, _ := target.Identity()
	tuple, _ := id.Tuple()
	target.mu.Lock()
	target.status.Generation = 1
	target.status.State = Waiting
	target.mu.Unlock()
	release, e := target.admitConnection(context.Background(), 1)
	if e != nil {
		t.Fatal(e)
	}
	release2, e := target.admitConnection(context.Background(), 1)
	if e != nil {
		t.Fatal(e)
	}
	if s, _ := target.Snapshot(); s.State != Connected || s.AuthenticatedConnections != 2 {
		t.Fatal(s)
	}
	release()
	release()
	if s, _ := target.Snapshot(); s.AuthenticatedConnections != 1 {
		t.Fatal("duplicate release", s)
	}
	// Simulated months of authorized active/idle time, not a real soak.
	clock.Advance(365 * 24 * time.Hour)
	if id.Check() != nil || calls != 1 {
		t.Fatal("authorization expired")
	}
	release2()
	if s, _ := target.Snapshot(); s.State != Waiting {
		t.Fatal(s)
	}
	old, _ := target.admitConnection(context.Background(), 1)
	target.mu.Lock()
	target.status.Generation = 2
	target.status.AuthenticatedConnections = 0
	target.status.State = Waiting
	target.mu.Unlock()
	next, e := target.admitConnection(context.Background(), 2)
	if e != nil {
		t.Fatal(e)
	}
	old()
	if s, _ := target.Snapshot(); s.AuthenticatedConnections != 1 {
		t.Fatal("stale release changed new connection")
	}
	if _, e = target.admitConnection(context.Background(), 1); e == nil {
		t.Fatal("stale admission")
	}
	next()
	clock.Advance(365 * 24 * time.Hour)
	if current, _ := id.Tuple(); current != tuple || calls != 1 {
		t.Fatal("rotated identity")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(target.Stop)
	}
	wg.Wait()
	if _, e = target.admitConnection(context.Background(), 2); e == nil {
		t.Fatal("late auth revived target")
	}
	if s, _ := target.Snapshot(); s.State != Stopped || s.AuthenticatedConnections != 0 {
		t.Fatal(s)
	}
	if id.Check() == nil || target.Start([32]byte{}) == nil {
		t.Fatal("stop reversible")
	}
}
func TestP02TargetDeniedAndConsentStop(t *testing.T) {
	target, _ := NewTarget(context.Background(), config.Defaults(), nil, nil)
	if e := target.Authorize(false, func(context.Context) (consent.Decision, error) { return consent.No, nil }); e == nil {
		t.Fatal("denial ignored")
	}
	if s, _ := target.Snapshot(); s.State != Stopped {
		t.Fatal(s)
	}
	if _, e := target.Identity(); e == nil {
		t.Fatal("denial generated identity")
	}
	target.Stop()
	select {
	case <-target.Done():
	default:
		t.Fatal("denied target Done remained open")
	}
	pending, _ := NewTarget(context.Background(), config.Defaults(), nil, nil)
	entered := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- pending.Authorize(false, consent.Prompt(func(ctx context.Context) (consent.Decision, error) {
			close(entered)
			<-ctx.Done()
			return consent.No, ctx.Err()
		}))
	}()
	<-entered
	pending.Stop()
	<-done
	if s, _ := pending.Snapshot(); s.State != Stopped {
		t.Fatal(s)
	}
}

func TestP02TargetStopBeforeStartDone(t *testing.T) {
	target, _ := NewTarget(context.Background(), config.Defaults(), nil, nil)
	target.Stop()
	select {
	case <-target.Done():
	default:
		t.Fatal("pre-start stop did not finish")
	}
	if target.Authorize(true, nil) == nil {
		t.Fatal("pre-start stop revived")
	}
}
