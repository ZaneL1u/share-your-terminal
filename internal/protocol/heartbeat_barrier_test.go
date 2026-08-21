package protocol

import (
	"context"
	"testing"
	"time"

	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
)

// heartbeatArmClock holds the first failure timer before registration. Only the
// heartbeat worker uses it; a completed writer timeout uses the underlying clock.
type heartbeatArmClock struct {
	*clocktest.Clock
	entered, release chan struct{}
}

func (c *heartbeatArmClock) NewTimer(d time.Duration) lifecycle.Timer {
	if d == 90*time.Second {
		close(c.entered)
		<-c.release
	}
	return c.Clock.NewTimer(d)
}

func TestP02HeartbeatArmsBeforePublishingPing(t *testing.T) {
	base := clocktest.New()
	clock := &heartbeatArmClock{Clock: base, entered: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Mux{ctx: ctx, opt: MuxOptions{Clock: clock, Heartbeat: 20 * time.Second, Failure: 90 * time.Second}, changed: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- m.heartbeat() }()
	released := false
	defer func() {
		if !released {
			close(clock.release)
		}
		cancel()
		<-done
		if ds, _ := base.Snapshot(); len(ds) != 0 {
			t.Error("heartbeat timers retained", ds)
		}
	}()
	limit := time.After(time.Second)
	for {
		ds, ch := base.Snapshot()
		if len(ds) == 1 {
			break
		}
		select {
		case <-ch:
		case <-limit:
			t.Fatal("heartbeat tick absent")
		}
	}
	base.Advance(20 * time.Second)
	select {
	case <-clock.entered:
	case <-time.After(time.Second):
		t.Fatal("heartbeat deadline barrier absent")
	}
	// Writer must acquire this same lock to observe the queue. If arming
	// holds it, PING cannot be published until the timer registration returns.
	published := false
	if m.mu.TryLock() {
		published = len(m.controls) != 0
		m.mu.Unlock()
	}
	if published {
		// Reproduce a writer completing while heartbeat registration is descheduled.
		// Its 90s timer can satisfy the old integration wait, then disappear on join.
		_, finishWrite := lifecycle.WithTimeout(ctx, base, 90*time.Second)
		finishWrite()
		base.Advance(90 * time.Second)
		close(clock.release)
		released = true
		limit = time.After(time.Second)
		for {
			ds, ch := base.Snapshot()
			armed := false
			for _, d := range ds {
				if d == 90*time.Second {
					armed = true
				}
			}
			if armed {
				break
			}
			select {
			case <-ch:
			case <-limit:
				t.Fatal("delayed failure timer absent")
			}
		}
		select {
		case e := <-done:
			done <- e
			t.Fatal("unexpected expiry", e)
		default:
		}
		t.Fatal("PING published before deadline: completed writer's timer permits clock110s while heartbeat now expires200s")
	}
	close(clock.release)
	released = true
	limit = time.After(time.Second)
	for {
		ds, ch := base.Snapshot()
		armed := false
		for _, d := range ds {
			if d == 90*time.Second {
				armed = true
			}
		}
		if armed {
			break
		}
		select {
		case <-ch:
		case <-limit:
			t.Fatal("failure timer absent")
		}
	}
	m.mu.Lock()
	queued := len(m.controls) == 1 && m.controls[0].Type == PING && len(m.ping) == 8
	m.mu.Unlock()
	if !queued {
		t.Fatal("armed probe not published")
	}
	base.Advance(90 * time.Second)
	select {
	case e := <-done:
		done <- e
		if !pe.CanRetry(e, pe.TransientTransport) {
			t.Fatal("heartbeat cause", e)
		}
	case <-time.After(time.Second):
		t.Fatal("heartbeat not expired")
	}
}
