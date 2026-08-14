package lifecycle

import (
	"context"
	"testing"
	"time"
)

func TestRecoveryBackoffBoundsAndCancellation(t *testing.T) {
	var b Backoff
	bound := 250 * time.Millisecond
	for range 10000 {
		d := b.Next()
		if d < 0 || d >= bound {
			t.Fatal("jitter bound", d, bound)
		}
		bound *= 2
		if bound > 30*time.Second {
			bound = 30 * time.Second
		}
	}
	b.Reset()
	if d := b.Next(); d < 0 || d >= 250*time.Millisecond {
		t.Fatal("reset")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if Wait(ctx, RealClock{}, 30*time.Second) != context.Canceled {
		t.Fatal("backoff cancellation")
	}
}
