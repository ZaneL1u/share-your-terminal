package lifecycle_test

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"sync"
	"testing"
	"time"
)

func TestNetworkDeadlineJoinsTimers(t *testing.T) {
	for _, expired := range []bool{false, true} {
		clock := clocktest.New()
		ctx, cancel := lifecycle.WithTimeout(context.Background(), clock, 15*time.Second)
		if expired {
			clock.Advance(15 * time.Second)
			<-ctx.Done()
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(cancel)
		}
		wg.Wait()
		if ds, _ := clock.Snapshot(); len(ds) != 0 {
			t.Fatal("timer retained")
		}
	}
}
func TestCancellationCallbackStopAndJoin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := lifecycle.OnCancel(ctx, func() { t.Error("stopped callback ran") })
	stop()
	stop()
	ctx2, cancel2 := context.WithCancel(context.Background())
	entered := make(chan struct{})
	release := make(chan struct{})
	stop2 := lifecycle.OnCancel(ctx2, func() { close(entered); <-release })
	cancel2()
	<-entered
	joined := make(chan struct{})
	go func() { stop2(); close(joined) }()
	select {
	case <-joined:
		t.Fatal("callback not joined")
	default:
	}
	close(release)
	<-joined
	stop2()
}
