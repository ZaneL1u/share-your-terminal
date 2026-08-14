package lifecycle_test

import (
	"context"
	"sync"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
)

func TestSessionStopAndRevoke(t *testing.T) {
	g, err := consent.Request(context.Background(), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := lifecycle.Admit(context.Background(), g)
	if err != nil {
		t.Fatal(err)
	}
	entered, exited := make(chan struct{}), make(chan struct{})
	if err := s.Go(func(ctx context.Context) { close(entered); <-ctx.Done(); close(exited) }); err != nil {
		t.Fatal(err)
	}
	<-entered
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(s.Stop)
	}
	wg.Wait()
	select {
	case <-exited:
	default:
		t.Fatal("stop did not join")
	}
	if s.Check() == nil || s.Go(func(context.Context) { t.Error("revived") }) == nil || g.Check() == nil {
		t.Fatal("stop reversible")
	}
}
func TestRevocationAdmissionRace(t *testing.T) {
	for range 100 {
		g, err := consent.Request(context.Background(), true, nil)
		if err != nil {
			t.Fatal(err)
		}
		s, err := lifecycle.Admit(context.Background(), g)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(g.Revoke)
		wg.Go(func() { _ = s.Go(func(ctx context.Context) { <-ctx.Done() }) })
		wg.Wait()
		s.Stop()
		if s.Check() == nil || s.Go(func(context.Context) { t.Error("post-revoke work") }) == nil {
			t.Fatal("admitted after revocation")
		}
	}
}
func TestSessionZeroAndParentCancellation(t *testing.T) {
	var zero lifecycle.Session
	if zero.Check() == nil || zero.Go(func(context.Context) {}) == nil {
		t.Fatal("zero session admitted")
	}
	zero.Stop()
	g, err := consent.Request(context.Background(), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Revoke()
	ctx, cancel := context.WithCancel(context.Background())
	s, err := lifecycle.Admit(ctx, g)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if s.Check() == nil {
		t.Fatal("cancelled parent admitted")
	}
	s.Stop()
}
