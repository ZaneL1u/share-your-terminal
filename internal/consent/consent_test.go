package consent_test

import (
	"context"
	"io"
	"sync"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
)

func TestDecisionsAndCancellation(t *testing.T) {
	for _, decision := range []consent.Decision{consent.No, consent.Yes, consent.Decision(255)} {
		g, err := consent.Request(context.Background(), false, func(context.Context) (consent.Decision, error) { return decision, nil })
		if (err == nil) != (decision == consent.Yes) {
			t.Fatal("decision boundary")
		}
		g.Revoke()
	}
	if _, err := consent.Request(context.Background(), false, func(context.Context) (consent.Decision, error) { return consent.Yes, io.EOF }); err == nil {
		t.Fatal("EOF admitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error)
	go func() {
		_, err := consent.Request(ctx, false, func(context.Context) (consent.Decision, error) { close(entered); <-release; return consent.Yes, nil })
		done <- err
	}()
	<-entered
	cancel()
	close(release)
	if <-done == nil {
		t.Fatal("late callback restored cancellation")
	}
}
func TestRevocationCopies(t *testing.T) {
	g, err := consent.Request(context.Background(), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	copy := g
	ctx, err := copy.Context()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { g.Revoke() })
	}
	wg.Wait()
	if copy.Check() == nil || ctx.Err() == nil {
		t.Fatal("copy survived revoke")
	}
	var zero consent.Grant
	zero.Revoke()
	if zero.Check() == nil {
		t.Fatal("zero grant accepted")
	}
}
