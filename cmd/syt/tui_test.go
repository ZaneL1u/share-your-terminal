package main

import (
	"context"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"io"
	"testing"
)

func TestActivityViewAdapterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := runActivityView(ctx, activity.NewStore(), cancel); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}

func TestHostViewCancellationKeepsCleanupFailures(t *testing.T) {
	if !cancellationOnly(context.Canceled) || !cancellationOnly(errors.Join(context.Canceled)) {
		t.Fatal("normal cancellation")
	}
	if cancellationOnly(errors.Join(context.Canceled, io.ErrClosedPipe)) {
		t.Fatal("cleanup failure hidden")
	}
}
