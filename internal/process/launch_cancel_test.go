package process

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"runtime"
	"testing"
	"time"
)

// This controlled instrumentation holds the real native launch publication
// boundary. It is not a production sink: production TryPublish must not block.
type launchBarrier struct{ entered, release chan struct{} }

func (b *launchBarrier) TryPublish(e activity.Event) bool {
	if e.Kind == activity.Started {
		close(b.entered)
		<-b.release
	}
	return true
}
func TestStopJoinsInFlightNativeCreation(t *testing.T) {
	b := &launchBarrier{entered: make(chan struct{}), release: make(chan struct{})}
	o := testOptions(t, b)
	runner, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	command := "sleep 600"
	if runtime.GOOS == "windows" {
		command = "Start-Sleep -Seconds 600"
	}
	type launchResult struct {
		handle *Handle
		err    error
	}
	created := make(chan launchResult, 1)
	go func() {
		h, e := runner.Start(context.Background(), Request{Command: command})
		created <- launchResult{h, e}
	}()
	select {
	case <-b.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("native launch barrier not reached")
	}
	stopped := make(chan struct{})
	go func() { o.Admission.Stop(); close(stopped) }()
	// Revocation synchronizes with the real Stop boundary without sleeping.
	deadline := time.Now().Add(time.Second)
	for o.Admission.Check() == nil {
		if time.Now().After(deadline) {
			close(b.release)
			t.Fatal("admission not revoked")
		}
		runtime.Gosched()
	}
	close(b.release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop failed to join in-flight creation")
	}
	r := <-created
	if r.err != nil || r.handle == nil {
		t.Fatal("creation escaped registered owner", r.err)
	}
	result := r.handle.Close()
	if !result.Cancelled || result.Err != nil {
		t.Fatal("in-flight native process not joined", result)
	}
	select {
	case <-r.handle.done:
	default:
		t.Fatal("original child and workers still owned")
	}
}
