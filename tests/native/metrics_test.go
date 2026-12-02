package native_test

import (
	"github.com/ZaneL1u/share-your-terminal/internal/metrics"
	"net"
	"testing"
	"time"
)

func TestP06MetricsBoundary(t *testing.T) {
	var counter metrics.Counter
	now := time.Now()
	epoch := counter.Begin(1, now)
	epoch.Activate()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	conn := &metrics.Conn{Conn: a, Epoch: epoch}
	done := make(chan error, 1)
	go func() { _, e := b.Write([]byte("known-native-bytes")); done <- e }()
	buffer := make([]byte, 64)
	n, e := conn.Read(buffer)
	if e != nil || n != 18 {
		t.Fatal(n, e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	snap := counter.Snapshot(now)
	if snap.Received != 18 || snap.Sent != 0 {
		t.Fatal("native counted boundary")
	}
	release, ok := epoch.AdmitChannel(1, nil)
	if !ok {
		t.Fatal("native census")
	}
	release()
	release()
	sampler := metrics.NewSampler(2)
	sampler.Sample(now, snap)
	snap.Observed = now.Add(7 * time.Second)
	snap.Received += 70
	if r := sampler.Sample(snap.Observed, snap); !r.Valid || r.Received != 10 {
		t.Fatal("actual monotonic elapsed")
	}
	epoch.Retire(now)
	next := counter.Begin(2, now)
	next.Activate()
	release()
	if counter.Snapshot(now).Channels != 0 {
		t.Fatal("stale census")
	}
	if sampler.Sample(now, counter.Snapshot(now)).Valid {
		t.Fatal("generation rate valid")
	}
}
