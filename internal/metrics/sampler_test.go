package metrics

import (
	"testing"
	"time"
)

func TestSamplerActualElapsedAndUnknown(t *testing.T) {
	now := time.Now()
	s := NewSampler(2)
	v := Snapshot{Generation: 1, Connected: true, Observed: now}
	if s.Sample(now, v).Valid {
		t.Fatal("initial rate")
	}
	v.Observed = now.Add(7 * time.Second)
	v.Received = 140
	v.Sent = 70
	r := s.Sample(v.Observed, v)
	if !r.Valid || r.Received != 20 || r.Sent != 10 {
		t.Fatal(r)
	}
	if s.Sample(v.Observed, v).Valid {
		t.Fatal("zero elapsed")
	}
	v.Observed = v.Observed.Add(time.Second)
	if s.Sample(v.Observed.Add(4*time.Second+1), v).Valid {
		t.Fatal("stale")
	}
	v.Connected = false
	v.Observed = v.Observed.Add(time.Second)
	if s.Sample(v.Observed, v).Valid {
		t.Fatal("disconnected")
	}
	v.Connected = true
	v.Observed = v.Observed.Add(time.Second)
	if s.Sample(v.Observed, v).Valid {
		t.Fatal("reconnect baseline")
	}
	v.Invalid = true
	v.Observed = v.Observed.Add(time.Second)
	if s.Sample(v.Observed, v).Valid {
		t.Fatal("overflow")
	}
	if len(s.Samples()) != 2 {
		t.Fatal("window")
	}
	copy := s.Samples()
	copy[0].Valid = true
	if s.Samples()[0].Valid {
		t.Fatal("mutable snapshot")
	}
	large := NewSampler(400)
	for range 500 {
		large.Sample(now, v)
	}
	if len(large.Samples()) != 300 {
		t.Fatal("graph bound")
	}
}
