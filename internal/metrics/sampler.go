package metrics

import "time"

// Sampler is single-owner and retains at most 300 samples. A smaller configured
// window is respected. Snapshot reads do not mutate counters or protocol state.
type Sampler struct {
	window   int
	previous Snapshot
	samples  []Rate
}

func NewSampler(window int) *Sampler { return &Sampler{window: max(1, min(300, window))} }
func (s *Sampler) Sample(now time.Time, current Snapshot) Rate {
	r := Rate{Observed: now}
	elapsed := current.Observed.Sub(s.previous.Observed)
	age := now.Sub(current.Observed)
	if current.Connected && s.previous.Connected && current.Generation == s.previous.Generation && !current.Invalid && !s.previous.Invalid && elapsed > 0 && age >= 0 && age <= 2*Period && current.Received >= s.previous.Received && current.Sent >= s.previous.Sent {
		r.Valid = true
		r.Received = float64(current.Received-s.previous.Received) / elapsed.Seconds()
		r.Sent = float64(current.Sent-s.previous.Sent) / elapsed.Seconds()
	}
	s.previous = current
	if len(s.samples) == s.window {
		copy(s.samples, s.samples[1:])
		s.samples[len(s.samples)-1] = r
	} else {
		s.samples = append(s.samples, r)
	}
	return r
}

// Samples returns a detached graph window; callers cannot mutate sampler state.
func (s *Sampler) Samples() []Rate { return append([]Rate(nil), s.samples...) }
