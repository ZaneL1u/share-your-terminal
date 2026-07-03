// Package metrics observes only successfully transferred encrypted inner SSH bytes.
package metrics

import "time"

// Period is the fixed local sampling cadence, unrelated to session lifetime.
const Period = 2 * time.Second

// Snapshot is a detached, content-free observation of one process's totals.
// Observed is supplied by the owning monotonic clock, never a remote timestamp.
type Snapshot struct {
	Generation         uint64
	Received, Sent     uint64
	Channels           uint32
	Connected, Invalid bool
	Observed           time.Time
	RelayPostWrite     Latency
}

// Latency represents only a measured completed probe, never unknown-as-zero.
type Latency struct {
	Valid    bool
	Duration time.Duration
}

// Rate is unknown unless Valid. No supported end-to-end SSH RTT probe exists.
type Rate struct {
	Received, Sent float64
	Valid          bool
	Observed       time.Time
}
