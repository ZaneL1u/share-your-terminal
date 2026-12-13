package tui

import (
	"fmt"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/metrics"
)

// MetricsSource supplies target-owned detached observations, never management API
// data or whole-machine statistics. Status labels must be locally authored.
type MetricsSource interface{ MetricsSnapshot() metrics.Snapshot }

// metricsView is the latest local observation the view renders. The view
// chooses every label itself; nothing remote selects wording.
type metricsView struct {
	present bool
	snap    metrics.Snapshot
	rate    metrics.Rate
	samples []metrics.Rate
}

// SetMetrics installs the latest snapshot, the rate to show (already marked
// unknown by the caller when stale) and the bounded sample window.
func (m *Model) SetMetrics(s metrics.Snapshot, r metrics.Rate, samples []metrics.Rate) {
	m.metrics = metricsView{present: true, snap: s, rate: r, samples: samples}
}

// connState is what the title badge says about this share.
type connState uint8

const (
	stateNone connState = iota
	stateConnecting
	statePreparing
	stateWaiting
	stateHelper
	stateInvalid
)

func (m *Model) state() connState {
	v := m.metrics
	switch {
	case !v.present:
		return stateNone
	case v.snap.Invalid:
		return stateInvalid
	case !v.snap.Connected:
		return stateConnecting
	case v.snap.Channels > 0:
		return stateHelper
	// Registration can finish before the local SSH command is available.
	case m.ShowShare && m.Share.Command == "":
		return statePreparing
	default:
		return stateWaiting
	}
}

// humanBytes formats a byte count with binary units and at most one decimal.
func humanBytes(v float64) string {
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	switch {
	case i == 0:
		return fmt.Sprintf("%.0f B", v)
	case v < 10:
		return fmt.Sprintf("%.1f %s", v, units[i])
	default:
		return fmt.Sprintf("%.0f %s", v, units[i])
	}
}

// rateText is a measured rate or the missing marker; unknown is never zero.
func rateText(r metrics.Rate, sent bool) string {
	if !r.Valid {
		return "—"
	}
	if sent {
		return humanBytes(r.Sent) + "/s"
	}
	return humanBytes(r.Received) + "/s"
}

// relayText is the measured post-write relay latency or the missing marker.
func relayText(s metrics.Snapshot) string {
	if s.Connected && s.RelayPostWrite.Valid {
		return fmt.Sprintf("%.0f ms", float64(s.RelayPostWrite.Duration)/1e6)
	}
	return "—"
}

// sparkline renders at most width of the retained window for one direction.
// Unknown points stay visibly missing; scaling excludes them.
func sparkline(samples []metrics.Rate, width int, sent bool) string {
	if width <= 0 {
		return ""
	}
	if len(samples) > width {
		samples = samples[len(samples)-width:]
	}
	value := func(s metrics.Rate) float64 {
		if sent {
			return s.Sent
		}
		return s.Received
	}
	peak := float64(0)
	for _, s := range samples {
		if s.Valid {
			peak = max(peak, value(s))
		}
	}
	bars := []rune("▁▂▃▄▅▆▇█")
	var b strings.Builder
	for _, s := range samples {
		if !s.Valid {
			b.WriteRune('·')
			continue
		}
		i := 0
		if peak > 0 {
			i = min(7, int(value(s)/peak*7))
		}
		b.WriteRune(bars[i])
	}
	return b.String()
}
