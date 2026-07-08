package relay

import (
	"encoding/hex"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"sort"
	"time"
)

type reports struct {
	metadata    protocol.Metadata
	metadataSet bool
	sequence    uint64
	channels    uint32
	receivedAt  time.Time
	rateStart   time.Time
	rateCount   uint32
	rx, tx      uint64
}

// SessionView contains only approved operational fields detached from routing
// records. It has no route identity, auth material, addresses or user content.
type SessionView struct {
	DisplayID, Version, OS, Arch, State string
	TargetChannels                      *uint32
	RelayStreams                        int
	StatusStale                         bool
	RXBytes, TXBytes                    uint64
}

// Sessions is the sole management projection input. Counters last for a retained
// route record across reconnect; reclaim/restart starts a fresh display and counters.
func (a *Authority) Sessions() []SessionView {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]SessionView, 0, len(a.routes))
	now := a.clock.Now()
	for _, r := range a.routes {
		v := SessionView{DisplayID: hex.EncodeToString(r.displayID[:]), Version: r.reports.metadata.Version, OS: r.reports.metadata.OSName(), Arch: r.reports.metadata.ArchName(), State: "disconnected", StatusStale: true, RXBytes: r.reports.rx, TXBytes: r.reports.tx}
		if r.online {
			v.State = "active"
			if r.mux != nil {
				v.RelayStreams = r.mux.StreamCount()
			}
			if r.reports.sequence != 0 && now.Sub(r.reports.receivedAt) < protocol.StatusFreshness {
				channels := r.reports.channels
				v.TargetChannels = &channels
				v.StatusStale = false
			}
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DisplayID < out[j].DisplayID })
	return out
}
func (o *Ownership) receiveReport(f protocol.Frame) error {
	a := o.authority
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.routes[o.route]
	if r == nil || !r.online || r.generation != o.generation {
		return ErrAuthorization
	}
	switch f.Type {
	case protocol.METADATA:
		metadata, e := protocol.ParseMetadata(f.Payload)
		if e != nil || r.reports.metadataSet {
			return protocol.ErrProtocol
		}
		r.reports.metadata = metadata
		r.reports.metadataSet = true
	case protocol.STATUS:
		status, e := protocol.ParseStatus(f.Payload)
		if e != nil || !r.reports.metadataSet || status.Channels > a.maxChannels {
			return protocol.ErrProtocol
		}
		now := a.clock.Now()
		// Two reports per two seconds allow bounded timer jitter. Stale sequences
		// consume the same budget, so replay cannot become unbounded parser work.
		if r.reports.rateCount == 0 || now.Sub(r.reports.rateStart) >= protocol.StatusInterval {
			r.reports.rateStart = now
			r.reports.rateCount = 0
		}
		r.reports.rateCount++
		if r.reports.rateCount > 2 {
			return protocol.ErrResource
		}
		if status.Sequence <= r.reports.sequence {
			return nil
		}
		r.reports.sequence = status.Sequence
		r.reports.channels = status.Channels
		r.reports.receivedAt = now
	default:
		return protocol.ErrProtocol
	}
	return nil
}
func (o *Ownership) observeData(received bool, n uint64) error {
	a := o.authority
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.routes[o.route]
	if r == nil || !r.online || r.generation != o.generation {
		return ErrAuthorization
	}
	// target-relative: target uploads are TX, target downloads are RX.
	counter := &r.reports.rx
	if received {
		counter = &r.reports.tx
	}
	if n > ^uint64(0)-*counter {
		*counter = ^uint64(0)
		return nil
	}
	*counter += n
	return nil
}
func (a *Authority) configureReports(clock lifecycle.Clock, max uint32) {
	a.clock = clock
	a.maxChannels = max
}
