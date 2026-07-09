package session

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"runtime"
)

// BuildVersion may be set at link time; the authenticated wire value is validated
// before use. It is a product build label, never a source path or free-form string.
var BuildVersion = "dev"

func localMetadata() ([]byte, error) {
	m := protocol.Metadata{Version: BuildVersion}
	switch runtime.GOOS {
	case "darwin":
		m.OS = 1
	case "windows":
		m.OS = 2
	case "linux":
		m.OS = 3
	}
	switch runtime.GOARCH {
	case "amd64":
		m.Arch = 1
	case "arm64":
		m.Arch = 2
	}
	return protocol.EncodeMetadata(m)
}

// ReportChannels is the bounded P06 execution-census seam. Authentication count
// and relay transport count must never be used as a channel census. P02 defaults
// to zero because its inner server admits no execution channels.
func (i *Identity) ReportChannels(channels uint32) error {
	if channels > protocol.MaxTargetChannels {
		return protocol.ErrProtocol
	}
	if e := i.Check(); e != nil {
		return e
	}
	i.mu.Lock()
	i.reportedChannels = channels
	i.mu.Unlock()
	return nil
}
func (i *Identity) sendStatus(ctx context.Context, m *protocol.Mux, clock lifecycle.Clock) {
	var seq uint64
	for {
		seq++
		if seq == 0 {
			return
		}
		i.mu.Lock()
		channels := i.reportedChannels
		i.mu.Unlock()
		b, e := protocol.EncodeStatus(protocol.TargetStatus{Sequence: seq, Channels: channels})
		if e != nil || m.SendReport(protocol.Frame{Type: protocol.STATUS, Payload: b}) != nil {
			return
		}
		timer := clock.NewTimer(protocol.StatusInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-m.Done():
			timer.Stop()
			return
		case <-timer.C():
			timer.Stop()
		}
	}
}
