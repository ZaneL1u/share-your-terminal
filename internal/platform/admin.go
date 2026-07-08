// Package platform copies approved operational metadata for management consumers.
// HTTP authorization and embedded UI delivery belong to admin.
package platform

import "github.com/ZaneL1u/share-your-terminal/internal/relay"

// AdminSessionDTO is an explicit whitelist, never an embedded routing record.
// OS/version/channels are authenticated target-reported, not attested facts.
type AdminSessionDTO struct {
	DisplayID      string  `json:"display_id"`
	Version        string  `json:"version"`
	OS             string  `json:"os"`
	Arch           string  `json:"arch"`
	State          string  `json:"state"`
	TargetChannels *uint32 `json:"target_channels"`
	RelayStreams   int     `json:"relay_streams"`
	StatusStale    bool    `json:"status_stale"`
	RXBytes        uint64  `json:"rx_bytes,string"`
	TXBytes        uint64  `json:"tx_bytes,string"`
}

// Sessions copies the approved view; no raw record serialization path exists.
func Sessions(a *relay.Authority) []AdminSessionDTO {
	views := a.Sessions()
	out := make([]AdminSessionDTO, 0, len(views))
	for _, v := range views {
		out = append(out, AdminSessionDTO{v.DisplayID, v.Version, v.OS, v.Arch, v.State, v.TargetChannels, v.RelayStreams, v.StatusStale, v.RXBytes, v.TXBytes})
	}
	return out
}
