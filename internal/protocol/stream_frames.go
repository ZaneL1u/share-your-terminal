package protocol

import "encoding/binary"

// Fixed v1 wire bounds are independent of operational timeouts.
const (
	// Conservative payload reservations for pinned x/crypto/ssh queues.
	SSHTransportReserve = 32 << 20
	SSHChannelReserve   = 12 << 20
	MinimumRelayBuffer  = 46 << 20
	MinimumTargetBuffer = 34 << 20
	Credit              = 256 << 10
	MaxStreams          = 512
	MaxPendingOpen      = 8
	ControlQueue        = 32
)

// StreamPayloadValid checks typed lengths and values before stateful admission.
func StreamPayloadValid(f Frame) bool {
	switch f.Type {
	case OPEN:
		return len(f.Payload) == 8 && binary.BigEndian.Uint64(f.Payload) != 0
	case OPENOK, FIN:
		return len(f.Payload) == 0
	case WINDOW:
		return len(f.Payload) == 4 && binary.BigEndian.Uint32(f.Payload) > 0
	case RESET:
		return len(f.Payload) == 2 && binary.BigEndian.Uint16(f.Payload) >= 1 && binary.BigEndian.Uint16(f.Payload) <= 4
	case PING, PONG:
		return len(f.Payload) == 8
	}
	return true
}
