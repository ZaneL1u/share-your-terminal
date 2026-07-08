package protocol

import (
	"encoding/binary"
	"time"
)

const (
	// StatusInterval and StatusFreshness concern telemetry, never authorization.
	StatusInterval  = 2 * time.Second
	StatusFreshness = 4 * time.Second
	// MaxTargetChannels bounds the wire value independently of effective admission.
	MaxTargetChannels = 65536
)

// Metadata is authenticated target-reported information, not attestation.
type Metadata struct {
	OS, Arch byte
	Version  string
}

func (m Metadata) Valid() bool {
	if m.OS < 1 || m.OS > 3 || m.Arch < 1 || m.Arch > 2 || len(m.Version) == 0 || len(m.Version) > 32 {
		return false
	}
	for _, c := range []byte(m.Version) {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '+' || c == '-') {
			return false
		}
	}
	return true
}
func EncodeMetadata(m Metadata) ([]byte, error) {
	if !m.Valid() {
		return nil, ErrProtocol
	}
	return append([]byte{m.OS, m.Arch}, m.Version...), nil
}
func ParseMetadata(b []byte) (Metadata, error) {
	if len(b) < 3 || len(b) > 34 {
		return Metadata{}, ErrProtocol
	}
	m := Metadata{b[0], b[1], string(b[2:])}
	if !m.Valid() {
		return Metadata{}, ErrProtocol
	}
	return m, nil
}
func (m Metadata) OSName() string {
	switch m.OS {
	case 1:
		return "darwin"
	case 2:
		return "windows"
	case 3:
		return "linux"
	}
	return ""
}
func (m Metadata) ArchName() string {
	switch m.Arch {
	case 1:
		return "amd64"
	case 2:
		return "arm64"
	}
	return ""
}

// TargetStatus carries no timestamp or strings. Sequence numbers cannot wrap.
type TargetStatus struct {
	Sequence uint64
	Channels uint32
}

func EncodeStatus(s TargetStatus) ([]byte, error) {
	if s.Sequence == 0 || s.Channels > MaxTargetChannels {
		return nil, ErrProtocol
	}
	b := binary.BigEndian.AppendUint64(nil, s.Sequence)
	return binary.BigEndian.AppendUint32(b, s.Channels), nil
}
func ParseStatus(b []byte) (TargetStatus, error) {
	if len(b) != 12 {
		return TargetStatus{}, ErrProtocol
	}
	s := TargetStatus{binary.BigEndian.Uint64(b), binary.BigEndian.Uint32(b[8:])}
	if s.Sequence == 0 || s.Channels > MaxTargetChannels {
		return TargetStatus{}, ErrProtocol
	}
	return s, nil
}

// SendReport admits only typed target telemetry to the mux's bounded control
// queue. Relay-role senders cannot report, and no concurrent websocket writer is created.
func (m *Mux) SendReport(f Frame) error {
	valid := false
	switch f.Type {
	case METADATA:
		_, e := ParseMetadata(f.Payload)
		valid = e == nil
	case STATUS:
		_, e := ParseStatus(f.Payload)
		valid = e == nil
	}
	if !valid || f.Stream != 0 || m.opt.Initiator {
		return ErrProtocol
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrUnknown
	}
	ok := m.queue(Frame{Type: f.Type, Payload: append([]byte(nil), f.Payload...)})
	m.mu.Unlock()
	if !ok {
		m.shutdown(ErrResource)
		return ErrResource
	}
	return nil
}
