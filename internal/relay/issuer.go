package relay

import (
	"context"
	"encoding/base64"
	"strings"
)

// InvitationText encodes a one-time secret for explicit local delivery only.
func InvitationText(token [32]byte) []byte {
	return []byte(base64.RawURLEncoding.EncodeToString(token[:]) + "\n")
}

// ParseInvitation accepts one bounded canonical line from trusted local input.
func ParseInvitation(raw []byte) (token [32]byte, err error) {
	if len(raw) > 128 {
		return token, ErrAuthorization
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != s {
		return token, ErrAuthorization
	}
	copy(token[:], b)
	return
}

// Issuer owns the restricted local IPC listener and joins it on cancellation.
type Issuer struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// Close is idempotent and waits for pending local requests to finish or cancel.
func (i *Issuer) Close() { i.cancel(); <-i.done }
