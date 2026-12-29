package protocol

import (
	"io"
	"strings"
)

// Session IDs are the routable name a helper types after `ssh -J`. They are
// routing identity: only the target displays them, and they never enter admin
// DTOs, pages, diagnostics or logs. A session ID grants no authority by itself.
const (
	// HelperNameHeader advertises support for a second, equivalent host
	// certificate principal. Older targets require a single principal.
	HelperNameHeader = "Share-Your-Terminal-Helper-Name"
	// HelperNamePrefix identifies the public OpenSSH destination.
	HelperNamePrefix = "share-your-terminal-"
	// SessionIDPrefix stays fixed in v1 frames, signed tickets and old commands.
	SessionIDPrefix = "syt-"
	// SessionIDSymbols is the number of random base32 symbols (5 bits each, 50 bits).
	SessionIDSymbols = 10
	// SessionIDLength is the exact canonical length of a session ID.
	SessionIDLength = len(SessionIDPrefix) + SessionIDSymbols
	// SessionIDAlphabet is lowercase base32 without the ambiguous i, l, o and u.
	SessionIDAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"
)

// NewSessionID draws a canonical session ID from r. Each symbol uses the low
// five bits of one byte; 32 divides 256, so every symbol is uniform. Process
// uniqueness is the caller's responsibility (the relay authority checks it).
func NewSessionID(r io.Reader) (string, error) {
	var raw [SessionIDSymbols]byte
	if _, e := io.ReadFull(r, raw[:]); e != nil {
		return "", ErrProtocol
	}
	b := make([]byte, 0, SessionIDLength)
	b = append(b, SessionIDPrefix...)
	for _, v := range raw {
		b = append(b, SessionIDAlphabet[v&31])
	}
	clear(raw[:])
	return string(b), nil
}

// NormalizeSessionID maps ASCII uppercase to lowercase and returns the
// canonical session ID. Anything else outside the exact format is refused:
// surrounding space, non-ASCII (including Unicode case folds such as the Kelvin
// sign), the excluded letters i, l, o and u, or a wrong prefix or length.
func NormalizeSessionID(s string) (string, bool) {
	if len(s) != SessionIDLength {
		return "", false
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	if string(b[:len(SessionIDPrefix)]) != SessionIDPrefix {
		return "", false
	}
	for _, c := range b[len(SessionIDPrefix):] {
		if !sessionSymbol(c) {
			return "", false
		}
	}
	return string(b), true
}

// ValidSessionID accepts only the canonical lowercase form used on the wire.
func ValidSessionID(s string) bool {
	n, ok := NormalizeSessionID(s)
	return ok && n == s
}

func sessionSymbol(c byte) bool {
	switch {
	case c >= '0' && c <= '9':
		return true
	case c >= 'a' && c <= 'z':
		return c != 'i' && c != 'l' && c != 'o' && c != 'u'
	}
	return false
}

// HelperName returns the full OpenSSH name for a canonical v1 session ID.
func HelperName(id string) string {
	if !ValidSessionID(id) {
		return ""
	}
	return HelperNamePrefix + id[len(SessionIDPrefix):]
}

// ResolveHelperName accepts either OpenSSH spelling. Only the short canonical
// ID may be used in tickets and frames. Do not apply Unicode case folding.
func ResolveHelperName(name string) (string, bool) {
	if len(name) == len(HelperNamePrefix)+SessionIDSymbols {
		for i := range name {
			if name[i] >= 128 {
				return "", false
			}
		}
		suffix, ok := strings.CutPrefix(strings.ToLower(name), HelperNamePrefix)
		if !ok {
			return "", false
		}
		name = SessionIDPrefix + suffix
	}
	return NormalizeSessionID(name)
}
