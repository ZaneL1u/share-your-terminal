package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
)

// HelperKeys wire bounds. Every valid configuration (at most config.MaxHelpers
// keys with names of at most config.MaxHelperNameBytes) fits one frame.
const (
	helperKeysHeader = 1 + 8 + 2
	helperKeysNames  = 1 // flags bit 0: every entry carries a display name
	// MaxHelperKeysPayload is the largest valid HELPERKEYS payload.
	MaxHelperKeysPayload = helperKeysHeader + config.MaxHelpers*(sha256.Size+1+config.MaxHelperNameBytes)
)

// HelperKey identifies one enabled helper public key by the SHA-256 digest of
// its SSH wire encoding (the digest OpenSSH prints as "SHA256:..."). Matching a
// presented key's digest is equivalent to matching the key itself. Name is set
// only when the platform's show-helpers switch is on; it never carries a session
// ID, address or private material.
type HelperKey struct {
	Fingerprint [32]byte
	Name        string
}

// HelperKeys is the complete enabled helper list pushed from the relay to an
// online target over the authenticated WSS control channel. Revision increases
// with every pushed list on one transport.
type HelperKeys struct {
	Revision uint64
	Keys     []HelperKey
}

// HelperKeyDigest returns the fingerprint digest of an SSH wire public key.
func HelperKeyDigest(wire []byte) [32]byte { return sha256.Sum256(wire) }

// ParseHelperFingerprint accepts only canonical OpenSSH "SHA256:<unpadded base64>".
func ParseHelperFingerprint(s string) ([32]byte, error) {
	var d [32]byte
	raw, ok := strings.CutPrefix(s, "SHA256:")
	if !ok {
		return d, ErrProtocol
	}
	b, e := base64.RawStdEncoding.Strict().DecodeString(raw)
	if e != nil || len(b) != len(d) || base64.RawStdEncoding.EncodeToString(b) != raw {
		return d, ErrProtocol
	}
	copy(d[:], b)
	return d, nil
}

// FingerprintString formats the digest the way OpenSSH and the admin page do.
func (k HelperKey) FingerprintString() string {
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(k.Fingerprint[:])
}

// helperDisplayName rejects names that could inject terminal or bidirectional
// control sequences into the target's screen.
func helperDisplayName(s string) bool {
	if s == "" || len(s) > config.MaxHelperNameBytes || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func (h HelperKeys) named() bool { return len(h.Keys) > 0 && h.Keys[0].Name != "" }

func (h HelperKeys) valid() bool {
	if h.Revision == 0 || len(h.Keys) > config.MaxHelpers {
		return false
	}
	named := h.named()
	seen := make(map[[32]byte]struct{}, len(h.Keys))
	for _, k := range h.Keys {
		if k.Fingerprint == [32]byte{} || named != (k.Name != "") || named && !helperDisplayName(k.Name) {
			return false
		}
		if _, dup := seen[k.Fingerprint]; dup {
			return false
		}
		seen[k.Fingerprint] = struct{}{}
	}
	return true
}

// EncodeHelperKeys produces the HELPERKEYS payload: flags u8, revision u64,
// count u16, then per key a 32-byte digest and, when flag bit 0 is set, a name
// length u8 and the name. Names are all present or all absent.
func EncodeHelperKeys(h HelperKeys) ([]byte, error) {
	if !h.valid() {
		return nil, ErrProtocol
	}
	var flags byte
	if h.named() {
		flags = helperKeysNames
	}
	b := make([]byte, 0, helperKeysHeader+len(h.Keys)*(sha256.Size+1))
	b = append(b, flags)
	b = binary.BigEndian.AppendUint64(b, h.Revision)
	b = binary.BigEndian.AppendUint16(b, uint16(len(h.Keys)))
	for _, k := range h.Keys {
		b = append(b, k.Fingerprint[:]...)
		if flags == helperKeysNames {
			b = append(b, byte(len(k.Name)))
			b = append(b, k.Name...)
		}
	}
	return b, nil
}

// ParseHelperKeys is strict: reserved flag bits, a zero revision, too many or
// duplicate keys, zero digests, invalid names, a names flag on an empty list,
// truncation and trailing bytes are all refused.
func ParseHelperKeys(b []byte) (HelperKeys, error) {
	if len(b) < helperKeysHeader || len(b) > MaxHelperKeysPayload {
		return HelperKeys{}, ErrProtocol
	}
	flags := b[0]
	h := HelperKeys{Revision: binary.BigEndian.Uint64(b[1:9])}
	count := int(binary.BigEndian.Uint16(b[9:11]))
	named := flags == helperKeysNames
	if flags&^helperKeysNames != 0 || count > config.MaxHelpers || named && count == 0 {
		return HelperKeys{}, ErrProtocol
	}
	rest := b[helperKeysHeader:]
	h.Keys = make([]HelperKey, 0, count)
	for range count {
		if len(rest) < sha256.Size {
			return HelperKeys{}, ErrProtocol
		}
		var k HelperKey
		copy(k.Fingerprint[:], rest)
		rest = rest[sha256.Size:]
		if named {
			if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
				return HelperKeys{}, ErrProtocol
			}
			n := int(rest[0])
			if n == 0 {
				return HelperKeys{}, ErrProtocol
			}
			k.Name = string(rest[1 : 1+n])
			rest = rest[1+n:]
		}
		h.Keys = append(h.Keys, k)
	}
	if len(rest) != 0 || !h.valid() {
		return HelperKeys{}, ErrProtocol
	}
	return h, nil
}
