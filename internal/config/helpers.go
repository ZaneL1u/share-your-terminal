package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base32"
	"encoding/base64"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

const (
	// MaxHelpers bounds the registered helper public keys kept in configuration.
	MaxHelpers = 256
	// MaxHelperNameBytes bounds a helper display name in UTF-8 bytes.
	MaxHelperNameBytes = 128
	// MaxKeyChanges is the number of retained helper key change records.
	// Appending beyond it drops the oldest record.
	MaxKeyChanges = 50
	// MinHelperRSABits is the smallest accepted RSA helper modulus.
	MinHelperRSABits = 3072
	maxHelperRSABits = 16384
	maxPublicKeyText = 16384
	minTOTPBytes     = 20
	maxTOTPBytes     = 64
)

// Helper key change actions. A record never contains a session, an address or content.
const (
	KeyChangeAdd     = "add"
	KeyChangeDisable = "disable"
	KeyChangeEnable  = "enable"
	KeyChangeDelete  = "delete"
)

// Helper is a registered assisting person's long-term SSH public key.
// The platform stores public keys only; it never generates or holds the private key.
// PublicKey is canonical authorized_keys text ("type base64") without options or comment.
type Helper struct {
	Name      string    `toml:"name"`
	PublicKey string    `toml:"public_key"`
	Enabled   bool      `toml:"enabled"`
	AddedAt   time.Time `toml:"added_at"`
}

// Fingerprint returns the stable OpenSSH SHA256 fingerprint, or "" for an invalid key.
func (h Helper) Fingerprint() string {
	k, e := ParseHelperKey(h.PublicKey)
	if e != nil {
		return ""
	}
	return k.Fingerprint
}

// KeyChange is one bounded helper key change record: time, action and fingerprint only.
type KeyChange struct {
	Time        time.Time `toml:"time"`
	Action      string    `toml:"action"`
	Fingerprint string    `toml:"fingerprint"`
}

// Registration holds target registration policy.
type Registration struct {
	// RequireInvitation defaults to false: helper keys remain the only way in,
	// and registration keeps its rate and concurrency limits.
	RequireInvitation bool `toml:"require_invitation"`
}

// Target holds what a target may be shown about the platform.
type Target struct {
	// ShowHelpers defaults to false. When enabled targets see names and fingerprints only.
	ShowHelpers bool `toml:"show_helpers"`
}

// Infrastructure holds platform infrastructure identities. They are distinct
// from target and helper session keys and must never be logged or exposed.
type Infrastructure struct {
	// HostCAPrivateKey is the canonical base64 64-byte Ed25519 key that signs
	// target host certificates. Empty only for configurations created before it existed.
	HostCAPrivateKey string `toml:"host_ca_private_key"`
}

// HostCA returns a detached copy of the host certificate signing key.
func (i Infrastructure) HostCA() (ed25519.PrivateKey, error) {
	return decodeEd25519(i.HostCAPrivateKey)
}

// HelperKey is a validated helper public key in canonical form.
type HelperKey struct {
	// Canonical is "type base64" without options or comment.
	Canonical string
	// Fingerprint is the OpenSSH SHA256 fingerprint of the key blob.
	Fingerprint string
}

// ParseHelperKey accepts one authorized_keys line with an optional comment and
// no options. Only ssh-ed25519 and ssh-rsa with at least 3072 bits are accepted;
// certificates, security keys, ECDSA and DSA are rejected.
func ParseHelperKey(text string) (HelperKey, error) {
	text = strings.Trim(text, " \t\r\n")
	if text == "" || len(text) > maxPublicKeyText || strings.ContainsAny(text, "\r\n\x00") {
		return HelperKey{}, invalid()
	}
	key, _, options, rest, e := ssh.ParseAuthorizedKey([]byte(text))
	if e != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return HelperKey{}, invalid()
	}
	switch key.Type() {
	case ssh.KeyAlgoED25519:
	case ssh.KeyAlgoRSA:
		c, ok := key.(ssh.CryptoPublicKey)
		if !ok {
			return HelperKey{}, invalid()
		}
		r, ok := c.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || r.N.BitLen() < MinHelperRSABits || r.N.BitLen() > maxHelperRSABits {
			return HelperKey{}, invalid()
		}
	default:
		return HelperKey{}, invalid()
	}
	return HelperKey{Canonical: strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n"), Fingerprint: ssh.FingerprintSHA256(key)}, nil
}

// AppendKeyChange returns a new bounded record list. The time is stored in UTC
// at whole-second precision and the oldest records are dropped beyond MaxKeyChanges.
func AppendKeyChange(changes []KeyChange, c KeyChange) []KeyChange {
	c.Time = c.Time.UTC().Truncate(time.Second)
	out := append(append(make([]KeyChange, 0, len(changes)+1), changes...), c)
	if len(out) > MaxKeyChanges {
		out = append([]KeyChange{}, out[len(out)-MaxKeyChanges:]...)
	}
	return out
}

// NewHostCAPrivateKey generates a canonical base64 Ed25519 host CA signing key.
func NewHostCAPrivateKey(random io.Reader) (string, error) {
	_, k, e := ed25519.GenerateKey(random)
	if e != nil {
		return "", invalid()
	}
	defer clear(k)
	return base64.StdEncoding.EncodeToString(k), nil
}

func decodeEd25519(s string) (ed25519.PrivateKey, error) {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != ed25519.PrivateKeySize || base64.StdEncoding.EncodeToString(b) != s {
		return nil, invalid()
	}
	k := ed25519.NewKeyFromSeed(b[:ed25519.SeedSize])
	if !bytes.Equal(k, b) {
		clear(k)
		return nil, invalid()
	}
	return k, nil
}

// validateHelpers checks helper keys, names, timestamps and duplicates.
func validateHelpers(helpers []Helper) error {
	if len(helpers) > MaxHelpers {
		return invalid()
	}
	seen := make(map[string]bool, len(helpers))
	for _, h := range helpers {
		if !helperName(h.Name) || !recordTime(h.AddedAt) {
			return invalid()
		}
		k, e := ParseHelperKey(h.PublicKey)
		if e != nil || k.Canonical != h.PublicKey || seen[k.Fingerprint] {
			return invalid()
		}
		seen[k.Fingerprint] = true
	}
	return nil
}

func validateKeyChanges(changes []KeyChange) error {
	if len(changes) > MaxKeyChanges {
		return invalid()
	}
	for _, c := range changes {
		if !recordTime(c.Time) || !oneOf(c.Action, KeyChangeAdd, KeyChangeDisable, KeyChangeEnable, KeyChangeDelete) || !fingerprint(c.Fingerprint) {
			return invalid()
		}
	}
	return nil
}

// validTOTPSecret accepts canonical unpadded RFC 4648 base32 of 160 to 512 bits.
func validTOTPSecret(s string) bool {
	if s == "" {
		return true
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	b, e := enc.DecodeString(s)
	defer clear(b)
	return e == nil && len(b) >= minTOTPBytes && len(b) <= maxTOTPBytes && enc.EncodeToString(b) == s
}

// ValidHelperName reports whether name is an acceptable helper display name:
// 1..MaxHelperNameBytes UTF-8 bytes, no surrounding space, no control or
// format characters.
func ValidHelperName(name string) bool { return helperName(name) }

// helperName is shown on target terminals, so it must not carry terminal or
// bidirectional control sequences.
func helperName(s string) bool {
	if s == "" || len(s) > MaxHelperNameBytes || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func recordTime(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Nanosecond() == 0 && t.Year() >= 1970 && t.Year() <= 9999
}

func fingerprint(s string) bool {
	raw, ok := strings.CutPrefix(s, "SHA256:")
	if !ok {
		return false
	}
	b, e := base64.RawStdEncoding.Strict().DecodeString(raw)
	return e == nil && len(b) == 32 && base64.RawStdEncoding.EncodeToString(b) == raw
}

// normalizeTimes converts decoded offset datetimes to UTC. TOML local dates and
// local datetimes have no zone and are rejected rather than guessed.
func normalizeTimes(d *Document) error {
	for i := range d.Helpers {
		if d.Helpers[i].AddedAt.Location() == time.Local {
			return invalid()
		}
		d.Helpers[i].AddedAt = d.Helpers[i].AddedAt.UTC()
	}
	for i := range d.KeyChanges {
		if d.KeyChanges[i].Time.Location() == time.Local {
			return invalid()
		}
		d.KeyChanges[i].Time = d.KeyChanges[i].Time.UTC()
	}
	return nil
}
