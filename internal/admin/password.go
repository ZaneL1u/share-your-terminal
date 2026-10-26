// Package admin owns the single platform account and local one-time bootstrap.
// These credentials never authorize target sessions. Same-user processes are
// within the local OS trust boundary; delivery loss requires deliberate reset.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// ErrAccount is deliberately independent of secret values and filesystem paths.
var ErrAccount = errors.New("administrator operation refused")

// ErrBusy distinguishes bounded expensive-work rejection from bad credentials.
var ErrBusy = errors.New("administrator capacity exhausted")

// Hasher bounds concurrent expensive work per service. It has no unbounded
// wait queue: excess callers are refused immediately. The zero value is invalid.
type Hasher struct{ gate chan struct{} }

// NewHasher permits at most two simultaneous bounded Argon2id operations.
func NewHasher() *Hasher { return &Hasher{gate: make(chan struct{}, 2)} }

func (h *Hasher) enter(ctx context.Context) (func(), error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if h == nil || h.gate == nil {
		return nil, ErrAccount
	}
	select {
	case h.gate <- struct{}{}:
		return func() { <-h.gate }, nil
	default:
		return nil, ErrBusy
	}
}

type parameters struct {
	memory, time uint32
	parallel     uint8
	salt, digest []byte
}

func decode(encoded string) (parameters, error) {
	var p parameters
	if len(encoded) > 512 {
		return p, ErrAccount
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return p, ErrAccount
	}
	var m, t, n uint64
	if _, e := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &n); e != nil || parts[3] != fmt.Sprintf("m=%d,t=%d,p=%d", m, t, n) || m < 8192 || m > 262144 || t < 1 || t > 10 || n < 1 || n > 16 {
		return p, ErrAccount
	}
	salt, e := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if e != nil || len(salt) < 16 || len(salt) > 64 || base64.RawStdEncoding.EncodeToString(salt) != parts[4] {
		return p, ErrAccount
	}
	digest, e := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if e != nil || len(digest) < 16 || len(digest) > 64 || base64.RawStdEncoding.EncodeToString(digest) != parts[5] {
		return p, ErrAccount
	}
	return parameters{uint32(m), uint32(t), uint8(n), salt, digest}, nil
}

// ValidateHash checks canonical encoding and every allocation/work limit.
func ValidateHash(encoded string) error { _, e := decode(encoded); return e }

// RandomPassword generates 256 bits of entropy with no persistent plaintext.
func RandomPassword() (string, error) {
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", ErrAccount
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
func passwordOK(password string) bool {
	return len(password) >= 12 && len(password) <= 1024 && !strings.ContainsAny(password, "\x00\r\n")
}

// Hash derives a fresh independently salted Argon2id digest. Cancellation is
// checked before and after the bounded noninterruptible primitive.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if !passwordOK(password) {
		return "", ErrAccount
	}
	leave, e := h.enter(ctx)
	if e != nil {
		return "", e
	}
	defer leave()
	var salt [16]byte
	if _, e = rand.Read(salt[:]); e != nil {
		return "", ErrAccount
	}
	digest := argon2.IDKey([]byte(password), salt[:], 3, 65536, 1, 32)
	if e = ctx.Err(); e != nil {
		return "", e
	}
	return fmt.Sprintf("$argon2id$v=19$m=65536,t=3,p=1$%s$%s", base64.RawStdEncoding.EncodeToString(salt[:]), base64.RawStdEncoding.EncodeToString(digest)), nil
}

// Verify performs constant-time digest comparison after bounded decoding.
func (h *Hasher) Verify(ctx context.Context, encoded, password string) error {
	p, e := decode(encoded)
	if e != nil || !passwordOK(password) {
		return ErrAccount
	}
	leave, e := h.enter(ctx)
	if e != nil {
		return e
	}
	defer leave()
	digest := argon2.IDKey([]byte(password), p.salt, p.time, p.memory, p.parallel, uint32(len(p.digest)))
	match := subtle.ConstantTimeCompare(digest, p.digest)
	if e = ctx.Err(); e != nil {
		return e
	}
	if match != 1 {
		return ErrAccount
	}
	return nil
}

func claimPassword(raw []byte) (string, error) {
	if len(raw) != 43 {
		return "", ErrAccount
	}
	decoded, e := base64.RawURLEncoding.Strict().DecodeString(string(raw))
	if e != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != string(raw) {
		return "", ErrAccount
	}
	return string(raw), nil
}
