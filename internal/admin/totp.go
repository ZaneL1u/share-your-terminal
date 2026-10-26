package admin

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"net/url"
	"time"
)

// RFC 6238 parameters fixed by FR-061: HMAC-SHA1, 30 second steps, six digits,
// accepting one step of clock skew either way.
const (
	totpPeriod     = 30
	totpDigits     = 6
	totpSkew       = 1
	totpSecretSize = 20 // 160 bits, the RFC 4226 recommended key length.
	totpIssuer     = "share-your-terminal"
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// hotp is RFC 4226 HOTP with dynamic truncation to the requested digit count.
func hotp(key []byte, counter uint64, digits int) uint32 {
	mac := hmac.New(sha1.New, key)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return value % mod
}

// formatCode renders a code zero-padded to digits ASCII digits.
func formatCode(value uint32, digits int) string {
	out := make([]byte, digits)
	for i := digits - 1; i >= 0; i-- {
		out[i] = byte('0' + value%10)
		value /= 10
	}
	return string(out)
}

// totpStep is the RFC 6238 time counter T for a wall time; times before the
// Unix epoch have no valid step.
func totpStep(now time.Time) (uint64, bool) {
	unix := now.Unix()
	if unix < 0 {
		return 0, false
	}
	return uint64(unix) / totpPeriod, true
}

// totpCodeFormat accepts exactly six ASCII digits.
func totpCodeFormat(code string) bool {
	if len(code) != totpDigits {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// totpMatch reports the time step, within ±totpSkew of now, whose code equals
// code. Every candidate step is compared in constant time; replay rejection
// of the returned step is the caller's job.
func totpMatch(key []byte, code string, now time.Time) (uint64, bool) {
	current, ok := totpStep(now)
	if !ok || len(key) == 0 || !totpCodeFormat(code) {
		return 0, false
	}
	var matched uint64
	found := false
	first := uint64(0)
	if current >= totpSkew {
		first = current - totpSkew
	}
	for step := first; step <= current+totpSkew; step++ {
		expected := formatCode(hotp(key, step, totpDigits), totpDigits)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			// Prefer the latest matching step so replay state is monotonic.
			matched, found = step, true
		}
	}
	return matched, found
}

// decodeTOTPSecret decodes the canonical unpadded base32 configuration value.
func decodeTOTPSecret(s string) ([]byte, bool) {
	if s == "" {
		return nil, false
	}
	b, e := totpEncoding.DecodeString(s)
	if e != nil || len(b) < totpSecretSize || totpEncoding.EncodeToString(b) != s {
		clear(b)
		return nil, false
	}
	return b, true
}

// newTOTPSecret draws a fresh 160-bit secret.
func newTOTPSecret() ([]byte, error) {
	key := make([]byte, totpSecretSize)
	if _, e := rand.Read(key); e != nil {
		return nil, ErrAccount
	}
	return key, nil
}

// otpauthText is the Key Uri Format text an authenticator app accepts. It is
// only ever returned in a no-store JSON response body, never used as a URL.
func otpauthText(secret, account string) string {
	if account == "" {
		account = "admin"
	}
	label := url.PathEscape(totpIssuer + ":" + account)
	query := url.Values{}
	query.Set("secret", secret)
	query.Set("issuer", totpIssuer)
	query.Set("algorithm", "SHA1")
	query.Set("digits", "6")
	query.Set("period", "30")
	return "otpauth://totp/" + label + "?" + query.Encode()
}
