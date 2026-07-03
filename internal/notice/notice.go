// Package notice validates and transports the operator-configured
// authorization sentence shown in the target's consent prompt (for example
// "本次仅授权 Example Assist（assist.example.com）进行远程协助"). The platform admin
// edits one sentence per language; the one-line launcher carries it to syt as
// base64url so the scripts stay printable ASCII; syt decodes and re-validates
// it before display. Everything else in the prompt is fixed local wording.
package notice

import (
	"encoding/base64"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxRunes bounds one sentence; MaxBytes bounds its UTF-8 form.
const (
	MaxRunes = 200
	MaxBytes = 800
)

// ErrInvalid reports a sentence or encoding that is not displayable.
var ErrInvalid = errors.New("invalid authorization notice")

// Valid reports whether s is empty or one displayable sentence: valid UTF-8,
// within the bounds, no control, format (bidirectional overrides and
// isolates), line or paragraph separator runes, and no leading or trailing
// space. Empty means "use the default wording".
func Valid(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > MaxBytes || !utf8.ValidString(s) || utf8.RuneCountInString(s) > MaxRunes || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.In(r, unicode.Zl, unicode.Zp) {
			return false
		}
		if unicode.IsSpace(r) && r != ' ' {
			return false
		}
	}
	return true
}

// Encode returns the unpadded base64url form used in launcher arguments.
func Encode(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// Decode reverses Encode and re-validates the sentence.
func Decode(v string) (string, error) {
	if len(v) > base64.RawURLEncoding.EncodedLen(MaxBytes) {
		return "", ErrInvalid
	}
	b, e := base64.RawURLEncoding.DecodeString(v)
	if e != nil {
		return "", ErrInvalid
	}
	s := string(b)
	if s == "" || !Valid(s) {
		return "", ErrInvalid
	}
	return s, nil
}
