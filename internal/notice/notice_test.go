package notice

import (
	"strings"
	"testing"
)

func TestValidAndRoundTrip(t *testing.T) {
	good := []string{"本次仅授权 Example Assist（assist.example.com）进行远程协助", "Authorize Example Assist (assist.example.com) to assist", strings.Repeat("字", MaxRunes)}
	for _, s := range good {
		if !Valid(s) {
			t.Fatalf("valid sentence refused: %q", s)
		}
		got, e := Decode(Encode(s))
		if e != nil || got != s {
			t.Fatalf("round trip %q -> %q (%v)", s, got, e)
		}
		if strings.Trim(Encode(s), "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			t.Fatalf("encoding is not base64url: %q", Encode(s))
		}
	}
	if !Valid("") {
		t.Fatal("empty means default and is valid")
	}
	bad := []string{" leading", "trailing ", "two\nlines", "tab\there", "bell\a", "bidi\u202eoverride", "line\u2028sep", "zero\u200bwidth", strings.Repeat("字", MaxRunes+1), string([]byte{0xff, 0xfe})}
	for _, s := range bad {
		if Valid(s) {
			t.Fatalf("invalid sentence accepted: %q", s)
		}
		if _, e := Decode(Encode(s)); e == nil {
			t.Fatalf("decode accepted invalid sentence %q", s)
		}
	}
	for _, v := range []string{"", "!!!", "YQ==", strings.Repeat("A", 2000)} {
		if _, e := Decode(v); e == nil {
			t.Fatalf("decode accepted %q", v)
		}
	}
}
