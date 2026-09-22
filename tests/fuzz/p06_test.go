package fuzz

import (
	"bytes"
	"encoding/base64"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func FuzzP06TerminalSequences(f *testing.F) {
	for _, seed := range []string{"plain\t中文\n🌍", "\x1b]52;c;hidden\aok", "\u009d0;title\u009c", "\x90hidden\x1b\\", "\x1b[31mtext\x1b[0m", "\x1b_" + strings.Repeat("x", 100000), "\xe2\x9dhidden\aok", "\xe2\x80", "\x1b^hidden\x1b\\", "\x1bXhidden\a", "\xff\xc0\xaf"} {
		f.Add([]byte(seed), uint8(1))
	}
	f.Fuzz(func(t *testing.T, raw []byte, chunk uint8) {
		before := bytes.Clone(raw)
		step := int(chunk) + 1
		sanitize := func(step int) string {
			var s controller.Sanitizer
			var out strings.Builder
			emit := func(r rune) { out.WriteRune(r) }
			for i := 0; i < len(raw); i += step {
				s.Feed(raw[i:min(i+step, len(raw))], emit)
				if s.PendingBytes() > 3 {
					t.Fatal("parser memory")
				}
			}
			s.Finish(emit)
			return out.String()
		}
		// Arbitrary payload is encoded to exclude terminators, proving complete
		// suppression of OSC clipboard/title strings independent of chunking.
		var capsule controller.Sanitizer
		var hidden strings.Builder
		probe := []byte("before\x1b]52;c;" + base64.StdEncoding.EncodeToString(raw) + "\x1b\\after")
		for i := 0; i < len(probe); i += step {
			capsule.Feed(probe[i:min(i+step, len(probe))], func(r rune) { hidden.WriteRune(r) })
		}
		capsule.Finish(func(r rune) { hidden.WriteRune(r) })
		if hidden.String() != "beforeafter" {
			t.Fatal("OSC payload exposed")
		}
		a, b := sanitize(step), sanitize(1)
		if a != b {
			t.Fatalf("chunking %q != %q", a, b)
		}
		if !bytes.Equal(before, raw) {
			t.Fatal("raw mutation")
		}
		if len(a) > 4*len(raw) || !utf8.ValidString(a) {
			t.Fatal("work/encoding")
		}
		for _, r := range a {
			if unicode.IsControl(r) && r != '\n' && r != '\t' || unicode.Is(unicode.Cf, r) {
				t.Fatal("executable control", r)
			}
		}
	})
}
