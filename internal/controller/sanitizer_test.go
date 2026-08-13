package controller

import (
	"bytes"
	"strings"
	"testing"
)

func TestIncrementalTerminalSanitizer(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"中文 café\n\t🌍", "中文 café\n\t🌍"},
		{"a\x1b]52;c;SECRET\ab", "ab"}, {"a\x1bPSECRET\x1b\\b", "ab"},
		{"a\x1b_SECRET\x1b\\b", "ab"}, {"a\x1b^SECRET\ab", "ab"}, {"a\x1bXSECRET\u009cb", "ab"},
		{"a\u009d52;c;SECRET\u009cb", "ab"}, {"a\x9d52;c;SECRET\x9cb", "ab"},
		{"a\x1b[31mb\x1b[0m", "ab"}, {"a\u202e\u2066b", "ab"},
		{"a\x1b]8;;https://example.com\alink\x1b]8;;\ab", "alinkb"},
		{"a\xe2\x9dSECRET\ab", "a?b"}, {"a\xff\xc0b", "a??b"},
		{"a\xe2\x80", "a??"}, {"a\x1b]SECRET", "a"},
		{"a\x1b]" + strings.Repeat("x", 100000) + "\x1b\\b", "ab"},
	}
	for _, c := range cases {
		for _, step := range []int{1, 2, 3, 7, 4096, len(c.raw)} {
			var s Sanitizer
			var out strings.Builder
			raw := []byte(c.raw)
			original := bytes.Clone(raw)
			for pos := 0; pos < len(raw); pos += step {
				s.Feed(raw[pos:min(pos+step, len(raw))], func(r rune) { out.WriteRune(r) })
				if s.PendingBytes() > 3 {
					t.Fatal("unbounded pending")
				}
			}
			s.Finish(func(r rune) { out.WriteRune(r) })
			if out.String() != c.want {
				t.Fatalf("step=%d raw=%q got=%q want=%q", step, c.raw[:min(64, len(c.raw))], out.String(), c.want)
			}
			if !bytes.Equal(raw, original) {
				t.Fatal("raw mutation")
			}
		}
	}
}
