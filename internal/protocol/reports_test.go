package protocol

import (
	"bytes"
	"testing"
)

func TestP02ReportBounds(t *testing.T) {
	literal := []byte{1, 2, 'd', 'e', 'v'}
	got, e := ParseMetadata(literal)
	if e != nil || got != (Metadata{1, 2, "dev"}) {
		t.Fatal("literal metadata wire vector")
	}
	encoded, e := EncodeMetadata(got)
	if e != nil || !bytes.Equal(encoded, literal) {
		t.Fatal("metadata wire encoding")
	}
	for _, v := range []string{"", string(bytes.Repeat([]byte{'a'}, 33)), "bad/path", "bad space", "bad\x00", "é"} {
		if _, e := EncodeMetadata(Metadata{1, 1, v}); e == nil {
			t.Fatal("invalid version accepted")
		}
	}
	for _, m := range []Metadata{{1, 1, "1.2+dev-3"}, {2, 2, string(bytes.Repeat([]byte{'x'}, 32))}, {3, 1, "dev"}} {
		b, e := EncodeMetadata(m)
		if e != nil {
			t.Fatal(e)
		}
		got, e := ParseMetadata(b)
		if e != nil || got != m {
			t.Fatal("roundtrip")
		}
		if _, e = ParseMetadata(append(b, 0)); e == nil {
			t.Fatal("trailing")
		}
	}
	a, b, _, _ := muxPair(t)
	raw, _ := EncodeMetadata(Metadata{1, 1, "dev"})
	if a.SendReport(Frame{Type: METADATA, Payload: raw}) == nil {
		t.Fatal("relay role sent metadata")
	}
	if b.SendReport(Frame{Type: DATA, Payload: []byte("no")}) == nil {
		t.Fatal("report seam accepted DATA")
	}
}
