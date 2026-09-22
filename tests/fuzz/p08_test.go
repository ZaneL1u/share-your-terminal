package fuzz

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

// FuzzP08Evidence exercises the actual strict evidence/config/frame/terminal
// parsers under one bounded corpus. Successful decoding must roundtrip without
// mutating the caller's bytes; unknown or duplicate fields must remain rejected.
func FuzzP08Evidence(f *testing.F) {
	for _, seed := range [][]byte{nil, []byte(`{}`), []byte(`{"schema_version":1,"stage":"security"}`), []byte(`{"schema_version":1,"schema_version":1}`), []byte("schema_version = 1\n"), []byte("\x1b]52;c;synthetic\aok"), {1, 255}} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 128<<10 {
			return
		}
		before := bytes.Clone(raw)
		var h model.P08Handoff
		if model.DecodeP08Evidence(raw, &h) == nil {
			b, e := json.Marshal(h)
			if e != nil {
				t.Fatal(e)
			}
			var again model.P08Handoff
			if model.DecodeP08Evidence(b, &again) != nil {
				t.Fatal("evidence roundtrip")
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(b, &fields) != nil {
				t.Fatal("object")
			}
			fields["unrecognized_security_field"] = json.RawMessage(`true`)
			bad, _ := json.Marshal(fields)
			if model.DecodeP08Evidence(bad, &again) == nil {
				t.Fatal("unknown field accepted")
			}
			if len(b) > 1 {
				duplicate := append([]byte(`{"schema_version":1,`), b[1:]...)
				if model.DecodeP08Evidence(duplicate, &again) == nil {
					t.Fatal("duplicate field accepted")
				}
			}
		}
		if frame, e := protocol.Decode(raw); e == nil {
			canonical, e := protocol.Encode(frame)
			if e != nil || !bytes.Equal(canonical, raw) {
				t.Fatal("noncanonical frame")
			}
		}
		if snapshot, e := config.Load(raw, config.Overrides{}); e == nil {
			encoded, e := config.Encode(snapshot.Values())
			if e != nil {
				t.Fatal(e)
			}
			if _, e = config.Load(encoded, config.Overrides{}); e != nil {
				t.Fatal("config roundtrip")
			}
		}
		var s controller.Sanitizer
		count := 0
		for _, b := range raw {
			s.Feed([]byte{b}, func(r rune) {
				count++
				if r == 0x1b || r == 0x9d {
					t.Fatal("active terminal escape")
				}
			})
			if s.PendingBytes() > 3 {
				t.Fatal("terminal allocation")
			}
		}
		s.Finish(func(r rune) { count++ })
		if count > len(raw)+1 || !bytes.Equal(before, raw) {
			t.Fatal("input mutation or unbounded terminal output")
		}
	})
}
