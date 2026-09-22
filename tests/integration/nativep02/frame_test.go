package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestNativeFrameBounds(t *testing.T) {
	for _, b := range [][]byte{nil, []byte{255}, []byte(strings.Repeat("x", maxNativeScriptBytes+1))} {
		if _, e := framedPowerShell(b); e == nil {
			t.Fatal("invalid source accepted")
		}
	}
	for _, pair := range []struct {
		n    int
		hash string
	}{{0, strings.Repeat("a", 64)}, {maxNativeScriptBytes + 1, strings.Repeat("a", 64)}, {1, "short"}, {1, strings.Repeat("z", 64)}} {
		if _, e := framedMetadata(pair.n, pair.hash); e == nil {
			t.Fatal("invalid frame metadata accepted")
		}
	}
	encoded, e := framedPowerShell([]byte("exit 0"))
	if e != nil {
		t.Fatal(e)
	}
	raw, e := base64.StdEncoding.DecodeString(encoded)
	if e != nil || len(encoded) > 4096 || len(raw) == 0 {
		t.Fatal("encoded argv bound exceeded")
	}
}
