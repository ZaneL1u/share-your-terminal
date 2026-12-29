package protocol

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func TestP09SessionIDFormatAndAlphabet(t *testing.T) {
	if len(SessionIDAlphabet) != 32 || SessionIDLength != 14 {
		t.Fatal("alphabet or length drifted")
	}
	for _, c := range "ilou" {
		if strings.ContainsRune(SessionIDAlphabet, c) {
			t.Fatalf("ambiguous symbol %q in alphabet", c)
		}
	}
	seen := map[byte]bool{}
	for _, c := range []byte(SessionIDAlphabet) {
		if seen[c] || !sessionSymbol(c) {
			t.Fatalf("alphabet symbol %q duplicate or refused", c)
		}
		seen[c] = true
	}
	// Every byte value maps to the symbol of its low five bits.
	for v := range 256 {
		id, e := NewSessionID(bytes.NewReader(bytes.Repeat([]byte{byte(v)}, SessionIDSymbols)))
		want := SessionIDPrefix + strings.Repeat(string(SessionIDAlphabet[v&31]), SessionIDSymbols)
		if e != nil || id != want || !ValidSessionID(id) {
			t.Fatalf("byte %d: %q %v", v, id, e)
		}
	}
	if _, e := NewSessionID(bytes.NewReader(make([]byte, SessionIDSymbols-1))); e == nil {
		t.Fatal("short entropy source accepted")
	}
}

func TestP09SessionIDEntropyAndUniqueness(t *testing.T) {
	const n = 20000
	ids := make(map[string]bool, n)
	counts := map[byte]int{}
	for range n {
		id, e := NewSessionID(rand.Reader)
		if e != nil || !ValidSessionID(id) || !strings.HasPrefix(id, SessionIDPrefix) || len(id) != SessionIDLength {
			t.Fatalf("invalid generated id %q %v", id, e)
		}
		if ids[id] {
			t.Fatal("duplicate session ID in a small sample (50-bit space)")
		}
		ids[id] = true
		for _, c := range []byte(id[len(SessionIDPrefix):]) {
			counts[c]++
		}
	}
	// 200,000 symbols over 32 values: expect 6,250 each. A biased or partial
	// mapping (e.g. modulo over a non-multiple, or missing symbols) fails this.
	if len(counts) != 32 {
		t.Fatalf("only %d of 32 symbols observed", len(counts))
	}
	for c, k := range counts {
		if k < 5500 || k > 7000 {
			t.Fatalf("symbol %q frequency %d outside uniform bounds", c, k)
		}
	}
}

func TestP09SessionIDNormalization(t *testing.T) {
	for in, want := range map[string]string{
		"syt-k7m2p9x4qa": "syt-k7m2p9x4qa",
		"SYT-K7M2P9X4QA": "syt-k7m2p9x4qa",
		"Syt-k7M2p9X4qA": "syt-k7m2p9x4qa",
		"syt-0000000000": "syt-0000000000",
		"syt-zzzzzzzzzz": "syt-zzzzzzzzzz",
	} {
		got, ok := NormalizeSessionID(in)
		if !ok || got != want {
			t.Fatalf("%q normalized to %q %v", in, got, ok)
		}
		if ValidSessionID(in) != (in == want) {
			t.Fatalf("%q canonical check wrong", in)
		}
	}
	for _, in := range []string{
		"", "syt-", "syt-k7m2p9x4q", "syt-k7m2p9x4qaa", "syt_k7m2p9x4qa", "sys-k7m2p9x4qa",
		"syt-k7m2p9x4qi", "syt-k7m2p9x4ql", "syt-k7m2p9x4qo", "syt-k7m2p9x4qu",
		"SYT-K7M2P9X4QI", "SYT-K7M2P9X4QL", "SYT-K7M2P9X4QO", "SYT-K7M2P9X4QU",
		" syt-k7m2p9x4q", "syt-k7m2p9x4q ", "syt-k7m2p9x4q\n", "syt-k7m2p9x4q.",
		"syt-k7m2p9x\u212a", // 14 bytes; the Kelvin sign folds to "k" under Unicode lowering
		"syt-k7m2p9x4q\x00", "syt-k7m2-9x4qa", "xyt-k7m2p9x4qa", "syt-k7m2p9x4qa:22",
	} {
		if got, ok := NormalizeSessionID(in); ok {
			t.Fatalf("%q accepted as %q", in, got)
		}
		if ValidSessionID(in) {
			t.Fatalf("%q accepted as canonical", in)
		}
	}
}

func TestHelperNamesKeepTicketIdentity(t *testing.T) {
	const short = "syt-k7m2p9x4qa"
	const full = "share-your-terminal-k7m2p9x4qa"
	if HelperName(short) != full || ValidSessionID(full) || HelperName(full) != "" {
		t.Fatal("display names must not change the signed v1 ticket format")
	}
	for _, s := range []string{short, full, strings.ToUpper(full)} {
		if id, ok := ResolveHelperName(s); !ok || id != short {
			t.Errorf("cannot resolve %q", s)
		}
	}
	for _, s := range []string{full + ".", full + ":22", " " + full, full[:len(full)-1] + "o", "share-your-terminal-K7m2p9x4qa", "share-your-terminal-*", "share-your-terminal-" + short} {
		if _, ok := ResolveHelperName(s); ok {
			t.Errorf("accepted malformed name %q", s)
		}
	}
}
