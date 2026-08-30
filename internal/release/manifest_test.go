package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func sample() Manifest {
	h := sha256.Sum256([]byte("binary"))
	s := hex.EncodeToString(h[:])
	return Manifest{"test-release", "1.2.3-test", "darwin", "arm64", "syt.tar.gz", 6, s, 6, s}
}
func TestManifestBoundaries(t *testing.T) {
	raw, e := sample().Encode()
	if e != nil {
		t.Fatal(e)
	}
	m, e := ParseManifest(raw)
	if e != nil || m != sample() {
		t.Fatal("round trip", e)
	}
	cases := map[string][]byte{"empty": nil, "oversize": bytes.Repeat([]byte("x"), MaxManifestBytes+1), "BOM": append([]byte{239, 187, 191}, raw...), "CRLF": []byte(strings.ReplaceAll(string(raw), "\n", "\r\n")), "missing LF": raw[:len(raw)-1], "blank": append(raw, '\n'), "duplicate": []byte(strings.Replace(string(raw), "version=1.2.3-test", "publisher=test-release", 1)), "unknown": []byte(strings.Replace(string(raw), "version=", "latest=", 1)), "order": []byte(strings.Replace(string(raw), "os=darwin\narch=arm64", "arch=arm64\nos=darwin", 1))}
	mutations := []string{"product=other", "schema=2", "publisher=../root", "version=latest", "version=1.2.3/evil", "os=plan9", "arch=386", "asset=../syt", "asset=.hidden", "asset=a\\b", "size=0", "size=01", "size=-1", "size=1073741825", "size=99999999999999999999999999", "binary_size=0", "binary_size=1073741825", "sha256=" + strings.Repeat("A", 64), "binary_sha256=" + strings.Repeat("0", 63), "asset=$(touch-x)", "publisher=tést"}
	for _, s := range mutations {
		k := strings.Split(s, "=")[0]
		lines := strings.Split(string(raw), "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, k+"=") {
				lines[i] = s
			}
		}
		cases[s] = []byte(strings.Join(lines, "\n"))
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, e := ParseManifest(b); e == nil {
				t.Fatal("accepted malformed manifest")
			}
		})
	}
}
func TestArtifactBoundaries(t *testing.T) {
	m := sample()
	for _, s := range []string{"", "binar", "binaryx", "Binary"} {
		if m.VerifyArchive(strings.NewReader(s)) == nil || m.VerifyBinary(strings.NewReader(s)) == nil {
			t.Fatal("accepted artifact", s)
		}
	}
	if m.VerifyArchive(strings.NewReader("binary")) != nil || m.VerifyBinary(strings.NewReader("binary")) != nil {
		t.Fatal("valid artifact rejected")
	}
}
func FuzzManifest(f *testing.F) {
	raw, _ := sample().Encode()
	for _, seed := range [][]byte{raw, nil, []byte("schema=1\r\n"), append([]byte{239, 187, 191}, raw...), []byte(strings.Replace(string(raw), "size=6", "size=18446744073709551616", 1)), append(raw, '\n')} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, e := ParseManifest(b)
		if e == nil {
			canonical, e := m.Encode()
			if e != nil || !bytes.Equal(b, canonical) {
				t.Fatal("noncanonical accepted")
			}
		}
	})
}

func TestDirectBinaryIdentity(t *testing.T) {
	m := sample()
	m.Asset = "syt.exe"
	if _, e := m.Encode(); e != nil {
		t.Fatal(e)
	}
	m.BinarySize++
	if _, e := m.Encode(); e == nil {
		t.Fatal("direct binary mismatched size accepted")
	}
	m = sample()
	m.Asset = "syt"
	m.BinarySHA256 = strings.Repeat("0", 64)
	if _, e := m.Encode(); e == nil {
		t.Fatal("direct binary mismatched digest accepted")
	}
}
