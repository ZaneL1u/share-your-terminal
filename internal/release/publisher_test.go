package release

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
)

func testPolicy(t *testing.T) (PublisherPolicy, *rsa.PrivateKey) {
	t.Helper()
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	return PublisherPolicy{Publisher: "test-release", Mode: TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}, key
}
func TestPublisherVerification(t *testing.T) {
	p, key := testPolicy(t)
	raw, _ := sample().Encode()
	sig, e := SignManifest(raw, key, p)
	if e != nil {
		t.Fatal(e)
	}
	w := Expectation{"1.2.3-test", "darwin", "arm64", "syt.tar.gz"}
	if _, e = VerifyManifest(raw, sig, p, w); e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{nil, sig[:383], append(append([]byte{}, sig...), 0), append([]byte{sig[0] ^ 1}, sig[1:]...)} {
		if _, e = VerifyManifest(raw, bad, p, w); e == nil {
			t.Fatal("bad signature accepted")
		}
	}
	if _, e = VerifyManifest(append(raw, '\n'), sig, p, w); e == nil {
		t.Fatal("tamper accepted")
	}
	for _, wrong := range []Expectation{{"1.2.2-test", "darwin", "arm64", "syt.tar.gz"}, {"1.2.3-test", "windows", "arm64", "syt.tar.gz"}, {"1.2.3-test", "darwin", "amd64", "syt.tar.gz"}, {"1.2.3-test", "darwin", "arm64", "other"}} {
		if _, e = VerifyManifest(raw, sig, p, wrong); e == nil {
			t.Fatal("wrong target accepted")
		}
	}
	wrong := p
	wrong.Publisher = "test-other"
	if _, e = VerifyManifest(raw, sig, wrong, w); e == nil {
		t.Fatal("issuer mismatch accepted")
	}
	p2, _ := testPolicy(t)
	if _, e = VerifyManifest(raw, sig, p2, w); e == nil {
		t.Fatal("wrong key accepted")
	}
}
func TestProductionPolicy(t *testing.T) {
	p, _ := testPolicy(t)
	if p.RequireProduction() == nil {
		t.Fatal("test production accepted")
	}
	p.Mode = Production
	if p.Validate() == nil {
		t.Fatal("synthetic issuer accepted")
	}
	p.Publisher = "publisher"
	p.Mode = ""
	if p.Validate() == nil {
		t.Fatal("implicit mode")
	}
	p.Mode = Production
	p.PublicKey.E = 3
	if p.Validate() == nil {
		t.Fatal("wrong exponent")
	}
}
