package release

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"strings"
)

// PublisherMode distinguishes production from explicitly closed synthetic candidates.
type PublisherMode string

const (
	Production    PublisherMode = "production"
	TestCandidate PublisherMode = "closed-test-candidate"
)

// PublisherPolicy is a public release trust root. It contains no relay, account,
// infrastructure, target or controller key and has no implicit default.
type PublisherPolicy struct {
	Publisher    string
	Mode         PublisherMode
	PublicKey    *rsa.PublicKey
	ScriptSHA256 string
}

// Validate requires an explicit mode and fixed RSA-3072/e=65537 key.
func (p PublisherPolicy) Validate() error {
	if !SafeToken(p.Publisher) || !digest.MatchString(p.ScriptSHA256) || p.PublicKey == nil || p.PublicKey.N == nil || p.PublicKey.N.BitLen() != 3072 || p.PublicKey.E != 65537 || p.PublicKey.N.Bit(0) != 1 {
		return invalid
	}
	synthetic := p.Publisher == "test" || p.Publisher == "synthetic" || strings.HasPrefix(p.Publisher, "test-") || strings.HasPrefix(p.Publisher, "synthetic-")
	if (p.Mode == Production && synthetic) || (p.Mode == TestCandidate && !synthetic) || (p.Mode != Production && p.Mode != TestCandidate) {
		return invalid
	}
	return nil
}

// RequireProduction prevents a test policy from entering a production generation path.
func (p PublisherPolicy) RequireProduction() error {
	if p.Validate() != nil || p.Mode != Production {
		return invalid
	}
	return nil
}

// Expectation comes from the independent trusted launcher, never the manifest.
type Expectation struct{ Version, OS, Arch, Asset string }

// VerifyManifest verifies exact raw bytes before parsing or trusting fields.
func VerifyManifest(raw, signature []byte, p PublisherPolicy, want Expectation) (Manifest, error) {
	if p.Validate() != nil || len(raw) == 0 || len(raw) > MaxManifestBytes || len(signature) != 384 {
		return Manifest{}, invalid
	}
	sum := sha256.Sum256(raw)
	if rsa.VerifyPKCS1v15(p.PublicKey, crypto.SHA256, sum[:], signature) != nil {
		return Manifest{}, invalid
	}
	m, e := ParseManifest(raw)
	if e != nil {
		return Manifest{}, e
	}
	if m.Publisher != p.Publisher || m.Version != want.Version || m.OS != want.OS || m.Arch != want.Arch || m.Asset != want.Asset {
		return Manifest{}, invalid
	}
	return m, nil
}

// SignManifest is a development/release operation; private keys never enter policy.
func SignManifest(raw []byte, key *rsa.PrivateKey, p PublisherPolicy) ([]byte, error) {
	if p.Validate() != nil || key == nil || key.N == nil || key.N.Cmp(p.PublicKey.N) != 0 || key.E != p.PublicKey.E || key.Validate() != nil {
		return nil, invalid
	}
	m, e := ParseManifest(raw)
	if e != nil || m.Publisher != p.Publisher {
		return nil, invalid
	}
	sum := sha256.Sum256(raw)
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
}

// PublicParameters returns fixed big-endian parameters compatible with PS5.1.
func (p PublisherPolicy) PublicParameters() (string, string, error) {
	if p.Validate() != nil {
		return "", "", invalid
	}
	return base64.StdEncoding.EncodeToString(p.PublicKey.N.Bytes()), base64.StdEncoding.EncodeToString(big.NewInt(int64(p.PublicKey.E)).Bytes()), nil
}
