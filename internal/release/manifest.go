// Package release authenticates immutable release assets independently of sessions.
package release

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	// MaxManifestBytes bounds raw signed input before any parsing.
	MaxManifestBytes = 64 << 10
	// MaxArtifactBytes bounds archive and final binary independently.
	MaxArtifactBytes int64 = 1 << 30
	// Product is the only accepted product identity.
	Product = "share-your-terminal"
)

var invalid = errors.New("release trust rejected")
var token = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
var version = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9][a-z0-9.-]*)?$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Manifest binds a single archive (or direct binary) and its final binary.
type Manifest struct {
	Publisher, Version, OS, Arch, Asset string
	Size                                int64
	SHA256                              string
	BinarySize                          int64
	BinarySHA256                        string
}

// SafeToken accepts a bounded single path component, never dot segments.
func SafeToken(s string) bool { return token.MatchString(s) && !strings.Contains(s, "..") }

// ValidVersion accepts immutable numeric versions with optional safe prereleases.
func ValidVersion(s string) bool {
	return len(s) <= 128 && version.MatchString(s) && !strings.Contains(s, "..")
}
func (m Manifest) validate() error {
	if !SafeToken(m.Publisher) || !ValidVersion(m.Version) || !SafeToken(m.Asset) || (m.OS != "darwin" && m.OS != "windows" && m.OS != "linux") || (m.Arch != "amd64" && m.Arch != "arm64") || m.Size < 1 || m.Size > MaxArtifactBytes || m.BinarySize < 1 || m.BinarySize > MaxArtifactBytes || !digest.MatchString(m.SHA256) || !digest.MatchString(m.BinarySHA256) {
		return invalid
	}
	// Recognized archives carry an independent final binary identity. All other
	// basenames represent direct binary delivery, so both identities must agree.
	archive := strings.HasSuffix(m.Asset, ".tar.gz") || strings.HasSuffix(m.Asset, ".tgz") || strings.HasSuffix(m.Asset, ".zip")
	if !archive && (m.Size != m.BinarySize || m.SHA256 != m.BinarySHA256) {
		return invalid
	}
	return nil
}

// Encode emits the exact canonical eleven-line ASCII/LF signing input.
func (m Manifest) Encode() ([]byte, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf("schema=1\nproduct=%s\npublisher=%s\nversion=%s\nos=%s\narch=%s\nasset=%s\nsize=%d\nsha256=%s\nbinary_size=%d\nbinary_sha256=%s\n", Product, m.Publisher, m.Version, m.OS, m.Arch, m.Asset, m.Size, m.SHA256, m.BinarySize, m.BinarySHA256)), nil
}

// ParseManifest strictly parses data. Use VerifyManifest for untrusted signed input.
func ParseManifest(raw []byte) (Manifest, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return Manifest{}, invalid
	}
	for _, b := range raw {
		if (b < 32 && b != '\n') || b > 126 {
			return Manifest{}, invalid
		}
	}
	lines := strings.Split(string(raw), "\n")
	if len(lines) != 12 || lines[11] != "" {
		return Manifest{}, invalid
	}
	keys := []string{"schema", "product", "publisher", "version", "os", "arch", "asset", "size", "sha256", "binary_size", "binary_sha256"}
	vals := make([]string, 11)
	for i, k := range keys {
		p := k + "="
		if !strings.HasPrefix(lines[i], p) {
			return Manifest{}, invalid
		}
		vals[i] = strings.TrimPrefix(lines[i], p)
	}
	if vals[0] != "1" || vals[1] != Product {
		return Manifest{}, invalid
	}
	decimal := func(s string) (int64, error) {
		if s == "" || len(s) > 10 || s[0] == '0' {
			return 0, invalid
		}
		for _, c := range s {
			if c < '0' || c > '9' {
				return 0, invalid
			}
		}
		n, e := strconv.ParseInt(s, 10, 64)
		if e != nil || n > MaxArtifactBytes {
			return 0, invalid
		}
		return n, nil
	}
	a, e := decimal(vals[7])
	if e != nil {
		return Manifest{}, e
	}
	b, e := decimal(vals[9])
	if e != nil {
		return Manifest{}, e
	}
	m := Manifest{vals[2], vals[3], vals[4], vals[5], vals[6], a, vals[8], b, vals[10]}
	if e = m.validate(); e != nil {
		return Manifest{}, e
	}
	return m, nil
}

// VerifyArtifact hashes at most the declared size plus one byte and rejects trailing data.
func VerifyArtifact(r io.Reader, size int64, hash string) error {
	if r == nil || size < 1 || size > MaxArtifactBytes || !digest.MatchString(hash) {
		return invalid
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(r, size+1))
	if e != nil || n != size || hex.EncodeToString(h.Sum(nil)) != hash {
		return invalid
	}
	return nil
}

// VerifyArchive verifies the distributed bytes, separately from VerifyBinary.
func (m Manifest) VerifyArchive(r io.Reader) error {
	if m.validate() != nil {
		return invalid
	}
	return VerifyArtifact(r, m.Size, m.SHA256)
}

// VerifyBinary verifies the final executable bytes even after archive validation.
func (m Manifest) VerifyBinary(r io.Reader) error {
	if m.validate() != nil {
		return invalid
	}
	return VerifyArtifact(r, m.BinarySize, m.BinarySHA256)
}
