// Package bootstrap acquires authenticated release assets and owns their execution leases.
package bootstrap

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

var (
	// ErrTrust rejects untrusted release bytes without revealing input data.
	ErrTrust = errors.New("bootstrap trust rejected")
	// ErrPath rejects unsafe or replaced local paths.
	ErrPath = errors.New("bootstrap path rejected")
	// ErrBusy means an asset is leased; cleanup must retain it.
	ErrBusy = errors.New("bootstrap asset active")
	// ErrCleanup reports retained owned files after failed cleanup.
	ErrCleanup = errors.New("bootstrap cleanup incomplete")
)

// Extract accepts exactly one ordinary executable with the expected release name.
// It never creates archive-specified paths or follows links. Both archive and
// extracted bytes are authenticated independently before publication.
func Extract(asset *os.File, m release.Manifest, out *os.File) error {
	if asset == nil || out == nil {
		return ErrTrust
	}
	if _, e := asset.Seek(0, 0); e != nil || m.VerifyArchive(asset) != nil {
		return ErrTrust
	}
	if _, e := asset.Seek(0, 0); e != nil {
		return ErrTrust
	}
	name := release.ClientName(m.Asset)
	if m.OS == "windows" {
		name += ".exe"
	}
	var input io.Reader = asset
	switch {
	case strings.HasSuffix(m.Asset, ".tar.gz") || strings.HasSuffix(m.Asset, ".tgz"):
		gz, e := gzip.NewReader(asset)
		if e != nil {
			return ErrTrust
		}
		defer gz.Close()
		limited := &io.LimitedReader{R: gz, N: m.BinarySize + 65536}
		tr := tar.NewReader(limited)
		h, e := tr.Next()
		if e != nil || h.Name != name || h.Typeflag != tar.TypeReg || h.Size != m.BinarySize || h.Linkname != "" {
			return ErrTrust
		}
		if e = copyBinary(tr, out, m); e != nil {
			return e
		}
		if _, e = tr.Next(); e != io.EOF {
			return ErrTrust
		}
		// Drain to force gzip CRC/truncation validation.
		if _, e = io.Copy(io.Discard, limited); e != nil || limited.N == 0 {
			return ErrTrust
		}
		return nil
	case strings.HasSuffix(m.Asset, ".zip"):
		st, e := asset.Stat()
		if e != nil {
			return ErrTrust
		}
		z, e := zip.NewReader(asset, st.Size())
		if e != nil || len(z.File) != 1 {
			return ErrTrust
		}
		f := z.File[0]
		if f.Name != name || !f.Mode().IsRegular() || int64(f.UncompressedSize64) != m.BinarySize {
			return ErrTrust
		}
		r, e := f.Open()
		if e != nil {
			return ErrTrust
		}
		defer r.Close()
		input = r
	}
	return copyBinary(input, out, m)
}
func copyBinary(r io.Reader, out *os.File, m release.Manifest) error {
	n, e := io.Copy(out, io.LimitReader(r, m.BinarySize+1))
	if e != nil || n != m.BinarySize {
		return ErrTrust
	}
	if _, e = out.Seek(0, 0); e != nil || m.VerifyBinary(out) != nil {
		return ErrTrust
	}
	if out.Sync() != nil {
		return ErrTrust
	}
	return nil
}
