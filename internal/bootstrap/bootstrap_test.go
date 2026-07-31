package bootstrap

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"os"
	"runtime"
	"testing"
)

func manifestForBytes(asset string, b, final []byte) release.Manifest {
	h, bh := sha256.Sum256(b), sha256.Sum256(final)
	return release.Manifest{Publisher: "test-bootstrap", Version: "1.2.3-test", OS: runtime.GOOS, Arch: runtime.GOARCH, Asset: asset, Size: int64(len(b)), SHA256: hex.EncodeToString(h[:]), BinarySize: int64(len(final)), BinarySHA256: hex.EncodeToString(bh[:])}
}
func TestExtractRejectsUnsupportedEntries(t *testing.T) {
	name := "syt"
	if runtime.GOOS == "windows" {
		name = "syt.exe"
	}
	for _, tc := range []struct {
		name     string
		kind     byte
		extra    bool
		accepted bool
	}{{name, tar.TypeReg, false, true}, {"../syt", tar.TypeReg, false, false}, {name, tar.TypeSymlink, false, false}, {name, tar.TypeReg, true, false}} {
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		tw := tar.NewWriter(gz)
		size := int64(3)
		if tc.kind != tar.TypeReg {
			size = 0
		}
		if e := tw.WriteHeader(&tar.Header{Name: tc.name, Typeflag: tc.kind, Size: size, Mode: 0700}); e != nil {
			t.Fatal(e)
		}
		if size > 0 {
			tw.Write([]byte("exe"))
		}
		if tc.extra {
			tw.WriteHeader(&tar.Header{Name: "second", Size: 0, Mode: 0600})
		}
		tw.Close()
		gz.Close()
		dir := t.TempDir()
		ap := dir + "/archive"
		if e := os.WriteFile(ap, b.Bytes(), 0600); e != nil {
			t.Fatal(e)
		}
		a, e := os.Open(ap)
		if e != nil {
			t.Fatal(e)
		}
		o, e := os.CreateTemp(dir, "out")
		if e != nil {
			t.Fatal(e)
		}
		m := manifestForBytes("syt.tgz", b.Bytes(), []byte("exe"))
		e = Extract(a, m, o)
		a.Close()
		o.Close()
		if (e == nil) != tc.accepted {
			t.Fatalf("entry %q kind=%d extra=%t accepted=%t error=%v", tc.name, tc.kind, tc.extra, tc.accepted, e)
		}
	}
}
