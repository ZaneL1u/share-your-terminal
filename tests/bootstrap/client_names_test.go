//go:build !windows

package bootstrap

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	cache "github.com/ZaneL1u/share-your-terminal/internal/bootstrap"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	scripts "github.com/ZaneL1u/share-your-terminal/scripts/bootstrap"
)

func TestSignedClientNames(t *testing.T) {
	for _, name := range []string{"share-your-terminal", "syt"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			binary := []byte("#!/bin/sh\nprintf '%s' \"${0##*/}\"\n")
			var archive bytes.Buffer
			z := zip.NewWriter(&archive)
			h := &zip.FileHeader{Name: name, Method: zip.Deflate}
			h.SetMode(0755)
			w, e := z.CreateHeader(h)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = w.Write(binary); e != nil {
				t.Fatal(e)
			}
			if e = z.Close(); e != nil {
				t.Fatal(e)
			}
			f.want.Asset = name + "-" + runtime.GOOS + "-" + runtime.GOARCH + ".zip"
			m := f.manifest
			m.Asset = f.want.Asset
			a, b := sha256.Sum256(archive.Bytes()), sha256.Sum256(binary)
			m.Size, m.SHA256 = int64(archive.Len()), hex.EncodeToString(a[:])
			m.BinarySize, m.BinarySHA256 = int64(len(binary)), hex.EncodeToString(b[:])
			raw, e := m.Encode()
			if e != nil {
				t.Fatal(e)
			}
			sig := f.sign(t, raw)
			script, e := release.RenderBootstrap(scripts.POSIX(), f.policy, f.want)
			if e != nil {
				t.Fatal(e)
			}
			write(t, f.script, script)
			var requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/manifest":
					w.Write(raw)
				case "/signature":
					w.Write(sig)
				case "/" + m.Asset:
					requests.Add(1)
					w.Write(archive.Bytes())
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			cert := filepath.Join(f.dir, "test-ca.pem")
			write(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
			root := privateRoot(t)
			for range 2 {
				cmd := exec.CommandContext(t.Context(), "/bin/sh", f.script, "--download", srv.URL, "cached", root, "host")
				cmd.Env = append(os.Environ(), "CURL_CA_BUNDLE="+cert)
				if got, e := cmd.CombinedOutput(); e != nil || string(got) != name {
					t.Fatalf("client %q: %v %q", name, e, got)
				}
			}
			if requests.Load() != 1 {
				t.Fatalf("ZIP fetched %d times", requests.Load())
			}
			if e := cache.Clean(t.Context(), root); e != nil {
				t.Fatal(e)
			}
			if _, e := os.Stat(filepath.Join(root, cache.Key(m))); !os.IsNotExist(e) {
				t.Fatal("cache cleanup failed")
			}
		})
	}
}
