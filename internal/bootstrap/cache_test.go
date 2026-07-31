package bootstrap

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEphemeralCloseRetainsAssetWhenDownloadBusy(t *testing.T) {
	parent, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(parent, "owned")
	if e = controller.PrivateDirectory(root); e != nil {
		t.Fatal(e)
	}
	m := manifestForBytes("syt", []byte("exe"), []byte("exe"))
	if m.OS == "windows" {
		m.Asset = "syt.exe"
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	p := release.PublisherPolicy{Publisher: m.Publisher, Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	w := release.Expectation{Version: m.Version, OS: m.OS, Arch: m.Arch, Asset: m.Asset}
	raw, e := m.Encode()
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(raw)
	sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if e != nil {
		t.Fatal(e)
	}
	source := func(_ context.Context, f *os.File) error { _, e := f.Write([]byte("exe")); return e }
	a, e := Acquire(t.Context(), root, "ephemeral", raw, sig, p, w, source, 0)
	if e != nil {
		t.Fatal(e)
	}
	entered, releaseSource := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		b, e := Acquire(t.Context(), root, "cached", raw, sig, p, w, func(ctx context.Context, f *os.File) error { close(entered); <-releaseSource; return source(ctx, f) }, 0)
		if b != nil {
			b.Close()
		}
		done <- e
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("download lock barrier")
	}
	start := time.Now()
	e = a.Close()
	elapsed := time.Since(start)
	close(releaseSource)
	if e != ErrCleanup || elapsed > time.Second {
		t.Fatalf("close did not retain promptly: %v %s", e, elapsed)
	}
	if _, e = os.Stat(a.Path); e != nil {
		t.Fatal("busy cleanup deleted owned asset")
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if e = Clean(t.Context(), root); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(a.Path); !os.IsNotExist(e) {
		t.Fatal("later cleanup retained orphan")
	}
}
