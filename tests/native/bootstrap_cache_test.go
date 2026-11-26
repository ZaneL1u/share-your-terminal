package native_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	cache "github.com/ZaneL1u/share-your-terminal/internal/bootstrap"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

type nativeCacheFixture struct {
	root     string
	raw, sig []byte
	p        release.PublisherPolicy
	w        release.Expectation
	m        release.Manifest
	source   cache.Source
}

func nativeCache(t *testing.T) nativeCacheFixture {
	t.Helper()
	parent, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(parent, "owned")
	if e = controller.PrivateDirectory(root); e != nil {
		t.Fatal(e)
	}
	path, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(b)
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	p := release.PublisherPolicy{Publisher: "test-native-cache", Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	asset := "syt"
	if runtime.GOOS == "windows" {
		asset = "syt.exe"
	}
	w := release.Expectation{Version: "1.2.3-test", OS: runtime.GOOS, Arch: runtime.GOARCH, Asset: asset}
	m := release.Manifest{Publisher: p.Publisher, Version: w.Version, OS: w.OS, Arch: w.Arch, Asset: asset, Size: int64(len(b)), SHA256: hex.EncodeToString(h[:]), BinarySize: int64(len(b)), BinarySHA256: hex.EncodeToString(h[:])}
	raw, e := m.Encode()
	if e != nil {
		t.Fatal(e)
	}
	rh := sha256.Sum256(raw)
	sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, rh[:])
	if e != nil {
		t.Fatal(e)
	}
	return nativeCacheFixture{root, raw, sig, p, w, m, func(ctx context.Context, f *os.File) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, e := f.Write(b)
		return e
	}}
}
func (f nativeCacheFixture) acquire(t *testing.T, mode string) *cache.Asset {
	t.Helper()
	a, e := cache.Acquire(t.Context(), f.root, mode, f.raw, f.sig, f.p, f.w, f.source, 0)
	if e != nil {
		t.Fatal(e)
	}
	return a
}

type cacheReadyWriter struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	ready chan struct{}
	once  sync.Once
}

func (w *cacheReadyWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, _ := w.buf.Write(b)
	if strings.Contains(w.buf.String(), "READY\n") {
		w.once.Do(func() { close(w.ready) })
	}
	return n, nil
}
func (w *cacheReadyWriter) String() string { w.mu.Lock(); defer w.mu.Unlock(); return w.buf.String() }
func TestP05NativeCacheLease(t *testing.T) {
	switch os.Getenv("SYT_P05_NATIVE_CACHE_HELPER") {
	case "child":
		fmt.Print("READY\n")
		var line string
		fmt.Fscanln(os.Stdin, &line)
		fmt.Print("OUT")
		fmt.Fprint(os.Stderr, "ERR")
		os.Exit(7)
	case "clean":
		if cache.Clean(context.Background(), os.Getenv("SYT_P05_NATIVE_CACHE_ROOT")) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	f := nativeCache(t)
	a := f.acquire(t, "cached")
	second := f.acquire(t, "cached")
	if a.Path != second.Path {
		t.Fatal("identity differs")
	}
	second.Close()
	t.Setenv("SYT_P05_NATIVE_CACHE_HELPER", "child")
	input, writer := io.Pipe()
	defer input.Close()
	defer writer.Close()
	out := &cacheReadyWriter{ready: make(chan struct{})}
	var stderr bytes.Buffer
	type result struct {
		code int
		e    error
	}
	done := make(chan result, 1)
	go func() {
		code, e := cache.Run(t.Context(), a, f.m, []string{"-test.run=^TestP05NativeCacheLease$"}, input, out, &stderr)
		done <- result{code, e}
	}()
	select {
	case <-out.ready:
	case <-time.After(10 * time.Second):
		t.Fatal("actual cached binary absent")
	}
	c := exec.Command(os.Args[0], "-test.run=^TestP05NativeCacheLease$")
	c.Env = append(os.Environ(), "SYT_P05_NATIVE_CACHE_HELPER=clean", "SYT_P05_NATIVE_CACHE_ROOT="+f.root)
	if b, e := c.CombinedOutput(); e != nil {
		t.Fatalf("cross-process cleanup %v %q", e, b)
	}
	if _, e := os.Stat(a.Path); e != nil {
		t.Fatal("active binary removed")
	}
	nativeOccupiedAssertion(t, a.Path)
	io.WriteString(writer, "stop\n")
	writer.Close()
	select {
	case r := <-done:
		if r.code != 7 || r.e != nil || out.String() != "READY\nOUT" || stderr.String() != "ERR" {
			t.Fatalf("exact output/exit: %+v %q %q", r, out.String(), stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("actual child did not Wait")
	}
	if e := cache.Clean(t.Context(), f.root); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(a.Path); !os.IsNotExist(e) {
		t.Fatal("inactive binary retained")
	}
}
func TestP05NativeCleanup(t *testing.T) {
	if os.Getenv("SYT_P05_NATIVE_CLEANUP_HELPER") == "1" {
		fmt.Print("READY\n")
		var s string
		fmt.Fscanln(os.Stdin, &s)
		os.Exit(0)
	}
	f := nativeCache(t)
	a := f.acquire(t, "ephemeral")
	path := a.Path
	t.Setenv("SYT_P05_NATIVE_CLEANUP_HELPER", "1")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := &cacheReadyWriter{ready: make(chan struct{})}
	input, writer := io.Pipe()
	defer input.Close()
	defer writer.Close()
	done := make(chan error, 1)
	go func() {
		_, e := cache.Run(ctx, a, f.m, []string{"-test.run=^TestP05NativeCleanup$"}, input, out, io.Discard)
		done <- e
	}()
	select {
	case <-out.ready:
	case <-time.After(10 * time.Second):
		t.Fatal("ephemeral child absent")
	}
	cancel()
	input.Close()
	writer.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled child not joined")
	}
	if _, e := os.Stat(filepath.Dir(path)); !os.IsNotExist(e) {
		t.Fatal("owned ephemeral residue")
	}
	if e := cache.Clean(t.Context(), filepath.Join(f.root, "absent")); e != nil {
		t.Fatal("absent cleanup")
	}
}
