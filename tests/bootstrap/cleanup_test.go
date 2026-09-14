package bootstrap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/pem"
	cache "github.com/ZaneL1u/share-your-terminal/internal/bootstrap"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestP05CleanupOwnedOrphansAndUnknownRetention(t *testing.T) {
	root := privateRoot(t)
	for _, n := range []string{".stage-orphan", ".run-orphan"} {
		p := filepath.Join(root, n)
		if e := controller.PrivateDirectory(p); e != nil {
			t.Fatal(e)
		}
		if e := controller.WritePrivate(filepath.Join(p, "owner"), []byte("syt-cache-v1\n")); e != nil {
			t.Fatal(e)
		}
		if e := controller.WritePrivate(filepath.Join(p, "syt"), []byte("synthetic")); e != nil {
			t.Fatal(e)
		}
	}
	if e := cache.Clean(t.Context(), root); e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{".stage-orphan", ".run-orphan"} {
		if _, e := os.Lstat(filepath.Join(root, n)); !os.IsNotExist(e) {
			t.Fatal("orphan retained")
		}
	}
	foreign := filepath.Join(root, "not-owned")
	if e := controller.PrivateDirectory(foreign); e != nil {
		t.Fatal(e)
	}
	if e := controller.WritePrivate(filepath.Join(foreign, "private-data"), []byte("must retain")); e != nil {
		t.Fatal(e)
	}
	if e := cache.Clean(t.Context(), root); e == nil {
		t.Fatal("unknown content silently accepted")
	}
	if b, e := os.ReadFile(filepath.Join(foreign, "private-data")); e != nil || string(b) != "must retain" {
		t.Fatal("foreign data modified")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := cache.Clean(ctx, root); e == nil {
		t.Fatal("cancelled cleanup succeeded")
	}
	if e := cache.Clean(t.Context(), filepath.Join(root, "absent")); e != nil {
		t.Fatal("absent cache")
	}
}
func TestP05CacheLeaseObservedReplacementAndSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	} // Actual Windows handle and occupied-image assertions belong to native case.
	f, _ := cacheFixture(t)
	sig := f.sign(t, f.raw)
	root := privateRoot(t)
	src := cache.CopySource(filepath.Join(f.dir, "candidate"), f.manifest)
	// Source resides under a canonical path; the API rejects symlink ancestors.
	p, e := filepath.EvalSymlinks(filepath.Join(f.dir, "candidate"))
	if e != nil {
		t.Fatal(e)
	}
	src = cache.CopySource(p, f.manifest)
	a, e := cache.Acquire(t.Context(), root, "cached", f.raw, sig, f.policy, f.want, src, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	old := a.Path + ".old"
	if e = os.Rename(a.Path, old); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(old, a.Path); e != nil {
		t.Fatal(e)
	}
	if e = a.Check(f.manifest); e == nil {
		t.Fatal("binary symlink/replacement accepted")
	}
	if e = cache.Clean(t.Context(), root); e != nil {
		t.Fatal("active lease cleaner")
	}
	if _, e = os.Lstat(old); e != nil {
		t.Fatal("active binary removed")
	}
	if e = os.Remove(a.Path); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(old, a.Path); e != nil {
		t.Fatal(e)
	}
	dir := filepath.Dir(a.Path)
	replacement := dir + "-old"
	if e = os.Rename(dir, replacement); e != nil {
		t.Fatal(e)
	}
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	if e = a.Check(f.manifest); e == nil {
		t.Fatal("directory inode replacement accepted")
	}
	os.Remove(dir)
	os.Rename(replacement, dir)
}

func TestP05CleanupShellRetainsWhenDownloadBusy(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	f, asset := cacheFixture(t)
	sig := f.sign(t, f.raw)
	root := privateRoot(t)
	held, releaseGET := make(chan struct{}), make(chan struct{})
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest":
			w.Write(f.raw)
		case "/signature":
			w.Write(sig)
		case "/syt.tar.gz":
			if hits.Add(1) == 2 {
				close(held)
				<-releaseGET
			}
			w.Write(asset)
		}
	}))
	defer server.Close()
	cert := filepath.Join(t.TempDir(), "fixture-ca.pem")
	write(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	type launch struct {
		cmd    *exec.Cmd
		stdin  io.WriteCloser
		out    *bufio.Reader
		stderr bytes.Buffer
	}
	start := func(mode string) *launch {
		c := exec.Command("/bin/sh", f.script, "--download", server.URL, mode, root, "host")
		c.Env = append(os.Environ(), "CURL_CA_BUNDLE="+cert)
		in, e := c.StdinPipe()
		if e != nil {
			t.Fatal(e)
		}
		out, e := c.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		p := &launch{cmd: c, stdin: in, out: bufio.NewReader(out)}
		c.Stderr = &p.stderr
		if e = c.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Process.Kill() })
		return p
	}
	first := start("ephemeral")
	if line, e := first.out.ReadString('\n'); e != nil || line != "READY\n" {
		t.Fatal("first child barrier", line, e)
	}
	second := start("cached")
	released := false
	defer func() {
		if !released {
			close(releaseGET)
		}
	}()
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("second download barrier")
	}
	io.WriteString(first.stdin, "stop\n")
	first.stdin.Close()
	done := make(chan error, 1)
	go func() { _, _ = io.ReadAll(first.out); done <- first.cmd.Wait() }()
	select {
	case e := <-done:
		if e == nil || !strings.Contains(first.stderr.String(), "cleanup incomplete") {
			t.Fatal("busy ephemeral cleanup not reported", e, first.stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("busy cleanup waited for download")
	}
	entries, e := os.ReadDir(root)
	if e != nil {
		t.Fatal(e)
	}
	retained := false
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".run-") {
			retained = true
		}
	}
	if !retained {
		t.Fatal("busy cleanup deleted owned run")
	}
	close(releaseGET)
	released = true
	if line, e := second.out.ReadString('\n'); e != nil || line != "READY\n" {
		t.Fatal("second child barrier", line, e)
	}
	io.WriteString(second.stdin, "stop\n")
	second.stdin.Close()
	io.ReadAll(second.out)
	e = second.cmd.Wait()
	exit, ok := e.(*exec.ExitError)
	if !ok || exit.ExitCode() != 7 {
		t.Fatal("second child status", e)
	}
	if e = cache.Clean(t.Context(), root); e != nil {
		t.Fatal("retained orphan cleanup", e)
	}
}
