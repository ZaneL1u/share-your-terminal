//go:build darwin || linux

package admin

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestP07BootstrapSocket(t *testing.T) {
	t.Logf("P07_NATIVE_ENV os=%s arch=%s go=%s elevated=%t", runtime.GOOS, runtime.GOARCH, runtime.Version(), os.Geteuid() == 0)
	ctx := context.Background()
	t.Run("claim-once", func(t *testing.T) {
		s, path := fixture(t)
		a, e := Open(ctx, s)
		if e != nil {
			t.Fatal(e)
		}
		defer a.Close()
		endpoint := filepath.Join(filepath.Dir(path), "claim.sock")
		server, e := StartEndpoint(ctx, endpoint, a)
		if e != nil {
			t.Fatal(e)
		}
		defer server.Close()
		if _, e = StartEndpoint(ctx, endpoint, a); e == nil {
			t.Fatal("endpoint replaced")
		}
		password, e := RequestClaim(ctx, endpoint)
		if e != nil || a.Verify(ctx, password) != nil {
			t.Fatal("native claim", e)
		}
		if _, e = RequestClaim(ctx, endpoint); e == nil {
			t.Fatal("repeated claim")
		}
		raw, _ := os.ReadFile(path)
		if strings.Contains(string(raw), password) {
			t.Fatal("plaintext persisted")
		}
	})
	t.Run("stale-spoof-permissions", func(t *testing.T) {
		s, path := fixture(t)
		a, e := Open(ctx, s)
		if e != nil {
			t.Fatal(e)
		}
		defer a.Close()
		endpoint := filepath.Join(filepath.Dir(path), "claim.sock")
		if e = os.WriteFile(endpoint, []byte("unrelated"), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = StartEndpoint(ctx, endpoint, a); e == nil {
			t.Fatal("stale overwritten")
		}
		if _, e = RequestClaim(ctx, endpoint); e == nil {
			t.Fatal("non-socket accepted")
		}
		os.Remove(endpoint)
		server, e := StartEndpoint(ctx, endpoint, a)
		if e != nil {
			t.Fatal(e)
		}
		defer server.Close()
		os.Chmod(endpoint, 0666)
		if _, e = RequestClaim(ctx, endpoint); e == nil {
			t.Fatal("unsafe socket")
		}
	})
	t.Run("partial-read", func(t *testing.T) {
		base, e := os.MkdirTemp("", "syt-ad-")
		if e != nil {
			t.Fatal(e)
		}
		defer os.RemoveAll(base)
		dir := filepath.Join(base, "private")
		if e := controller.PrivateDirectory(dir); e != nil {
			t.Fatal(e)
		}
		path := filepath.Join(dir, "partial.sock")
		l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		if e = os.Chmod(path, 0600); e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		password, e := RandomPassword()
		if e != nil {
			t.Fatal(e)
		}
		go func() {
			c, e := l.AcceptUnix()
			if e != nil {
				done <- e
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			var b [1]byte
			_, e = c.Read(b[:])
			if e == nil {
				for _, v := range append([]byte{1}, []byte(password)...) {
					if _, e = c.Write([]byte{v}); e != nil {
						break
					}
				}
			}
			done <- e
		}()
		got, e := RequestClaim(ctx, path)
		if e != nil || got != password {
			t.Fatal("partial response", e)
		}
		if e = <-done; e != nil {
			t.Fatal(e)
		}
	})
	t.Run("cancel-cleanup", func(t *testing.T) {
		s, path := fixture(t)
		a, e := Open(ctx, s)
		if e != nil {
			t.Fatal(e)
		}
		defer a.Close()
		endpoint := filepath.Join(filepath.Dir(path), "claim.sock")
		server, e := StartEndpoint(ctx, endpoint, a)
		if e != nil {
			t.Fatal(e)
		}
		conn, e := net.Dial("unix", endpoint)
		if e != nil {
			server.Close()
			t.Fatal(e)
		}
		defer conn.Close()
		done := make(chan struct{})
		go func() { server.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("close did not join")
		}
		server.Close()
		if _, e = os.Lstat(endpoint); !os.IsNotExist(e) {
			t.Fatal("socket residue")
		}
		if _, e = a.Claim(ctx); e != nil {
			t.Fatal("partial request consumed secret")
		}
	})
}
