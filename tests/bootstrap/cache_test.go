package bootstrap

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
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

	cache "github.com/ZaneL1u/share-your-terminal/internal/bootstrap"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

func cacheFixture(t *testing.T) (fixture, []byte) {
	t.Helper()
	f := newFixture(t)
	binary := []byte("#!/bin/sh\nprintf 'READY\\n'\nread x\nprintf 'OUT'\nprintf 'ERR' >&2\nexit 7\n")
	h := sha256.Sum256(binary)
	f.manifest.BinarySize = int64(len(binary))
	f.manifest.BinarySHA256 = hex.EncodeToString(h[:])
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	if e := tw.WriteHeader(&tar.Header{Name: "syt", Size: int64(len(binary)), Mode: 0700}); e != nil {
		t.Fatal(e)
	}
	tw.Write(binary)
	tw.Close()
	gz.Close()
	h = sha256.Sum256(b.Bytes())
	f.manifest.Size = int64(b.Len())
	f.manifest.SHA256 = hex.EncodeToString(h[:])
	raw, e := f.manifest.Encode()
	if e != nil {
		t.Fatal(e)
	}
	f.raw = raw
	write(t, filepath.Join(f.dir, "candidate"), binary)
	return f, b.Bytes()
}
func privateRoot(t *testing.T) string {
	t.Helper()
	p, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	p = filepath.Join(p, "owned")
	if e = controller.PrivateDirectory(p); e != nil {
		t.Fatal(e)
	}
	return p
}

func TestP05CacheLease(t *testing.T) {
	f, archive := cacheFixture(t)
	sig := f.sign(t, f.raw)
	t.Run("reverify-and-active-cleanup", func(t *testing.T) {
		classify := func(e error) string {
			switch {
			case errors.Is(e, cache.ErrTrust):
				return "trust"
			case errors.Is(e, cache.ErrPath):
				return "path"
			case errors.Is(e, cache.ErrBusy):
				return "busy"
			case errors.Is(e, cache.ErrCleanup):
				return "cleanup"
			case errors.Is(e, context.Canceled):
				return "cancelled"
			case errors.Is(e, context.DeadlineExceeded):
				return "deadline"
			case errors.Is(e, os.ErrPermission):
				return "permission"
			case errors.Is(e, os.ErrNotExist):
				return "not-exist"
			default:
				return "other"
			}
		}
		step := func(name string, check func(*testing.T) error) {
			t.Helper()
			if !t.Run(name, func(s *testing.T) {
				if e := check(s); e != nil {
					s.Run("error-"+classify(e), func(c *testing.T) { c.Fatal("cache step rejected") })
				}
			}) {
				t.FailNow()
			}
		}
		keep := func(asset *cache.Asset) {
			t.Cleanup(func() {
				if e := asset.Close(); e != nil {
					t.Errorf("lease cleanup rejected: class=%s", classify(e))
				}
			})
		}
		var root string
		step("root-create", func(*testing.T) error {
			p, e := filepath.EvalSymlinks(t.TempDir())
			if e != nil {
				return e
			}
			root = filepath.Join(p, "owned")
			return controller.PrivateDirectory(root)
		})
		calls := 0
		source := func(ctx context.Context, out *os.File) error {
			calls++
			b, e := os.ReadFile(filepath.Join(f.dir, "candidate"))
			if e != nil {
				return e
			}
			_, e = out.Write(b)
			return e
		}
		var first, second, republished *cache.Asset
		acquire := func(asset **cache.Asset) error {
			a, e := cache.Acquire(t.Context(), root, "cached", f.raw, sig, f.policy, f.want, source, 0)
			if a != nil {
				keep(a)
			}
			*asset = a
			return e
		}
		step("acquire-cold", func(*testing.T) error { return acquire(&first) })
		step("acquire-warm", func(*testing.T) error { return acquire(&second) })
		step("warm-reuse", func(s *testing.T) error {
			if calls != 1 || first.Path != second.Path {
				s.Fatal("warm cache redownloaded")
			}
			return nil
		})
		step("clean-active", func(*testing.T) error { return cache.Clean(t.Context(), root) })
		step("active-retained", func(*testing.T) error { _, e := os.Stat(first.Path); return e })
		step("close-first", func(*testing.T) error { return first.Close() })
		step("close-second", func(*testing.T) error { return second.Close() })
		step("clean-inactive", func(*testing.T) error { return cache.Clean(t.Context(), root) })
		step("inactive-removed", func(s *testing.T) error {
			_, e := os.Stat(first.Path)
			if e == nil {
				s.Fatal("inactive retained")
			}
			if !errors.Is(e, os.ErrNotExist) {
				return e
			}
			return nil
		})
		step("acquire-republish", func(*testing.T) error { return acquire(&republished) })
		step("close-republish", func(*testing.T) error { return republished.Close() })
		step("tamper-write", func(*testing.T) error { return os.WriteFile(republished.Path, []byte("tampered"), 0700) })
		step("tamper-rejected", func(s *testing.T) error {
			a, e := cache.Acquire(t.Context(), root, "cached", f.raw, sig, f.policy, f.want, source, 0)
			if a != nil {
				keep(a)
			}
			if e == nil {
				s.Fatal("corrupt cache executed")
			}
			return nil
		})
	})
	if runtime.GOOS != "windows" {
		t.Run("root-and-leaf-identities", func(t *testing.T) {
			root := privateRoot(t)
			link := filepath.Join(root, "link")
			if e := os.Symlink(root, link); e != nil {
				t.Fatal(e)
			}
			if _, e := cache.Acquire(t.Context(), link, "cached", f.raw, sig, f.policy, f.want, nil, 0); e == nil {
				t.Fatal("root symlink accepted")
			}
			if e := os.Chmod(root, 0777); e != nil {
				t.Fatal(e)
			}
			if _, e := cache.Acquire(t.Context(), root, "cached", f.raw, sig, f.policy, f.want, nil, 0); e == nil {
				t.Fatal("unsafe root accepted")
			}
			os.Chmod(root, 0700)
		})
	}
	if runtime.GOOS == "windows" {
		return
	} // Windows actual launcher/locks are asserted by native Windows cases.
	t.Run("native-shell-cold-concurrent-download-once-wait", func(t *testing.T) {
		var downloads atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/manifest":
				w.Write(f.raw)
			case "/signature":
				w.Write(sig)
			case "/syt.tar.gz":
				downloads.Add(1)
				w.Write(archive)
			default:
				w.WriteHeader(404)
			}
		}))
		defer server.Close()
		cert := filepath.Join(f.dir, "fixture-ca.pem")
		write(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
		root := privateRoot(t)
		type running struct {
			cmd    *exec.Cmd
			input  io.WriteCloser
			output *bufio.Reader
			err    bytes.Buffer
		}
		launches := make([]*running, 3)
		for i := range launches {
			c := exec.Command("/bin/sh", f.script, "--download", server.URL, "cached", root, "host", "--yes")
			c.Env = append(os.Environ(), "PATH=/usr/bin:/bin", "CURL_CA_BUNDLE="+cert)
			stdin, e := c.StdinPipe()
			if e != nil {
				t.Fatal(e)
			}
			stdout, e := c.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			r := &running{cmd: c, input: stdin, output: bufio.NewReader(stdout)}
			c.Stderr = &r.err
			launches[i] = r
			if e = c.Start(); e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { c.Process.Kill() })
		}
		ready := make(chan error, 3)
		for _, r := range launches {
			go func(r *running) {
				line, e := r.output.ReadString('\n')
				if e == nil && line != "READY\n" {
					e = io.ErrUnexpectedEOF
				}
				ready <- e
			}(r)
		}
		for range launches {
			select {
			case e := <-ready:
				if e != nil {
					for _, r := range launches {
						t.Log(r.err.String())
					}
					t.Fatal(e)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("cold concurrent launch barrier")
			}
		}
		if downloads.Load() != 1 {
			t.Fatalf("cold downloads=%d", downloads.Load())
		}
		if e := cache.Clean(t.Context(), root); e != nil {
			t.Fatal(e)
		}
		path := filepath.Join(root, cache.Key(f.manifest), "syt")
		if _, e := os.Stat(path); e != nil {
			t.Fatal("shell lease not held")
		}
		for _, r := range launches {
			io.WriteString(r.input, "stop\n")
			r.input.Close()
			rest, e := io.ReadAll(r.output)
			if e != nil {
				t.Fatal(e)
			}
			e = r.cmd.Wait()
			x, ok := e.(*exec.ExitError)
			if !ok || x.ExitCode() != 7 || string(rest) != "OUT" || r.err.String() != "ERR" {
				t.Fatalf("child exact exit/streams: %v %q %q", e, rest, r.err.String())
			}
		}
		if e := cache.Clean(t.Context(), root); e != nil {
			t.Fatal(e)
		}
		if _, e := os.Stat(path); !os.IsNotExist(e) {
			t.Fatal("shell lease retained after Wait")
		}
	})
}

func TestP05CacheLeaseCancelledAcquire(t *testing.T) {
	f, _ := cacheFixture(t)
	sig := f.sign(t, f.raw)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	_, e := cache.Acquire(ctx, privateRoot(t), "cached", f.raw, sig, f.policy, f.want, func(context.Context, *os.File) error { called = true; return nil }, 0)
	if e == nil || called {
		t.Fatal("cancel did not prevent source")
	}
}

func testNetworkRetry(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	} // Windows transport is native PowerShell, not shell.
	f, archive := cacheFixture(t)
	sig := f.sign(t, f.raw)
	for _, kind := range []string{"transient-then-valid", "persistent-server-failure", "interrupted-body"} {
		t.Run(kind, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/manifest":
					w.Write(f.raw)
				case "/signature":
					w.Write(sig)
				case "/syt.tar.gz":
					n := hits.Add(1)
					if kind == "persistent-server-failure" || kind == "transient-then-valid" && n < 3 {
						w.WriteHeader(503)
						return
					}
					if kind == "interrupted-body" {
						w.Header().Set("Content-Length", fmt.Sprint(len(archive)))
						w.Write(archive[:len(archive)/2])
						return
					}
					w.Write(archive)
				default:
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			cert := filepath.Join(t.TempDir(), "fixture-ca.pem")
			write(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/sh", f.script, "--download", server.URL, "cached", privateRoot(t), "host")
			cmd.Env = append(os.Environ(), "PATH=/usr/bin:/bin", "CURL_CA_BUNDLE="+cert)
			cmd.Stdin = strings.NewReader("stop\n")
			var out, errout bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &errout
			e := cmd.Run()
			if hits.Load() != 3 {
				t.Fatalf("GET attempts=%d for %s", hits.Load(), kind)
			}
			if kind == "transient-then-valid" {
				x, ok := e.(*exec.ExitError)
				if !ok || x.ExitCode() != 7 || out.String() != "READY\nOUT" || errout.String() != "ERR" {
					t.Fatalf("retry success exact streams %v %q %q", e, out.String(), errout.String())
				}
			} else if e == nil || strings.Contains(out.String(), "READY") {
				t.Fatal("failed/interrupted bytes executed")
			}
			if ctx.Err() != nil {
				t.Fatal("bounded retry exceeded fixture budget")
			}
		})
	}
	t.Run("cancellation-during-asset", func(t *testing.T) {
		started := make(chan struct{})
		joined := make(chan struct{})
		var hits atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/manifest":
				w.Write(f.raw)
			case "/signature":
				w.Write(sig)
			case "/syt.tar.gz":
				hits.Add(1)
				close(started)
				<-r.Context().Done()
				close(joined)
			}
		}))
		defer server.Close()
		cert := filepath.Join(t.TempDir(), "fixture-ca.pem")
		write(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
		cmd := exec.Command("/bin/sh", f.script, "--download", server.URL, "cached", privateRoot(t), "host")
		cmd.Env = append(os.Environ(), "PATH=/usr/bin:/bin", "CURL_CA_BUNDLE="+cert)
		var out, errout bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errout
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		defer cmd.Process.Kill()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-started:
		case <-time.After(10 * time.Second):
			t.Fatal("asset GET barrier")
		}
		if e := cmd.Process.Signal(os.Interrupt); e != nil {
			t.Fatal(e)
		}
		select {
		case e := <-done:
			if e == nil || out.Len() != 0 {
				t.Fatal("cancel executed")
			}
		case <-time.After(7 * time.Second):
			t.Fatal("cancelled supervisor not joined")
		}
		select {
		case <-joined:
		case <-time.After(3 * time.Second):
			t.Fatal("cancelled GET not joined")
		}
		if hits.Load() != 1 {
			t.Fatal("cancel retried GET")
		}
	})
}

func testArchiveBound(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	f, valid := cacheFixture(t)
	binary, e := os.ReadFile(filepath.Join(f.dir, "candidate"))
	if e != nil {
		t.Fatal(e)
	}
	var bomb bytes.Buffer
	gz := gzip.NewWriter(&bomb)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "syt", Size: 8 << 20, Mode: 0700})
	tw.Write(bytes.Repeat([]byte{0}, 8<<20))
	tw.Close()
	gz.Close()
	badCRC := append([]byte(nil), valid...)
	badCRC[len(badCRC)-8] ^= 0x80
	var extra bytes.Buffer
	gz = gzip.NewWriter(&extra)
	tw = tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "syt", Size: int64(len(binary)), Mode: 0700})
	tw.Write(binary)
	tw.WriteHeader(&tar.Header{Name: "extra", Mode: 0600})
	tw.Close()
	gz.Close()
	for name, asset := range map[string][]byte{"small-binary-expanded-bomb": bomb.Bytes(), "bad-gzip-CRC": badCRC, "truncated-gzip": valid[:len(valid)-6], "extra-entry": extra.Bytes()} {
		t.Run(name, func(t *testing.T) {
			m := f.manifest
			h := sha256.Sum256(asset)
			m.Size = int64(len(asset))
			m.SHA256 = hex.EncodeToString(h[:])
			raw, e := m.Encode()
			if e != nil {
				t.Fatal(e)
			}
			sig := f.sign(t, raw)
			var hits atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/manifest":
					w.Write(raw)
				case "/signature":
					w.Write(sig)
				case "/syt.tar.gz":
					hits.Add(1)
					w.Write(asset)
				}
			}))
			defer server.Close()
			cert := filepath.Join(t.TempDir(), "fixture-ca.pem")
			write(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/sh", f.script, "--download", server.URL, "cached", privateRoot(t), "host")
			cmd.Env = append(os.Environ(), "CURL_CA_BUNDLE="+cert)
			cmd.Stdin = strings.NewReader("stop\n")
			out, e := cmd.CombinedOutput()
			if e == nil || strings.Contains(string(out), "READY") || hits.Load() != 1 || ctx.Err() != nil {
				t.Fatalf("unsupported signed archive was not bounded/refused: %v hits%d %q", e, hits.Load(), out)
			}
		})
	}
}

func testShellLocale(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	f := newFixture(t)
	path, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	binary, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	f.want.Asset = "syt"
	f.manifest.Asset = "syt"
	h := sha256.Sum256(binary)
	f.manifest.Size = int64(len(binary))
	f.manifest.BinarySize = int64(len(binary))
	f.manifest.SHA256 = hex.EncodeToString(h[:])
	f.manifest.BinarySHA256 = f.manifest.SHA256
	f.raw, e = f.manifest.Encode()
	if e != nil {
		t.Fatal(e)
	}
	sig := f.sign(t, f.raw)
	tpl, e := os.ReadFile(filepath.Join(bootstrapSource(t), "scripts", "bootstrap", "bootstrap.sh"))
	if e != nil {
		t.Fatal(e)
	}
	rendered, e := release.RenderBootstrap(tpl, f.policy, f.want)
	if e != nil {
		t.Fatal(e)
	}
	write(t, f.script, rendered)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest":
			w.Write(f.raw)
		case "/signature":
			w.Write(sig)
		case "/syt":
			w.Write(binary)
		}
	}))
	defer server.Close()
	cert := filepath.Join(t.TempDir(), "fixture-ca.pem")
	write(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	root := privateRoot(t)
	for _, tc := range []struct {
		name, all, messages, lang, override, want string
		wrapper                                   bool
		present                                   bool
	}{
		{name: "local-pin-wrapper-zh-CN-auto", wrapper: true, all: "zh_CN.UTF-8", lang: "en_US.UTF-8", want: "zh-CN|true|zh_CN.UTF-8||en_US.UTF-8", present: true},
		{name: "caller-zh-CN-auto", all: "zh_CN.UTF-8", lang: "en_US.UTF-8", want: "zh-CN|true|zh_CN.UTF-8||en_US.UTF-8", present: true},
		{name: "explicit-English-override", all: "zh_CN.UTF-8", lang: "en_US.UTF-8", override: "en", want: "en|true|zh_CN.UTF-8||en_US.UTF-8", present: true},
		{name: "explicit-Chinese-override", all: "C", lang: "en_US.UTF-8", override: "zh-CN", want: "zh-CN|true|C||en_US.UTF-8", present: true},
		{name: "unset-all-preserves-messages", messages: "zh_CN.UTF-8", lang: "en_US.UTF-8", want: "zh-CN|false||zh_CN.UTF-8|en_US.UTF-8"},
		{name: "empty-all-preserves-messages", messages: "zh_CN.UTF-8", lang: "en_US.UTF-8", want: "zh-CN|true||zh_CN.UTF-8|en_US.UTF-8", present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{f.script, "--download", server.URL, "cached", root, "-test.run=^TestP05Consent$", "--", "host"}
			if tc.override != "" {
				args = append(args, "--lang", tc.override)
			}
			if tc.wrapper {
				digest := sha256.Sum256(rendered)
				args = append([]string{filepath.Join(bootstrapSource(t), "scripts", "bootstrap", "launch.sh"), f.script, hex.EncodeToString(digest[:])}, args[1:]...)
			}
			cmd := exec.Command("/bin/sh", args...)
			for _, v := range os.Environ() {
				if !strings.HasPrefix(v, "LC_ALL=") && !strings.HasPrefix(v, "LC_MESSAGES=") && !strings.HasPrefix(v, "LANG=") {
					cmd.Env = append(cmd.Env, v)
				}
			}
			cmd.Env = append(cmd.Env, "SYT_P05_CONSENT_LOCALE_CHILD=1", "CURL_CA_BUNDLE="+cert, "LC_MESSAGES="+tc.messages, "LANG="+tc.lang)
			if tc.present {
				cmd.Env = append(cmd.Env, "LC_ALL="+tc.all)
			}
			var out, errout bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &errout
			if e := cmd.Run(); e != nil || out.String() != tc.want || errout.Len() != 0 {
				t.Fatalf("supervised locale exact output %v %q %q want%q", e, out.String(), errout.String(), tc.want)
			}
		})
	}
	if e := cache.Clean(t.Context(), root); e != nil {
		t.Fatal(e)
	}
}
