//go:build !windows

package bootstrap

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"github.com/creack/pty"
)

// onelineReporter stands in for syt: it reports its argv and whether its stdin
// is a terminal, then exits 7. It needs no network or consent.
const onelineReporter = `package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	info, err := os.Stdin.Stat()
	tty := err == nil && info.Mode()&os.ModeCharDevice != 0
	b, _ := json.Marshal(os.Args[1:])
	fmt.Printf("SYT-ARGS %s\nSYT-STDIN-TTY %v\n", b, tty)
	os.Exit(7)
}
`

// TestP09OneLineMacEndToEnd runs `curl -fsSL ORIGIN/mac | sh` for real against
// a TLS test platform: the piped script writes the pinned bootstrap, which
// downloads the signed manifest and asset from the platform, verifies them
// with the system openssl and only then runs the program with the terminal,
// not the pipe, as stdin. A tampered asset and a missing terminal both stop
// before the program runs.
func TestP09OneLineMacEndToEnd(t *testing.T) {
	for _, tool := range []string{"/usr/bin/curl", "perl", "openssl"} {
		if _, e := exec.LookPath(tool); e != nil {
			t.Skip("bootstrap tool unavailable:", tool)
		}
	}
	work, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	source := filepath.Join(work, "reporter.go")
	write(t, source, []byte(onelineReporter))
	binary := filepath.Join(work, "reporter")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, source)
	build.Env = append(os.Environ(), "GO111MODULE=off", "CGO_ENABLED=0")
	if b, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build reporter: %v %s", e, b)
	}
	program, e := os.ReadFile(binary)
	if e != nil {
		t.Fatal(e)
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	id := runtime.GOOS + "-" + runtime.GOARCH
	dir := onelineRelease(t, key, "1.2.3-test", map[string][]byte{id: program})
	set, e := release.LoadReleaseDirectory(dir)
	if e != nil {
		t.Fatal(e)
	}
	var handler http.Handler
	var requests sync.Map
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := requests.LoadOrStore(r.URL.Path, new(atomic.Int32))
		n.(*atomic.Int32).Add(1)
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	launch := config.Defaults().Launch
	var mode atomic.Value
	mode.Store("ephemeral")
	oneline, e := release.NewOneLine(server.URL, set, func() (config.Launch, string) { return launch, mode.Load().(string) })
	if e != nil {
		t.Fatal(e)
	}
	handler = oneline
	cert := filepath.Join(work, "platform-ca.pem")
	write(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	mac := filepath.Join(work, "mac.sh")
	fetchScript := func(t *testing.T) {
		t.Helper()
		response, e := server.Client().Get(server.URL + "/mac")
		if e != nil {
			t.Fatal(e)
		}
		script, e := io.ReadAll(response.Body)
		response.Body.Close()
		if e != nil || response.StatusCode != 200 {
			t.Fatal("GET /mac", response.StatusCode, e)
		}
		write(t, mac, script)
	}
	fetchScript(t)

	homeOf := func(t *testing.T) string {
		return filepath.Join(work, "home-"+strings.ReplaceAll(t.Name(), "/", "-"))
	}
	cacheOf := func(home string) string {
		if runtime.GOOS == "darwin" {
			return filepath.Join(home, "Library", "Caches", "share-your-terminal")
		}
		return filepath.Join(home, ".cache", "share-your-terminal")
	}
	run := func(t *testing.T, terminal bool) (int, string) {
		t.Helper()
		home := homeOf(t)
		if e := os.Mkdir(home, 0700); e != nil && !os.IsExist(e) {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		// Equivalent to `curl -fsSL ORIGIN/mac | sh`: the script arrives on a pipe.
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", `cat "$1" | /bin/sh`, "sh", mac)
		cmd.WaitDelay = 5 * time.Second
		cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + home, "XDG_CACHE_HOME=" + filepath.Join(home, ".cache"), "CURL_CA_BUNDLE=" + cert, "SSL_CERT_FILE=" + cert, "TMPDIR=" + work}
		var output bytes.Buffer
		var mu sync.Mutex
		done := make(chan struct{})
		if terminal {
			master, slave, err := pty.Open()
			if err != nil {
				t.Skip("pseudo-terminal unavailable:", err)
			}
			defer master.Close()
			cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			slave.Close()
			go func() {
				defer close(done)
				b := make([]byte, 4096)
				for {
					n, e := master.Read(b)
					mu.Lock()
					output.Write(b[:n])
					mu.Unlock()
					if e != nil {
						return
					}
				}
			}()
		} else {
			// A new session without a controlling terminal: /dev/tty is unavailable.
			cmd.Stdin = strings.NewReader("yes\n")
			cmd.Stdout, cmd.Stderr = &output, &output
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			close(done)
		}
		e := cmd.Wait()
		if terminal {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
		}
		code := 0
		var exit *exec.ExitError
		if errors.As(e, &exit) {
			code = exit.ExitCode()
		} else if e != nil {
			t.Fatal(e)
		}
		mu.Lock()
		defer mu.Unlock()
		return code, strings.ReplaceAll(output.String(), "\r\n", "\n")
	}

	t.Run("verified-launch", func(t *testing.T) {
		code, out := run(t, true)
		if code != 7 || !strings.Contains(out, "SYT-STDIN-TTY true\n") {
			t.Fatalf("exit %d output %q", code, out)
		}
		start := strings.Index(out, "SYT-ARGS ")
		end := strings.Index(out[start:], "\n")
		var args []string
		if start < 0 || end < 0 || json.Unmarshal([]byte(out[start+len("SYT-ARGS "):start+end]), &args) != nil {
			t.Fatalf("argv %q", out)
		}
		want := []string{"host", "--lang", "auto", "--show-tui=true", "--relay", server.URL}
		if len(args) != len(want)+1 || !reflect.DeepEqual(args[:len(want)], want) || !strings.HasPrefix(args[len(want)], "--cache-dir=") || strings.Contains(out, "--yes") {
			t.Fatalf("argv %q", args)
		}
		for _, p := range []string{"/releases/" + id + "/manifest", "/releases/" + id + "/signature", "/releases/" + id + "/syt-" + id} {
			if n, ok := requests.Load(p); !ok || n.(*atomic.Int32).Load() < 1 {
				t.Fatalf("bootstrap did not fetch %s", p)
			}
		}
	})
	t.Run("no-terminal-refused", func(t *testing.T) {
		code, out := run(t, false)
		if code == 0 || code == 7 || strings.Contains(out, "SYT-ARGS") || !strings.Contains(out, "an interactive terminal is required") {
			t.Fatalf("exit %d output %q", code, out)
		}
	})
	cacheArg := func(t *testing.T, out string) string {
		t.Helper()
		start := strings.Index(out, "SYT-ARGS ")
		if start < 0 {
			t.Fatalf("program did not run: %q", out)
		}
		end := strings.Index(out[start:], "\n")
		var args []string
		if end < 0 || json.Unmarshal([]byte(out[start+len("SYT-ARGS "):start+end]), &args) != nil {
			t.Fatalf("argv %q", out)
		}
		for _, a := range args {
			if v, ok := strings.CutPrefix(a, "--cache-dir="); ok {
				return v
			}
		}
		t.Fatalf("no --cache-dir in %q", args)
		return ""
	}
	// Parent directory owners and modes are not trust inputs (2026-12-06):
	// group/world-writable homes and cache parents must not stop a launch.
	t.Run("writable-ancestors-accepted", func(t *testing.T) {
		home := homeOf(t)
		cache := cacheOf(home)
		if e := os.MkdirAll(filepath.Dir(cache), 0700); e != nil {
			t.Fatal(e)
		}
		for p := filepath.Dir(cache); p != work; p = filepath.Dir(p) {
			if e := os.Chmod(p, 0777); e != nil {
				t.Fatal(e)
			}
		}
		code, out := run(t, true)
		if code != 7 || cacheArg(t, out) != cache {
			t.Fatalf("exit %d output %q", code, out)
		}
	})
	t.Run("loose-cache-root-tightened", func(t *testing.T) {
		cache := cacheOf(homeOf(t))
		if e := os.MkdirAll(cache, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(cache, 0755); e != nil {
			t.Fatal(e)
		}
		code, out := run(t, true)
		st, e := os.Stat(cache)
		if code != 7 || cacheArg(t, out) != cache || e != nil || st.Mode().Perm() != 0700 {
			t.Fatalf("exit %d mode %v output %q", code, st, out)
		}
	})
	t.Run("unusable-cache-falls-back", func(t *testing.T) {
		cache := cacheOf(homeOf(t))
		if e := os.MkdirAll(filepath.Dir(cache), 0700); e != nil {
			t.Fatal(e)
		}
		write(t, cache, []byte("not a directory"))
		code, out := run(t, true)
		used := cacheArg(t, out)
		if code != 7 || used == cache || !strings.HasPrefix(filepath.Base(used), "syt-cache-") {
			t.Fatalf("exit %d output %q", code, out)
		}
		if _, e := os.Lstat(used); !os.IsNotExist(e) {
			t.Fatalf("one-off cache root %s left behind: %v", used, e)
		}
	})
	t.Run("damaged-cached-copy-replaced", func(t *testing.T) {
		mode.Store("cached")
		fetchScript(t)
		defer func() { mode.Store("ephemeral"); fetchScript(t) }()
		cache := cacheOf(homeOf(t))
		if code, out := run(t, true); code != 7 {
			t.Fatalf("first cached run: exit %d output %q", code, out)
		}
		cached, e := filepath.Glob(filepath.Join(cache, "*", "syt"))
		if e != nil || len(cached) != 1 {
			t.Fatalf("cached copy %v %v", cached, e)
		}
		damaged := append([]byte{}, program...)
		damaged[len(damaged)/2] ^= 0xff
		if e := os.WriteFile(cached[0], damaged, 0700); e != nil {
			t.Fatal(e)
		}
		code, out := run(t, true)
		restored, e := os.ReadFile(cached[0])
		if code != 7 || e != nil || !bytes.Equal(restored, program) {
			t.Fatalf("exit %d restored=%t output %q", code, bytes.Equal(restored, program), out)
		}
		left, _ := filepath.Glob(filepath.Join(cache, ".stage-*"))
		if len(left) != 0 {
			t.Fatalf("replacement left %v", left)
		}
	})
	t.Run("tampered-asset-refused", func(t *testing.T) {
		tampered := append([]byte{}, program...)
		tampered[len(tampered)/2] ^= 0xff
		write(t, filepath.Join(dir, "syt-"+id), tampered)
		code, out := run(t, true)
		if code == 0 || code == 7 || strings.Contains(out, "SYT-ARGS") {
			t.Fatalf("tampered asset ran: exit %d output %q", code, out)
		}
	})
}
