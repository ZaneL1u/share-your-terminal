package helperclient_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	"golang.org/x/crypto/ssh"
)

func unixOnly(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell command; Windows exact-output semantics are covered by native P09 validation")
	}
}

func timeout(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// session starts an in-process platform and execution target and connects
// one registered helper exactly as `ssh -J` would.
func session(t *testing.T) (*helperfixture.Platform, *helperfixture.Helper, *helperfixture.Target, *helperclient.Client) {
	t.Helper()
	p := helperfixture.Start(t, helperfixture.Options{})
	h := p.Register(t, "alice")
	target := p.StartTarget(t, helperfixture.TargetOptions{})
	return p, h, target, p.Dial(t, h, target)
}

func TestP09HelperClientExec(t *testing.T) {
	unixOnly(t)
	p, h, target, c := session(t)
	ctx := timeout(t)
	t.Run("exact-separate-streams", func(t *testing.T) {
		r, e := c.Exec(ctx, `printf '\000\377o'; printf '\000\376e' >&2; exit 37`, nil)
		if e != nil || !r.HasExit || r.Exit != 37 || r.Signal != "" || r.Missing || !bytes.Equal(r.Stdout, []byte{0, 255, 'o'}) || !bytes.Equal(r.Stderr, []byte{0, 254, 'e'}) {
			t.Fatalf("%+v %v", r, e)
		}
	})
	t.Run("stdin", func(t *testing.T) {
		in := bytes.Repeat([]byte{0, 1, 2, 255, '\n'}, 4096)
		r, e := c.Exec(ctx, "cat", bytes.NewReader(in))
		if e != nil || !r.HasExit || r.Exit != 0 || !bytes.Equal(r.Stdout, in) || len(r.Stderr) != 0 {
			t.Fatalf("%d bytes %+v %v", len(r.Stdout), r.Stderr, e)
		}
	})
	t.Run("signal-exit", func(t *testing.T) {
		r, e := c.Exec(ctx, "printf ready; kill -TERM $$; sleep 5", nil)
		if e != nil || r.HasExit || r.Signal != "TERM" || string(r.Stdout) != "ready" {
			t.Fatalf("%+v %v", r, e)
		}
	})
	t.Run("signal-request", func(t *testing.T) {
		x, e := c.Start("printf ready; sleep 30; printf late", nil)
		if e != nil {
			t.Fatal(e)
		}
		if e = x.WaitOutput(ctx, "ready"); e != nil {
			t.Fatal(e)
		}
		if e = x.Signal(ssh.SIGKILL); e != nil {
			t.Fatal(e)
		}
		r, e := x.Wait(ctx)
		if e != nil || r.HasExit || r.Signal != "KILL" || string(r.Stdout) != "ready" {
			t.Fatalf("%+v %v", r, e)
		}
	})
	t.Run("concurrent", func(t *testing.T) {
		errs := make(chan error, 4)
		for i := range 4 {
			go func() {
				want := strings.Repeat(string(rune('a'+i)), 70000)
				r, e := c.Exec(ctx, "head -c 70000 /dev/zero | tr '\\000' '"+string(rune('a'+i))+"'; exit "+string(rune('1'+i)), nil)
				if e == nil && (!r.HasExit || r.Exit != i+1 || string(r.Stdout) != want || len(r.Stderr) != 0) {
					e = errors.New("concurrent exec result mismatch")
				}
				errs <- e
			}()
		}
		for range 4 {
			if e := <-errs; e != nil {
				t.Error(e)
			}
		}
	})
	if channels, _ := c.Reverse(); len(channels) != 0 {
		t.Fatalf("reverse channels opened toward the helper: %q", channels)
	}
	t.Run("cancellation", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "late")
		x, e := c.Start("printf ready; sleep 2; : > '"+marker+"'", nil)
		if e != nil {
			t.Fatal(e)
		}
		if e = x.WaitOutput(ctx, "ready"); e != nil {
			t.Fatal(e)
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		r, e := x.Wait(cancelled)
		if !errors.Is(e, context.Canceled) || !r.Missing || r.HasExit || string(r.Stdout) != "ready" {
			t.Fatalf("%+v %v", r, e)
		}
		// Closing the channel stops the remote process: the late write never happens.
		time.Sleep(3 * time.Second)
		if _, e = os.Stat(marker); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("cancelled command kept running", e)
		}
		// An interrupted operation has an unknown result: the target aborts
		// that inner connection rather than letting it continue silently,
		// and nothing is replayed. A new connection works.
		select {
		case <-c.InnerDone():
		case <-time.After(5 * time.Second):
			t.Fatal("inner connection survived an interrupted operation")
		}
		next := p.Dial(t, h, target)
		r, e = next.Exec(ctx, "printf next", nil)
		if e != nil || !r.HasExit || r.Exit != 0 || string(r.Stdout) != "next" {
			t.Fatalf("%+v %v", r, e)
		}
	})
}

func TestP09HelperClientShell(t *testing.T) {
	unixOnly(t)
	_, _, _, c := session(t)
	ctx := timeout(t)
	sh, e := c.Shell(helperclient.TerminalOptions{Cols: 101, Rows: 37})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = sh.Write([]byte("stty size; echo SIZE-DONE-1\n")); e != nil {
		t.Fatal(e)
	}
	if e = sh.WaitOutput(ctx, "37 101"); e != nil {
		t.Fatalf("initial PTY size: %v %q", e, sh.Stdout())
	}
	if e = sh.Resize(132, 43); e != nil {
		t.Fatal(e)
	}
	if _, e = sh.Write([]byte("stty size; echo SIZE-DONE-2\n")); e != nil {
		t.Fatal(e)
	}
	if e = sh.WaitOutput(ctx, "43 132"); e != nil {
		t.Fatalf("window-change: %v %q", e, sh.Stdout())
	}
	if _, e = sh.Write([]byte("exit 5\n")); e != nil {
		t.Fatal(e)
	}
	r, e := sh.Wait(ctx)
	if e != nil || !r.HasExit || r.Exit != 5 {
		t.Fatalf("%+v %v", r, e)
	}
}

func TestP09HelperClientSFTP(t *testing.T) {
	_, _, target, c := session(t)
	s, e := c.SFTP()
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	payload := make([]byte, 300<<10)
	if _, e = rand.Read(payload); e != nil {
		t.Fatal(e)
	}
	f, e := s.Create("upload.bin")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write(payload); e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	onDisk, e := os.ReadFile(filepath.Join(target.Dir, "upload.bin"))
	if e != nil || !bytes.Equal(onDisk, payload) {
		t.Fatal("uploaded bytes differ on the target", e)
	}
	r, e := s.Open("upload.bin")
	if e != nil {
		t.Fatal(e)
	}
	back, e := io.ReadAll(r)
	r.Close()
	if e != nil || !bytes.Equal(back, payload) {
		t.Fatal("downloaded bytes differ", e)
	}
}

// refusedFor requires the refusal to have the expected cause, so a negative
// test cannot pass for an unrelated reason.
func refusedFor(t *testing.T, e error, stage helperclient.Stage, cause string) {
	t.Helper()
	if !helperclient.FailedAt(e, stage) || !strings.Contains(e.Error(), cause) {
		t.Fatalf("refused for another reason: %v (want %s: %q)", e, stage, cause)
	}
}

// Negative surface: wrong keys, wrong host identity and every reverse or
// unrouted channel are refused.
func TestP09HelperClientRefusals(t *testing.T) {
	p, h, target, c := session(t)
	ctx := timeout(t)
	cfg := p.Config(h, target)
	cfg.Timeout = 5 * time.Second
	t.Run("unregistered-key", func(t *testing.T) {
		bad := cfg
		bad.Signer = helperfixture.NewHelper(t, "mallory").Signer
		x, e := helperclient.DialGateway(ctx, bad)
		if e == nil {
			x.Close()
			t.Fatal("unregistered key authenticated to the gateway")
		}
		refusedFor(t, e, helperclient.StageGateway, "unable to authenticate")
	})
	t.Run("unregistered-inner-key", func(t *testing.T) {
		bad := cfg
		bad.InnerSigner = helperfixture.NewHelper(t, "mallory").Signer
		x, e := helperclient.Dial(ctx, bad)
		if e == nil {
			x.Close()
			t.Fatal("unregistered key logged in to the target")
		}
		// The target ends the inner transport on a refused key.
		refusedFor(t, e, helperclient.StageInner, "handshake failed")
	})
	t.Run("wrong-principal", func(t *testing.T) {
		bad := cfg
		bad.Principal = "syt-0000000000"
		x, e := helperclient.Dial(ctx, bad)
		if e == nil {
			x.Close()
			t.Fatal("host certificate accepted for another session ID")
		}
		refusedFor(t, e, helperclient.StageInner, "not in the set of valid principals")
	})
	t.Run("wrong-host-ca", func(t *testing.T) {
		bad := cfg
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(other)
		bad.Known.HostCA = s.PublicKey()
		x, e := helperclient.Dial(ctx, bad)
		if e == nil {
			x.Close()
			t.Fatal("host certificate accepted from another CA")
		}
		refusedFor(t, e, helperclient.StageInner, "no authorities for hostname")
	})
	t.Run("wrong-gateway-key", func(t *testing.T) {
		bad := cfg
		bad.Known.GatewayKey = bad.Known.HostCA
		x, e := helperclient.DialGateway(ctx, bad)
		if e == nil {
			x.Close()
			t.Fatal("gateway accepted with a different pinned host key")
		}
		refusedFor(t, e, helperclient.StageGateway, "host key mismatch")
	})
	t.Run("gateway-routes-only-session-port-22", func(t *testing.T) {
		g, e := helperclient.DialGateway(ctx, cfg)
		if e != nil {
			t.Fatal(e)
		}
		defer g.Close()
		host, port := "127.0.0.1", uint16(22)
		for _, dest := range []struct {
			host string
			port uint16
		}{{host, port}, {"localhost", 22}, {"192.0.2.1", 443}, {target.Endpoint.SessionID, 23}, {strings.ToUpper(target.Endpoint.SessionID), 2222}, {"syt-0000000000", 22}, {target.Endpoint.SessionID + ".example", 22}} {
			var refused *ssh.OpenChannelError
			if e := g.OpenDirect(ctx, dest.host, dest.port); !errors.As(e, &refused) || refused.Reason != ssh.Prohibited {
				t.Errorf("%s:%d not refused: %v", dest.host, dest.port, e)
			}
		}
		if ch, _, e := g.OpenChannel("session", nil); e == nil {
			ch.Close()
			t.Error("gateway opened a session channel")
		}
		for _, kind := range []string{"tcpip-forward", "streamlocal-forward@openssh.com"} {
			if ok, _, e := g.SendRequest(kind, true, ssh.Marshal(struct {
				Addr string
				Port uint32
			}{"127.0.0.1", 0})); ok || e != nil {
				t.Errorf("gateway %s: %t %v", kind, ok, e)
			}
		}
		if channels, _ := g.Reverse(); len(channels) != 0 {
			t.Errorf("gateway opened channels toward the helper: %q", channels)
		}
	})
	t.Run("no-reverse-capabilities", func(t *testing.T) {
		for _, kind := range []string{"tcpip-forward", "streamlocal-forward@openssh.com"} {
			if ok, e := c.GlobalRequest(kind, ssh.Marshal(struct {
				Addr string
				Port uint32
			}{"127.0.0.1", 0})); ok || e != nil {
				t.Errorf("target accepted %s: %v", kind, e)
			}
		}
		for _, kind := range []string{"auth-agent-req@openssh.com", "x11-req"} {
			payload := []byte(nil)
			if kind == "x11-req" {
				payload = ssh.Marshal(struct {
					Single           bool
					Protocol, Cookie string
					Screen           uint32
				}{false, "MIT-MAGIC-COOKIE-1", "00", 0})
			}
			if ok, e := c.SessionRequest(kind, payload); ok || e != nil {
				t.Errorf("target accepted %s: %v", kind, e)
			}
		}
		if ch, _, e := c.Inner().OpenChannel("direct-tcpip", ssh.Marshal(struct {
			Host       string
			Port       uint32
			Origin     string
			OriginPort uint32
		}{"127.0.0.1", 22, "127.0.0.1", 1})); e == nil {
			ch.Close()
			t.Error("target opened a local forward")
		}
		if channels, _ := c.Reverse(); len(channels) != 0 {
			t.Errorf("reverse channels opened toward the helper: %q", channels)
		}
	})
}

// TestP09HelperClientRunAndTransport: the streamed Run keeps stdout and stderr
// separate and exact for exec, reports the exit of a PTY shell, returns a
// cancelled command as Missing with ctx.Err(), and a custom gateway
// transport carries the same pinned and authenticated connection.
func TestP09HelperClientRunAndTransport(t *testing.T) {
	unixOnly(t)
	p := helperfixture.Start(t, helperfixture.Options{})
	h := p.Register(t, "alice")
	target := p.StartTarget(t, helperfixture.TargetOptions{})
	ctx := timeout(t)
	dialed := 0
	cfg := p.Config(h, target)
	cfg.Transport = func(ctx context.Context) (net.Conn, error) {
		dialed++
		var d net.Dialer
		return d.DialContext(ctx, "tcp", cfg.Endpoint.Gateway)
	}
	c, e := helperclient.Dial(ctx, cfg)
	if e != nil || dialed != 1 {
		t.Fatal("custom transport", e, dialed)
	}
	defer c.Close()
	var out, errout bytes.Buffer
	r, e := c.Run(ctx, helperclient.RunOptions{Command: `cat; printf '\000\376e' >&2; exit 37`, Stdin: strings.NewReader("in\x00\xff"), Stdout: &out, Stderr: &errout})
	if e != nil || !r.HasExit || r.Exit != 37 || r.Missing || out.String() != "in\x00\xff" || !bytes.Equal(errout.Bytes(), []byte{0, 254, 'e'}) {
		t.Fatalf("exec %+v %v %q %q", r, e, out.Bytes(), errout.Bytes())
	}
	out.Reset()
	r, e = c.Run(ctx, helperclient.RunOptions{Terminal: &helperclient.TerminalOptions{Cols: 77, Rows: 21}, Stdin: strings.NewReader("stty size; exit 4\n"), Stdout: &out})
	if e != nil || !r.HasExit || r.Exit != 4 || !strings.Contains(out.String(), "21 77") {
		t.Fatalf("shell %+v %v %q", r, e, out.String())
	}
	cancelled, cancel := context.WithCancel(ctx)
	ready := &readyWriter{ready: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r, e = c.Run(cancelled, helperclient.RunOptions{Command: "printf ready; sleep 30", Stdout: ready})
	}()
	select {
	case <-ready.ready:
	case <-ctx.Done():
		t.Fatal("command not started")
	}
	cancel()
	<-done
	if !errors.Is(e, context.Canceled) || !r.Missing || r.HasExit {
		t.Fatalf("cancelled %+v %v", r, e)
	}
}

type readyWriter struct {
	once  sync.Once
	ready chan struct{}
}

func (w *readyWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.ready) })
	return len(p), nil
}
