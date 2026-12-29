package integration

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
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	"golang.org/x/crypto/ssh"
)

// p09SharingDiagnostic is the exact headless stderr before any helper
// connects; stdout carries only the helper command line.
const p09SharingDiagnostic = "share-your-terminal: SHARING: this terminal accepts remote control until stopped; press Ctrl-C or end this process to stop\n"

// p09Revocation bounds how quickly a disabled or deleted key loses both its
// gateway and inner connections on loopback.
const p09Revocation = 2 * time.Second

// p09ExactCommand writes binary bytes {0,255,'o'} to stdout and {0,254,'e'}
// to stderr and exits with exit, in the target's shell.
func p09ExactCommand(exit int) string {
	if runtime.GOOS == "windows" {
		return "$o=[Console]::OpenStandardOutput();$o.Write([byte[]](0,255,111),0,3);$e=[Console]::OpenStandardError();$e.Write([byte[]](0,254,101),0,3);exit " + strconv.Itoa(exit)
	}
	return "printf '\\000\\377o'; printf '\\000\\376e' >&2; exit " + strconv.Itoa(exit)
}

// p09Session is one platform, one compiled `share-your-terminal host --yes --show-tui=false`
// target and the helper keys a test registered.
type p09Session struct {
	platform *helperfixture.Platform
	target   *helperfixture.Target
	bin      string
}

func p09Start(t *testing.T, o helperfixture.Options) *p09Session {
	t.Helper()
	bin := helperfixture.Binary(t, "syt", t.TempDir())
	p := helperfixture.Start(t, o)
	return &p09Session{platform: p, bin: bin, target: p.StartTarget(t, helperfixture.TargetOptions{Binary: bin})}
}

func p09Context(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func p09Unix(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell semantics; Windows is covered only by native P09 validation")
	}
}

// p09Stop stops the compiled target like Ctrl-C and requires a clean exit
// with stdout still exactly the one helper command line.
func p09Stop(t *testing.T, s *p09Session) {
	t.Helper()
	if e := s.target.Stop(); e != nil && runtime.GOOS != "windows" {
		t.Fatalf("target exit: %v stderr %q", e, s.target.Stderr())
	}
	if got := s.target.Stdout(); got != s.target.Line+"\n" {
		t.Fatalf("target stdout %q", got)
	}
	if strings.Contains(s.target.Stderr(), s.target.Endpoint.SessionID) {
		t.Fatal("session ID written to stderr")
	}
}

func p09Refused(t *testing.T, e error, stage helperclient.Stage) {
	t.Helper()
	if e == nil || !helperclient.FailedAt(e, stage) {
		t.Fatalf("want refusal at %s, got %v", stage, e)
	}
}

func p09Closed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(p09Revocation):
		t.Fatalf("%s still open %s after revocation", what, p09Revocation)
	}
}

// p09Connections waits until the platform counts want live gateway
// connections; closing is asynchronous on the server side.
func p09Connections(t *testing.T, p *helperfixture.Platform, want int) {
	t.Helper()
	deadline := time.Now().Add(p09Revocation)
	for p.HelperConnections() != want {
		if time.Now().After(deadline) {
			t.Fatalf("gateway connections %d, want %d", p.HelperConnections(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func p09Open(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
		t.Fatalf("%s closed without revocation of its key", what)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestP09SessionIDFromStdout: the headless target prints exactly one
// `ssh -J HOST:PORT SESSION-ID` line on stdout and nothing else; that line,
// with the published known_hosts and a registered key, is all a helper needs.
// After the user stops the target, the same line no longer reaches anything.
func TestP09SessionIDFromStdout(t *testing.T) {
	s := p09Start(t, helperfixture.Options{})
	p, tg := s.platform, s.target
	host, port, _ := net.SplitHostPort(p.SSHAddress)
	line := regexp.MustCompile(`^ssh -J ` + regexp.QuoteMeta(host) + `:` + port + ` (share-your-terminal-[0-9a-hjkmnp-tv-z]{10})\n$`)
	time.Sleep(300 * time.Millisecond) // a duplicate print would show here
	if !line.MatchString(tg.Stdout()) {
		t.Fatalf("stdout %q", tg.Stdout())
	}
	if tg.Stderr() != p09SharingDiagnostic {
		t.Fatalf("stderr %q", tg.Stderr())
	}
	if bytes.Contains(p.KnownHostsText, []byte(tg.Endpoint.SessionID)) {
		t.Fatal("session ID in the public known_hosts")
	}
	h := p.Register(t, "alice")
	ctx := p09Context(t)
	c := p.Dial(t, h, tg)
	r, e := c.Exec(ctx, p09ExactCommand(37), nil)
	if e != nil || !r.HasExit || r.Exit != 37 || !bytes.Equal(r.Stdout, []byte{0, 255, 'o'}) || !bytes.Equal(r.Stderr, []byte{0, 254, 'e'}) {
		t.Fatalf("%+v %v", r, e)
	}
	c.Close()
	p09Stop(t, s)
	// The process is gone and its session ID routes nowhere.
	_, e = helperclient.Dial(ctx, p.Config(h, tg))
	p09Refused(t, e, helperclient.StageTunnel)
}

// TestP09HelperClientExecShellSFTP drives the compiled target through the
// test helper client: exact exec results, stdin, signals, PTY shell with
// window-change, SFTP round trip and refusal of every reverse capability.
func TestP09HelperClientExecShellSFTP(t *testing.T) {
	s := p09Start(t, helperfixture.Options{})
	p, tg := s.platform, s.target
	h := p.Register(t, "alice")
	ctx := p09Context(t)
	c := p.Dial(t, h, tg)
	t.Run("exact-exec", func(t *testing.T) {
		for _, exit := range []int{37, 19} {
			r, e := c.Exec(ctx, p09ExactCommand(exit), nil)
			if e != nil || !r.HasExit || r.Exit != exit || r.Signal != "" || r.Missing || !bytes.Equal(r.Stdout, []byte{0, 255, 'o'}) || !bytes.Equal(r.Stderr, []byte{0, 254, 'e'}) {
				t.Fatalf("%d: %+v %v", exit, r, e)
			}
		}
	})
	t.Run("stdin", func(t *testing.T) {
		p09Unix(t)
		in := bytes.Repeat([]byte{0, 1, 2, 255, '\n'}, 8192)
		r, e := c.Exec(ctx, "cat; printf done >&2", bytes.NewReader(in))
		if e != nil || !r.HasExit || r.Exit != 0 || !bytes.Equal(r.Stdout, in) || string(r.Stderr) != "done" {
			t.Fatalf("%d %q %v", len(r.Stdout), r.Stderr, e)
		}
	})
	t.Run("signal", func(t *testing.T) {
		p09Unix(t)
		x, e := c.Start("printf ready; sleep 30", nil)
		if e != nil {
			t.Fatal(e)
		}
		if e = x.WaitOutput(ctx, "ready"); e != nil {
			t.Fatal(e)
		}
		if e = x.Signal(ssh.SIGTERM); e != nil {
			t.Fatal(e)
		}
		r, e := x.Wait(ctx)
		if e != nil || r.HasExit || r.Signal != "TERM" || string(r.Stdout) != "ready" || len(r.Stderr) != 0 {
			t.Fatalf("%+v %v", r, e)
		}
	})
	t.Run("pty-shell-window-change", func(t *testing.T) {
		p09Unix(t)
		sh, e := c.Shell(helperclient.TerminalOptions{Cols: 90, Rows: 30})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = sh.Write([]byte("stty size\n")); e != nil {
			t.Fatal(e)
		}
		if e = sh.WaitOutput(ctx, "30 90"); e != nil {
			t.Fatalf("%v %q", e, sh.Stdout())
		}
		if e = sh.Resize(120, 40); e != nil {
			t.Fatal(e)
		}
		// The window change reaches the shell as SIGWINCH; macOS bash 3.2
		// readline can drop type-ahead that arrives while it redraws. Kill
		// any partial line (Ctrl-U) and ask again, a bounded number of times.
		resized := false
		for attempt := 0; attempt < 5 && !resized; attempt++ {
			if _, e = sh.Write([]byte("\x15stty size\n")); e != nil {
				t.Fatal(e)
			}
			wait, cancel := context.WithTimeout(ctx, 5*time.Second)
			resized = sh.WaitOutput(wait, "40 120") == nil
			cancel()
		}
		if !resized {
			t.Fatalf("window change not observed %q", sh.Stdout())
		}
		if _, e = sh.Write([]byte("exit 3\n")); e != nil {
			t.Fatal(e)
		}
		if r, e := sh.Wait(ctx); e != nil || !r.HasExit || r.Exit != 3 {
			t.Fatalf("%+v %v", r, e)
		}
	})
	t.Run("sftp-round-trip", func(t *testing.T) {
		sc, e := c.SFTP()
		if e != nil {
			t.Fatal(e)
		}
		defer sc.Close()
		payload := make([]byte, 512<<10+7)
		if _, e = rand.Read(payload); e != nil {
			t.Fatal(e)
		}
		f, e := sc.Create("helper-upload.bin")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(payload); e != nil {
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
		if b, e := os.ReadFile(filepath.Join(tg.Dir, "helper-upload.bin")); e != nil || !bytes.Equal(b, payload) {
			t.Fatal("upload differs on the target", e)
		}
		r, e := sc.Open("helper-upload.bin")
		if e != nil {
			t.Fatal(e)
		}
		back, e := io.ReadAll(r)
		r.Close()
		if e != nil || !bytes.Equal(back, payload) {
			t.Fatal("download differs", e)
		}
	})
	t.Run("reverse-channels-refused", func(t *testing.T) {
		forward := ssh.Marshal(struct {
			Addr string
			Port uint32
		}{"127.0.0.1", 0})
		for _, kind := range []string{"tcpip-forward", "streamlocal-forward@openssh.com"} {
			if ok, e := c.GlobalRequest(kind, forward); ok || e != nil {
				t.Errorf("target accepted %s: %v", kind, e)
			}
			if ok, _, e := c.Gateway().SendRequest(kind, true, forward); ok || e != nil {
				t.Errorf("gateway accepted %s: %v", kind, e)
			}
		}
		for _, kind := range []string{"auth-agent-req@openssh.com", "x11-req"} {
			if ok, e := c.SessionRequest(kind, nil); ok || e != nil {
				t.Errorf("target accepted %s: %v", kind, e)
			}
		}
		for _, dest := range []struct {
			host string
			port uint16
		}{{"127.0.0.1", 22}, {"localhost", 22}, {"192.0.2.1", 443}, {tg.Endpoint.SessionID, 23}, {"syt-0000000000", 22}} {
			var refused *ssh.OpenChannelError
			if e := c.Gateway().OpenDirect(ctx, dest.host, dest.port); !errors.As(e, &refused) {
				t.Errorf("gateway routed %s:%d: %v", dest.host, dest.port, e)
			}
		}
		if ch, _, e := c.Gateway().OpenChannel("session", nil); e == nil {
			ch.Close()
			t.Error("gateway opened a session channel")
		}
		if channels, _ := c.Reverse(); len(channels) != 0 {
			t.Fatalf("channels opened toward the helper: %q", channels)
		}
	})
	c.Close()
	p09Stop(t, s)
}

// TestP09SystemOpenSSH runs the helper's real `ssh -J`, `scp -J` and
// `sftp -J` with only the platform's known_hosts lines and one identity.
func TestP09SystemOpenSSH(t *testing.T) {
	s := p09Start(t, helperfixture.Options{})
	p, tg := s.platform, s.target
	h := p.Register(t, "alice")
	o := helperfixture.SystemOpenSSH(t, p, h)
	ctx := p09Context(t)
	local := t.TempDir()
	t.Run("ssh-exact-exec", func(t *testing.T) {
		for _, exit := range []int{37, 19} {
			r, e := o.Run(ctx, local, nil, o.SSH, o.SSHArgs(tg, p09ExactCommand(exit))...)
			if e != nil || r.Exit != exit || !bytes.Equal(r.Stdout, []byte{0, 255, 'o'}) || !bytes.Equal(r.Stderr, []byte{0, 254, 'e'}) {
				t.Fatalf("%d: exit %d stdout %q stderr %q %v", exit, r.Exit, r.Stdout, r.Stderr, e)
			}
		}
	})
	t.Run("ssh-stdin", func(t *testing.T) {
		p09Unix(t)
		in := bytes.Repeat([]byte("line\x00\xff\n"), 4096)
		r, e := o.Run(ctx, local, in, o.SSH, o.SSHArgs(tg, "cat")...)
		if e != nil || r.Exit != 0 || !bytes.Equal(r.Stdout, in) || len(r.Stderr) != 0 {
			t.Fatalf("exit %d %d bytes stderr %q %v", r.Exit, len(r.Stdout), r.Stderr, e)
		}
	})
	payload := make([]byte, 256<<10+3)
	if _, e := rand.Read(payload); e != nil {
		t.Fatal(e)
	}
	source := filepath.Join(local, "source.bin")
	if e := os.WriteFile(source, payload, 0o600); e != nil {
		t.Fatal(e)
	}
	t.Run("scp-round-trip", func(t *testing.T) {
		r, e := o.Run(ctx, local, nil, o.SCP, o.CopyArgs(tg, "source.bin", tg.Endpoint.SessionID+":scp-upload.bin")...)
		if e != nil || r.Exit != 0 || len(r.Stdout) != 0 || len(r.Stderr) != 0 {
			t.Fatalf("scp upload exit %d stderr %q %v", r.Exit, r.Stderr, e)
		}
		if b, e := os.ReadFile(filepath.Join(tg.Dir, "scp-upload.bin")); e != nil || !bytes.Equal(b, payload) {
			t.Fatal("scp upload differs on the target", e)
		}
		r, e = o.Run(ctx, local, nil, o.SCP, o.CopyArgs(tg, tg.Endpoint.SessionID+":scp-upload.bin", "scp-download.bin")...)
		if e != nil || r.Exit != 0 || len(r.Stderr) != 0 {
			t.Fatalf("scp download exit %d stderr %q %v", r.Exit, r.Stderr, e)
		}
		if b, e := os.ReadFile(filepath.Join(local, "scp-download.bin")); e != nil || !bytes.Equal(b, payload) {
			t.Fatal("scp download differs", e)
		}
	})
	t.Run("sftp-round-trip", func(t *testing.T) {
		batch := filepath.Join(local, "batch")
		if e := os.WriteFile(batch, []byte("put source.bin sftp-upload.bin\nget sftp-upload.bin sftp-download.bin\n"), 0o600); e != nil {
			t.Fatal(e)
		}
		r, e := o.Run(ctx, local, nil, o.SFTP, o.CopyArgs(tg, "-q", "-b", "batch", tg.Endpoint.SessionID)...)
		if e != nil || r.Exit != 0 || len(r.Stderr) != 0 {
			t.Fatalf("sftp exit %d stdout %q stderr %q %v", r.Exit, r.Stdout, r.Stderr, e)
		}
		for _, path := range []string{filepath.Join(tg.Dir, "sftp-upload.bin"), filepath.Join(local, "sftp-download.bin")} {
			if b, e := os.ReadFile(path); e != nil || !bytes.Equal(b, payload) {
				t.Fatal("sftp round trip differs at ", filepath.Base(path), e)
			}
		}
	})
	// Each refusal runs a command that would leave a marker on the target.
	refused := func(t *testing.T, tool *helperfixture.OpenSSH, name string, causes ...string) {
		t.Helper()
		marker := filepath.Join(tg.Dir, name)
		command := ": > " + name
		if runtime.GOOS == "windows" {
			command = "New-Item -ItemType File " + name
		}
		r, e := tool.Run(ctx, local, nil, tool.SSH, tool.SSHArgs(tg, command)...)
		if e != nil || r.Exit != 255 || len(r.Stdout) != 0 {
			t.Fatalf("exit %d stdout %q stderr %q %v", r.Exit, r.Stdout, r.Stderr, e)
		}
		for _, cause := range causes {
			if !bytes.Contains(r.Stderr, []byte(cause)) {
				t.Fatalf("refused for another reason: %q (want %q)", r.Stderr, cause)
			}
		}
		if _, e = os.Stat(marker); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("refused connection ran a command", e)
		}
	}
	gatewayHost, _, _ := net.SplitHostPort(p.SSHAddress)
	t.Run("unregistered-key-refused", func(t *testing.T) {
		refused(t, helperfixture.SystemOpenSSH(t, p, helperfixture.NewHelper(t, "mallory")), "unregistered-marker", "@"+gatewayHost+": Permission denied (publickey)")
	})
	other := func(t *testing.T) string {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		signer, _ := ssh.NewSignerFromKey(k)
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	}
	gatewayLine := strings.SplitAfter(string(p.KnownHostsText), "\n")[1]
	caLine := strings.SplitAfter(string(p.KnownHostsText), "\n")[0]
	t.Run("wrong-host-ca-refused", func(t *testing.T) {
		refused(t, o.WithKnownHosts(t, []byte("@cert-authority share-your-terminal-*,syt-* "+other(t)+"\n"+gatewayLine)), "wrong-ca-marker", "host key is known for "+tg.Endpoint.SessionID, "Host key verification failed")
	})
	t.Run("ca-for-other-hosts-refused", func(t *testing.T) {
		refused(t, o.WithKnownHosts(t, []byte(strings.Replace(caLine, "share-your-terminal-*,syt-*", "other-*", 1)+gatewayLine)), "wrong-pattern-marker", "host key is known for "+tg.Endpoint.SessionID, "Host key verification failed")
	})
	t.Run("wrong-gateway-key-refused", func(t *testing.T) {
		host := strings.Fields(gatewayLine)[0]
		causes := []string{"Host key for " + host + " has changed", "Host key verification failed"}
		if runtime.GOOS == "windows" {
			// Win32-OpenSSH reports the ProxyJump hop's refusal only through the
			// jump process's warning; the outer ssh then times out on the
			// banner instead of printing the verification failure line.
			causes = []string{"REMOTE HOST IDENTIFICATION HAS CHANGED", "Offending ED25519 key in"}
		}
		refused(t, o.WithKnownHosts(t, []byte(caLine+host+" "+other(t)+"\n")), "wrong-gateway-marker", causes...)
	})
	p09Stop(t, s)
}

// TestP09HelperKeyRejection: an unregistered key, a disabled key and a
// deleted key are all refused at the gateway, and the printed line alone is
// never authorization. Re-enabling restores access.
func TestP09HelperKeyRejection(t *testing.T) {
	s := p09Start(t, helperfixture.Options{})
	p, tg := s.platform, s.target
	ctx := p09Context(t)
	h := p.Register(t, "alice")
	mallory := helperfixture.NewHelper(t, "mallory")
	_, e := helperclient.Dial(ctx, p.Config(mallory, tg))
	p09Refused(t, e, helperclient.StageGateway)
	// A registered gateway key does not let an unregistered key log in.
	cfg := p.Config(h, tg)
	cfg.InnerSigner = mallory.Signer
	_, e = helperclient.Dial(ctx, cfg)
	p09Refused(t, e, helperclient.StageInner)
	p.SetEnabled(t, h, false)
	_, e = helperclient.Dial(ctx, p.Config(h, tg))
	p09Refused(t, e, helperclient.StageGateway)
	p.SetEnabled(t, h, true)
	c := p.Dial(t, h, tg)
	if r, e := c.Exec(ctx, p09ExactCommand(19), nil); e != nil || !r.HasExit || r.Exit != 19 {
		t.Fatalf("re-enabled key: %+v %v", r, e)
	}
	c.Close()
	p.Delete(t, h)
	_, e = helperclient.Dial(ctx, p.Config(h, tg))
	p09Refused(t, e, helperclient.StageGateway)
	p09Connections(t, p, 0)
	p09Stop(t, s)
}

// TestP09DisabledKeyDisconnectsLiveSession: revocation ends live
// connections on both layers independently. The platform closes gateway
// connections of a disabled or deleted key, and the target closes inner
// connections that authenticated with it even when the gateway hop used a
// different, still enabled key.
func TestP09DisabledKeyDisconnectsLiveSession(t *testing.T) {
	s := p09Start(t, helperfixture.Options{})
	p, tg := s.platform, s.target
	ctx := p09Context(t)
	alice, bob, carol := p.Register(t, "alice"), p.Register(t, "bob"), p.Register(t, "carol")
	t.Run("disable-closes-outer-and-inner", func(t *testing.T) {
		c := p.Dial(t, alice, tg)
		long := "printf ready; sleep 60"
		if runtime.GOOS == "windows" {
			long = "[Console]::Out.Write('ready'); [Console]::Out.Flush(); Start-Sleep -Seconds 60"
		}
		x, e := c.Start(long, nil)
		if e != nil {
			t.Fatal(e)
		}
		if e = x.WaitOutput(ctx, "ready"); e != nil {
			t.Fatal(e)
		}
		p.SetEnabled(t, alice, false)
		p09Closed(t, c.GatewayDone(), "gateway connection")
		p09Closed(t, c.InnerDone(), "inner connection")
		if r, _ := x.Wait(ctx); r.HasExit || r.Signal != "" {
			t.Fatalf("revoked command reported a result: %+v", r)
		}
		p09Connections(t, p, 0)
		_, e = helperclient.Dial(ctx, p.Config(alice, tg))
		p09Refused(t, e, helperclient.StageGateway)
	})
	t.Run("target-closes-inner-independently", func(t *testing.T) {
		cfg := p.Config(bob, tg)
		cfg.InnerSigner = carol.Signer
		c, e := helperclient.Dial(ctx, cfg)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		if r, e := c.Exec(ctx, p09ExactCommand(37), nil); e != nil || r.Exit != 37 {
			t.Fatalf("%+v %v", r, e)
		}
		p.SetEnabled(t, carol, false)
		p09Closed(t, c.InnerDone(), "inner connection authenticated by the disabled key")
		p09Open(t, c.GatewayDone(), "gateway connection of an enabled key")
		p09Connections(t, p, 1)
		// The same gateway connection cannot log in again with the disabled key.
		_, e = helperclient.DialThrough(ctx, c.Gateway(), cfg)
		p09Refused(t, e, helperclient.StageInner)
	})
	t.Run("delete-closes-live-session", func(t *testing.T) {
		c := p.Dial(t, bob, tg)
		if r, e := c.Exec(ctx, p09ExactCommand(19), nil); e != nil || r.Exit != 19 {
			t.Fatalf("%+v %v", r, e)
		}
		p.Delete(t, bob)
		p09Closed(t, c.GatewayDone(), "gateway connection")
		p09Closed(t, c.InnerDone(), "inner connection")
		_, e := helperclient.Dial(ctx, p.Config(bob, tg))
		p09Refused(t, e, helperclient.StageGateway)
	})
	p09Stop(t, s)
}

// TestP09AdminPasswordCannotLogIn: the platform administrator's password is
// a real credential for the management UI, but neither the gateway nor the
// target accepts it (or any password) for SSH.
func TestP09AdminPasswordCannotLogIn(t *testing.T) {
	password := "p09-synthetic-admin-password"
	s := p09Start(t, helperfixture.Options{AdminPassword: password})
	p, tg := s.platform, s.target
	ctx := p09Context(t)
	d := p.Document()
	if e := admin.NewHasher().Verify(ctx, d.Admin.PasswordHash, password); e != nil {
		t.Fatal("fixture admin password is not the configured credential: ", e)
	}
	answer := ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) { return []string{password}, nil })
	cfg := p.Config(p.Register(t, "alice"), tg)
	cfg.User = d.Admin.Username
	gateway := cfg
	gateway.GatewayAuth = []ssh.AuthMethod{ssh.Password(password), answer}
	_, e := helperclient.Dial(ctx, gateway)
	p09Refused(t, e, helperclient.StageGateway)
	inner := cfg
	inner.InnerAuth = []ssh.AuthMethod{ssh.Password(password), answer}
	_, e = helperclient.Dial(ctx, inner)
	p09Refused(t, e, helperclient.StageInner)
	p09Connections(t, p, 0)
	p09Stop(t, s)
}
