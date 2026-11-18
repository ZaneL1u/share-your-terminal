package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	"golang.org/x/crypto/ssh"
)

// TestP02OpenSSHBoundary pins the two-layer SSH boundary a helper crosses with
// `ssh -J`: the gateway accepts only a registered key after the helper pinned
// the platform's gateway host key, and the inner end-to-end SSH accepts only a
// registered key after the helper verified the platform host certificate for
// the session ID. The real system OpenSSH client authenticates with nothing
// but the published known_hosts lines and one identity, and a hostile local
// environment (agent, askpass, ambient config hooks) is never consulted.
func TestP02OpenSSHBoundary(t *testing.T) {
	t.Run("compiled-public-cli-restart", compiledCLI)
	f := newFixture(t)
	f.document.Limits.MaxLoginAttemptsPerMinutePerSource = 1000
	f.restart()
	d := f.document
	d.Server.PublicURL = f.server.URL
	target, e := session.NewTarget(context.Background(), d, f.server.Client(), nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(target.Stop)
	if e = target.Authorize(true, nil); e != nil {
		t.Fatal(e)
	}
	if e = target.Start(f.invite()); e != nil {
		t.Fatal(e)
	}
	waitTarget(t, target, func(s session.Status) bool { return s.State == session.Waiting })
	id, _ := target.Identity()
	b := f.route(t, id)
	if share := target.Share(); share.SessionID != b.SessionID {
		t.Fatal("target-local share differs from the certified session ID")
	}
	other := func() ssh.PublicKey {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		k, _ := ssh.NewPublicKey(pub)
		return k
	}
	for _, mode := range []string{"native"} {
		t.Run(mode, func(t *testing.T) {
			cfg := b.config()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, e := helperclient.Dial(ctx, cfg)
			if e != nil {
				t.Fatal("real dual handshake", e)
			}
			waitTarget(t, target, func(s session.Status) bool { return s.AuthenticatedConnections == 1 })
			c.Close()
			waitTarget(t, target, func(s session.Status) bool { return s.AuthenticatedConnections == 0 })
			for _, which := range []string{"gateway", "inner"} {
				bad := cfg
				if which == "gateway" {
					bad.Known.GatewayKey = other()
				} else {
					bad.Known.HostCA = other()
				}
				if c, e = helperclient.Dial(ctx, bad); e == nil {
					c.Close()
					t.Fatal(which, "replacement accepted")
				}
				stage := helperclient.StageGateway
				if which == "inner" {
					stage = helperclient.StageInner
				}
				if !helperclient.FailedAt(e, stage) || !strings.Contains(e.Error(), "ssh: handshake failed") {
					t.Fatal(which, "refused for another reason", e)
				}
			}
			waitTarget(t, target, func(s session.Status) bool { return s.AuthenticatedConnections == 0 })
		})
	}
	// Real probes reach the signing boundary but cannot publish authentication.
	gs := f.helper.Signer
	probe := &probeSigner{Signer: gs}
	if c, e := gatewayClient(t, f, b, probe); e == nil {
		c.Close()
		t.Fatal("unsigned gateway accepted")
	}
	if !probe.requested {
		t.Fatal("probe not exercised")
	}
	g, e := gatewayClient(t, f, b, gs)
	if e != nil {
		t.Fatal(e)
	}
	probe = &probeSigner{Signer: gs}
	if c, e := innerClient(t, g, b, probe); e == nil {
		c.Close()
		t.Fatal("unsigned inner accepted")
	}
	if !probe.requested {
		t.Fatal("inner probe not exercised")
	}
	// The administrator, invitation and infrastructure identities are not SSH
	// login credentials, and neither are the target's own host and route keys.
	tuple, _ := id.Tuple()
	routePub, _ := ssh.NewPublicKey(ed25519.PublicKey(tuple.RoutePublic[:]))
	hostSigner, _ := id.HostSigner()
	infrastructureSigners := []ssh.Signer{}
	for _, raw := range []string{f.document.Server.GatewayHostPrivateKey, f.document.Server.RoutingTicketSigningKey, f.document.Infrastructure.HostCAPrivateKey} {
		key, _ := base64.StdEncoding.DecodeString(raw)
		signer, e := ssh.NewSignerFromKey(ed25519.PrivateKey(key))
		if e != nil {
			t.Fatal(e)
		}
		infrastructureSigners = append(infrastructureSigners, signer)
	}
	routeProbe := &publicOnlySigner{public: routePub}
	for _, signer := range append([]ssh.Signer{hostSigner, routeProbe}, infrastructureSigners...) {
		if c, e := innerClient(t, g, b, signer); e == nil {
			c.Close()
			t.Fatal("wrong-purpose identity")
		}
	}
	if routeProbe.requested {
		t.Fatal("route identity offered as login candidate")
	}
	for range 2 {
		if c, e := innerClient(t, g, b, p02UnregisteredSigner(t)); e == nil {
			c.Close()
			t.Fatal("unrelated admin/invitation credential")
		}
	}
	g.Close()
	waitTarget(t, target, func(s session.Status) bool { return s.AuthenticatedConnections == 0 })
	waitStreams(t, f.service, 0)
	askpass := buildAskpassCanary(t)
	tools := f.openSSH(t)
	for _, which := range []string{"success", "unregistered-key"} {
		t.Run("openssh-"+which, func(t *testing.T) {
			helper := tools
			if which == "unregistered-key" {
				helper = helperfixture.NewOpenSSH(t, f.knownText, helperfixture.NewHelper(t, "mallory"))
			}
			parent := filepath.Join(t.TempDir(), "space Unicode 主控")
			if e := os.Mkdir(parent, 0700); e != nil {
				t.Fatal(e)
			}
			hostile := p02HostileSSHEnvironment(t, parent, askpass)
			waitStreams(t, f.service, 0)
			waitTarget(t, target, func(s session.Status) bool { return s.State == session.Waiting && s.AuthenticatedConnections == 0 })
			authenticated, out, failure, e := p02RunOpenSSH(t, f, target, helper, b, hostile.env)
			hostile.assertUnused(t)
			if len(out) != 0 {
				t.Fatal("unexpected stdout")
			}
			if strings.Contains(strings.ToLower(failure), "timed out") || strings.Contains(strings.ToLower(failure), "timeout") {
				t.Fatal("connection timeout cannot stand in for authentication rejection")
			}
			switch which {
			case "success":
				if !authenticated {
					t.Fatalf("standalone SSH did not authenticate: %v; %s", e, sshDiagnostic(failure, parent, helper.Dir, askpass, b.SessionID))
				}
			case "unregistered-key":
				var exit *exec.ExitError
				if authenticated || !errors.As(e, &exit) || exit.ExitCode() != 255 || !strings.Contains(failure, "Permission denied (publickey)") {
					t.Fatalf("unregistered key status %v; %s", e, sshDiagnostic(failure, parent, helper.Dir, askpass, b.SessionID))
				}
			}
			waitTarget(t, target, func(s session.Status) bool { return s.AuthenticatedConnections == 0 })
			waitStreams(t, f.service, 0)
		})
	}
	t.Run("openssh-process-cancel", func(t *testing.T) {
		// Ending the helper's OpenSSH process (as Ctrl-C would) drains the
		// authenticated connection and every relay stream.
		waitStreams(t, f.service, 0)
		waitTarget(t, target, func(s session.Status) bool { return s.State == session.Waiting && s.AuthenticatedConnections == 0 })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cmd := exec.CommandContext(ctx, tools.SSH, append([]string{"-N"}, tools.SSHArgsTo(b.config().Endpoint)...)...)
		cmd.Env = tools.Env()
		stop, join, e := startOwnedSSH(cmd)
		if e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() { done <- join() }()
		waitTarget(t, target, func(s session.Status) bool { return s.AuthenticatedConnections == 1 })
		if e = stop(); e != nil {
			t.Fatal("owned subtree drain failed", e)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("helper process tree not joined")
		}
		waitTarget(t, target, func(s session.Status) bool { return s.AuthenticatedConnections == 0 })
		waitStreams(t, f.service, 0)
	})
	// After the user stops sharing, the printed session ID routes nowhere and
	// a fresh target is reachable only under its own new session ID.
	target.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, e := helperclient.Dial(ctx, b.config()); e == nil || !helperclient.FailedAt(e, helperclient.StageTunnel) {
		if c != nil {
			c.Close()
		}
		t.Fatal("stopped session still routable", e)
	}
	fresh, e := session.NewTarget(context.Background(), d, f.server.Client(), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Stop()
	_ = fresh.Authorize(true, nil)
	_ = fresh.Start(f.invite())
	waitTarget(t, fresh, func(s session.Status) bool { return s.State == session.Waiting })
	freshID, _ := fresh.Identity()
	freshRoute := f.route(t, freshID)
	if freshRoute.SessionID == b.SessionID {
		t.Fatal("fresh target reused the stopped session ID")
	}
	if c, e := helperclient.Dial(ctx, b.config()); e == nil {
		c.Close()
		t.Fatal("old session ID reached the fresh target")
	}
	freshRoute.dial(t)
}

type publicOnlySigner struct {
	public    ssh.PublicKey
	requested bool
}

func (p *publicOnlySigner) PublicKey() ssh.PublicKey { return p.public }
func (p *publicOnlySigner) Sign(_ io.Reader, _ []byte) (*ssh.Signature, error) {
	p.requested = true
	return nil, errors.New("unsigned")
}

// p02Hostile is a calibrated hostile local environment: a live agent socket,
// a forced askpass program and a home directory whose ~/.ssh/config would run
// a local hook. The helper's isolated OpenSSH must consult none of them.
type p02Hostile struct {
	env           []string
	used          <-chan struct{}
	closeAgent    func()
	canary        string
	askpassMarker string
}

func p02HostileSSHEnvironment(t *testing.T, parent, askpass string) *p02Hostile {
	t.Helper()
	sshPath, e := exec.LookPath("ssh")
	if e != nil {
		t.Skip("system OpenSSH client not installed; system OpenSSH path not verified")
	}
	h := &p02Hostile{canary: filepath.Join(parent, "canary"), askpassMarker: filepath.Join(parent, "askpass-canary")}
	badConfig := filepath.Join(parent, "untrusted-config")
	hook := canaryCommand(h.canary)
	if e = os.WriteFile(badConfig, []byte("Host *\n ProxyCommand "+hook+"\n PermitLocalCommand yes\n LocalCommand "+hook+"\n RemoteCommand "+hook+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	// Calibrate: the hook really runs when OpenSSH reads that config.
	positive := exec.Command(sshPath, "-F", badConfig, "synthetic.invalid")
	positive.Env = append(os.Environ(), "HOME="+parent, "USERPROFILE="+parent)
	_ = positive.Run()
	if _, e = os.Stat(h.canary); e != nil {
		t.Fatal("canary fixture did not execute", e)
	}
	_ = os.Remove(h.canary)
	homeSSH := filepath.Join(parent, ".ssh")
	_ = os.Mkdir(homeSSH, 0700)
	raw, _ := os.ReadFile(badConfig)
	_ = os.WriteFile(filepath.Join(homeSSH, "config"), raw, 0600)
	// A real platform agent endpoint is calibrated with ssh-add, then a fresh
	// listener proves neither the outer nor inner SSH consults it.
	agentPath, used, closeAgent := agentCanary(t)
	addPath, e := exec.LookPath("ssh-add")
	if e != nil {
		t.Fatal("required native ssh-add missing")
	}
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 3*time.Second)
	agentProbe := exec.CommandContext(probeCtx, addPath, "-l")
	agentProbe.Env = append(os.Environ(), "SSH_AUTH_SOCK="+agentPath)
	_ = agentProbe.Run()
	probeCancel()
	select {
	case <-used:
	default:
		closeAgent()
		t.Fatal("agent canary calibration failed")
	}
	closeAgent()
	agentPath, h.used, h.closeAgent = agentCanary(t)
	t.Cleanup(h.closeAgent)
	h.env = []string{"HOME=" + parent, "USERPROFILE=" + parent, "SSH_AUTH_SOCK=" + agentPath, "SSH_ASKPASS=" + askpass, "SSH_ASKPASS_REQUIRE=force", "DISPLAY=synthetic", "SYT_CANARY=" + h.askpassMarker, "SYT_CANARY_DELAY=0s"}
	return h
}

func (h *p02Hostile) assertUnused(t *testing.T) {
	t.Helper()
	select {
	case <-h.used:
		t.Fatal("isolated SSH consulted local agent")
	default:
	}
	if _, e := os.Stat(h.askpassMarker); !os.IsNotExist(e) {
		t.Fatal("isolated SSH invoked askpass")
	}
	if _, e := os.Stat(h.canary); !os.IsNotExist(e) {
		t.Fatal("untrusted hook executed")
	}
}

// p02RunOpenSSH runs the helper's `ssh -J JUMP SESSION-ID -N` in env and
// reports whether the target counted exactly one authenticated connection
// before the process was ended; the ERROR-level transcript is test-only.
func p02RunOpenSSH(t *testing.T, f *fixture, target *session.Target, tools *helperfixture.OpenSSH, r helperRoute, env []string) (bool, []byte, string, error) {
	t.Helper()
	trace := filepath.Join(t.TempDir(), "ssh-trace")
	if e := os.WriteFile(trace, nil, 0600); e != nil {
		t.Fatal(e)
	}
	args := append([]string{"-E", trace, "-o", "LogLevel=ERROR", "-N"}, tools.SSHArgsTo(r.config().Endpoint)...)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tools.SSH, args...)
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = tools.Dir
	cmd.Env = append(tools.Env(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	stop, join, e := startOwnedSSH(cmd)
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	done := make(chan error, 1)
	go func() { done <- join() }()
	authenticated, joined := false, false
	for !authenticated && !joined {
		status, changed := target.Snapshot()
		if status.AuthenticatedConnections == 1 {
			authenticated = true
			break
		}
		select {
		case e = <-done:
			joined = true
		case <-changed:
		case <-ctx.Done():
			cancel()
			e = <-done
			joined = true
		}
	}
	cancel()
	if e := stop(); e != nil {
		t.Fatal("owned subtree drain failed", e)
	}
	if !joined {
		e = <-done
	}
	raw, _ := os.ReadFile(trace)
	return authenticated, stdout.Bytes(), stderr.String() + string(raw), e
}

func buildAskpassCanary(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "askpass.go")
	binary := filepath.Join(dir, "askpass")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	raw := []byte(`package main
import("os";"fmt";"time")
func main(){
 marker:=os.Getenv("SYT_CANARY")
 if os.WriteFile(marker,[]byte("entered"),0600)!=nil{os.Exit(1)}
 if raw:=os.Getenv("SYT_CANARY_DELAY");raw!=""{
  delay,e:=time.ParseDuration(raw);if e!=nil||delay<0||delay>6*time.Second{os.Exit(2)}
  time.Sleep(delay)
 }
 if os.WriteFile(marker,[]byte("responded"),0600)!=nil{os.Exit(3)}
 fmt.Println("synthetic-passphrase")
}
`)
	if e := os.WriteFile(source, raw, 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("go", "build", "-o", binary, source)
	if output, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("build askpass %v %s", e, output)
	}
	// Measure first native execution separately from the SSH trials. This
	// catches broken/blocked native fixtures rather than attributing their
	// startup to SSH.
	marker := filepath.Join(dir, "calibration")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	calibrate := exec.CommandContext(ctx, binary)
	calibrate.Env = append(os.Environ(), "SYT_CANARY="+marker, "SYT_CANARY_DELAY=0s")
	var stdout, stderr bytes.Buffer
	calibrate.Stdout, calibrate.Stderr = &stdout, &stderr
	started := time.Now()
	e := calibrate.Run()
	elapsed := time.Since(started)
	state, readErr := os.ReadFile(marker)
	if e != nil || readErr != nil || string(state) != "responded" || stdout.String() != "synthetic-passphrase\n" || stderr.Len() != 0 {
		t.Fatalf("native askpass calibration failed: elapsed=%s exit=%v marker=%t exact-stdout=%t empty-stderr=%t", elapsed, e, readErr == nil && string(state) == "responded", stdout.String() == "synthetic-passphrase\n", stderr.Len() == 0)
	}
	if e := os.Remove(marker); e != nil {
		t.Fatal("remove askpass calibration marker", e)
	}
	t.Logf("native askpass first execution: %s", elapsed)
	return binary
}

// sshDiagnostic is failure-only, bounded synthetic test evidence. It removes
// local account/path values and synthetic session/fingerprint values.
func sshDiagnostic(raw string, values ...string) string {
	if current, e := user.Current(); e == nil {
		values = append(values, current.HomeDir, current.Username)
		if _, name, ok := strings.Cut(current.Username, `\`); ok {
			values = append(values, name)
		}
	}
	values = append(values, os.TempDir(), os.Getenv("USERPROFILE"), os.Getenv("USERNAME"), os.Getenv("USER"), os.Getenv("USERDOMAIN"))
	for _, v := range values {
		if v != "" {
			raw = strings.ReplaceAll(raw, v, "<local>")
		}
	}
	raw = regexp.MustCompile(`SHA256:[A-Za-z0-9+/]+`).ReplaceAllString(raw, "<pin>")
	if len(raw) > 12000 {
		raw = raw[len(raw)-12000:]
	}
	return raw
}

// TestP02OpenSSHNativeMatrix gives every trial a fresh target: no delayed earlier
// authentication can satisfy its required 0 -> 1 -> 0 state transition. Each
// trial runs the helper's real `ssh -J` with only the published known_hosts
// lines and the registered identity, in a default and a hostile environment.
func TestP02OpenSSHNativeMatrix(t *testing.T) {
	askpass := buildAskpassCanary(t)
	for _, environment := range []string{"default", "hostile"} {
		t.Run(environment, func(t *testing.T) {
			f := newFixture(t)
			tools := f.openSSH(t)
			d := f.document
			d.Server.PublicURL = f.server.URL
			target, e := session.NewTarget(context.Background(), d, f.server.Client(), nil)
			if e != nil {
				t.Fatal(e)
			}
			defer target.Stop()
			_ = target.Authorize(true, nil)
			if e = target.Start(f.invite()); e != nil {
				t.Fatal(e)
			}
			waitTarget(t, target, func(s session.Status) bool { return s.State == session.Waiting && s.AuthenticatedConnections == 0 })
			waitStreams(t, f.service, 0)
			id, _ := target.Identity()
			b := f.route(t, id)
			parent := filepath.Join(t.TempDir(), "matrix 主控")
			if e = os.Mkdir(parent, 0700); e != nil {
				t.Fatal(e)
			}
			var env []string
			var hostile *p02Hostile
			if environment == "hostile" {
				hostile = p02HostileSSHEnvironment(t, parent, askpass)
				env = hostile.env
			}
			authenticated, out, failure, e := p02RunOpenSSH(t, f, target, tools, b, env)
			t.Logf("native progress read=%d written=%d authenticated=%t", f.nativeRead.Load(), f.nativeWritten.Load(), authenticated)
			if !authenticated {
				t.Fatalf("fresh native trial did not authenticate: %v; %s", e, sshDiagnostic(failure, parent, tools.Dir, askpass, b.SessionID))
			}
			waitTarget(t, target, func(s session.Status) bool { return s.State == session.Waiting && s.AuthenticatedConnections == 0 })
			waitStreams(t, f.service, 0)
			if hostile != nil {
				hostile.assertUnused(t)
			}
			if len(out) != 0 {
				t.Fatal("unexpected stdout")
			}
		})
	}
}
