package session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"golang.org/x/crypto/ssh"
)

// certPlatform is an in-test platform (WSS registration plus SSH gateway)
// with one registered helper key.
type certPlatform struct {
	infra   relay.Infrastructure
	service *relay.Service
	server  *httptest.Server
	port    int
}

func newCertPlatform(t *testing.T, helper ssh.PublicKey, withCA bool) *certPlatform {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	port := l.Addr().(*net.TCPAddr).Port
	d := config.Defaults()
	d.Limits.MaxLoginAttemptsPerMinutePerSource = 1000
	d.Limits.MaxRegistrationAttemptsPerMinutePerSource = 1000
	d.Server.SSHAdvertiseHost = "127.0.0.1"
	d.Server.SSHAdvertisePort = uint16(port)
	d.Helpers = []config.Helper{{Name: "helper", PublicKey: strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(helper)), "\n"), Enabled: true, AddedAt: time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)}}
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	infra := relay.Infrastructure{Signing: signing, Gateway: gateway}
	if withCA {
		_, infra.HostCA, _ = ed25519.GenerateKey(rand.Reader)
	}
	service, e := relay.NewService(d, infra)
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewTLSServer(service)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- service.ServeSSH(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		service.Close()
		server.Close()
		<-done
	})
	return &certPlatform{infra: infra, service: service, server: server, port: port}
}

// knownHosts renders the helper known_hosts for this platform's gateway under
// a chosen host CA, exactly as the platform publishes it.
func (p *certPlatform) knownHosts(t *testing.T, ca ed25519.PrivateKey) []byte {
	t.Helper()
	i := p.infra
	i.HostCA = ca
	b, e := i.KnownHosts("127.0.0.1", uint16(p.port))
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func writePrivateKey(t *testing.T, path string, key ed25519.PrivateKey) {
	t.Helper()
	block, e := ssh.MarshalPrivateKey(key, "")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, pem.EncodeToMemory(block), 0o600); e != nil {
		t.Fatal(e)
	}
}

// TestP09OpenSSHVerifiesHostCertificate drives the system OpenSSH client with
// the helper's one-line form, `ssh -J <gateway> <session ID>`, through a real
// in-test gateway to a real target, trusting only the published known_hosts.
// One registered helper key authenticates both the gateway and the inner hop.
func TestP09OpenSSHVerifiesHostCertificate(t *testing.T) {
	sshPath, e := exec.LookPath("ssh")
	if e != nil {
		t.Skip("system OpenSSH client not installed; host certificates are verified only by the x/crypto/ssh tests")
	}
	dir := t.TempDir()
	_, helperKey, _ := ed25519.GenerateKey(rand.Reader)
	helperSigner, _ := ssh.NewSignerFromKey(helperKey)
	helperPath := filepath.Join(dir, "helper_ed25519")
	writePrivateKey(t, helperPath, helperKey)
	empty := filepath.Join(dir, "empty_known_hosts")
	if e = os.WriteFile(empty, nil, 0o600); e != nil {
		t.Fatal(e)
	}
	// register starts a real executing target and returns its session ID once
	// it is online, which implies it received the platform's helper list.
	register := func(p *certPlatform) string {
		t.Helper()
		id, _ := identity(t)
		invite, e := p.service.Authority().Issue()
		if e != nil {
			t.Fatal(e)
		}
		d := config.Defaults()
		d.Server.PublicURL = p.server.URL
		reg, e := id.DialExecutionConfigured(context.Background(), d, invite, p.server.Client(), process.Options{})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(reg.Close)
		return reg.SessionID()
	}
	// run uses the one registered helper key for both the gateway and the
	// inner hop, with an arbitrary inner username.
	run := func(t *testing.T, p *certPlatform, sessionID, key string, knownHosts []byte, alias string, options ...string) (string, string, int) {
		t.Helper()
		kh := filepath.Join(t.TempDir(), "known_hosts")
		if e := os.WriteFile(kh, knownHosts, 0o600); e != nil {
			t.Fatal(e)
		}
		cfg := "Host 127.0.0.1\n  User helper\n  IdentityFile \"" + helperPath + "\"\n" +
			"Host syt-*\n  User anyone\n  IdentityFile \"" + key + "\"\n"
		if alias != "" {
			cfg += "  HostKeyAlias " + alias + "\n"
		}
		cfg += "Host *\n  IdentitiesOnly yes\n  IdentityAgent none\n  UserKnownHostsFile \"" + kh + "\"\n  GlobalKnownHostsFile \"" + empty + "\"\n" +
			"  StrictHostKeyChecking yes\n  BatchMode yes\n  CheckHostIP no\n  UpdateHostKeys no\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n" +
			"  ControlMaster no\n  ControlPath none\n  ForwardAgent no\n  ConnectTimeout 10\n  LogLevel ERROR\n"
		cfgPath := filepath.Join(t.TempDir(), "ssh_config")
		if e := os.WriteFile(cfgPath, []byte(cfg), 0o600); e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		args := append(append([]string{"-F", cfgPath}, options...), "-J", "127.0.0.1:"+strconv.Itoa(p.port), sessionID, "echo syt-cert-ok")
		cmd := exec.CommandContext(ctx, sshPath, args...)
		var env []string
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "SSH_AUTH_SOCK=") && !strings.HasPrefix(kv, "SSH_ASKPASS") {
				env = append(env, kv)
			}
		}
		cmd.Env = env
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		e := cmd.Run()
		code := 0
		if e != nil {
			exit, ok := e.(*exec.ExitError)
			if !ok {
				t.Fatal(e)
			}
			code = exit.ExitCode()
		}
		return stdout.String(), stderr.String(), code
	}
	// refused requires OpenSSH's host verification failure, plus the stated
	// reason when one is given, so a gateway or login failure cannot pass.
	refused := func(t *testing.T, reason string) func(string, string, int) {
		return func(stdout, stderr string, code int) {
			t.Helper()
			if code != 255 || stdout != "" || !strings.Contains(stderr, "Host key verification failed") || !strings.Contains(stderr, reason) {
				t.Fatalf("wrong host identity not refused: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
		}
	}

	certified := newCertPlatform(t, helperSigner.PublicKey(), true)
	first := register(certified)
	second := register(certified)
	published := certified.knownHosts(t, certified.infra.HostCA)

	t.Run("correct certificate accepted with legacy known hosts", func(t *testing.T) {
		stdout, stderr, code := run(t, certified, first, helperPath, bytes.ReplaceAll(published, []byte("share-your-terminal-*,syt-*"), []byte("syt-*")), "")
		if code != 0 || strings.TrimSpace(stdout) != "syt-cert-ok" {
			t.Fatalf("certified target refused: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
	t.Run("unregistered inner key refused", func(t *testing.T) {
		// The registered key passes the gateway, but the inner hop offers a
		// key the platform never listed, so the target itself refuses it.
		_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
		other := filepath.Join(t.TempDir(), "other_ed25519")
		writePrivateKey(t, other, otherKey)
		// The inner hop must have verified the target and offered the
		// unregistered key, and the target must have refused it.
		stdout, stderr, code := run(t, certified, first, other, published, "", "-o", "LogLevel=DEBUG1")
		verified := "Host '" + first + "' is known and matches"
		otherPublic, _ := ssh.NewPublicKey(otherKey.Public())
		offered := ssh.FingerprintSHA256(otherPublic)
		// With the target's MaxAuthTries of 1, OpenSSH reports the target's
		// refusal as a closed connection, a permission denial or a disconnect
		// for too many authentication failures depending on timing.
		targetRefused := strings.Contains(stderr, "Connection closed") || strings.Contains(stderr, "Permission denied") ||
			strings.Contains(stderr, "Received disconnect") && strings.Contains(strings.ToLower(stderr), "too many authentication failures")
		if code != 255 || stdout != "" || !strings.Contains(stderr, verified) || !strings.Contains(stderr, "Offering public key: ") || !strings.Contains(stderr, offered) || strings.Contains(stderr, "Authenticated to "+first) || !targetRefused {
			t.Fatalf("unregistered inner key not refused by the target: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
	t.Run("certificate for another session ID refused", func(t *testing.T) {
		// The helper expects the second session but is answered with the
		// first session's validly signed certificate.
		refused(t, "not a listed principal")(run(t, certified, first, helperPath, published, second))
	})
	t.Run("wrong principal refused", func(t *testing.T) {
		refused(t, "not a listed principal")(run(t, certified, first, helperPath, published, "syt-aaaaaaaaaa"))
	})
	t.Run("wrong CA refused", func(t *testing.T) {
		_, rogue, _ := ed25519.GenerateKey(rand.Reader)
		refused(t, "")(run(t, certified, first, helperPath, certified.knownHosts(t, rogue), ""))
	})
	t.Run("plain host key refused", func(t *testing.T) {
		// A platform without a host CA leaves its target serving the plain
		// key; the helper trusts only a CA, so the key is not accepted.
		plain := newCertPlatform(t, helperSigner.PublicKey(), false)
		sessionID := register(plain)
		refused(t, "")(run(t, plain, sessionID, helperPath, plain.knownHosts(t, certified.infra.HostCA), ""))
	})
}
