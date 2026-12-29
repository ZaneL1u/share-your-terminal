//go:build !windows

package integration

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
)

func issuerEndpoint(t *testing.T, dir string) string {
	t.Helper()
	short, e := os.MkdirTemp("", "syt-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	return filepath.Join(short, "issuer.sock")
}

// TestP02CompiledShutdown exercises the actual two CLI binaries with verified
// synthetic TLS and SIGTERM. Windows process-control semantics differ; its
// context/IPC/ACL tests run natively without pretending SIGTERM is supported.
func TestP02CompiledShutdown(t *testing.T) {
	f := newFixture(t)
	url := f.server.URL
	listen := f.server.Listener.Addr().String()
	f.close()
	f.document.Server.HTTPListen = listen
	f.document.Server.PublicURL = url
	f.document.Server.SSHListen = freeAddress(t)
	advertise(t, &f.document, f.document.Server.SSHListen)
	raw, e := config.Encode(f.document)
	if e != nil {
		t.Fatal(e)
	}
	configPath := filepath.Join(f.dir, "server.toml")
	if e = os.WriteFile(configPath, raw, 0600); e != nil {
		t.Fatal(e)
	}
	binaries := map[string]string{}
	for _, name := range []string{"syt-server", "syt"} {
		binaries[name] = compiledBinary(t, name)
	}

	endpoint := issuerEndpoint(t, f.dir)
	var serverOut, serverErr bytes.Buffer
	server := exec.Command(binaries["syt-server"], "serve", "--config", configPath, "--issuer", endpoint)
	server.Stdout = &serverOut
	server.Stderr = &serverErr
	server.Env = cleanEnvironment()
	if e = server.Start(); e != nil {
		t.Fatal(e)
	}
	serverJoined := false
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Wait() }()
	defer func() {
		if !serverJoined {
			server.Process.Kill()
			<-serverDone
		}
	}()
	client, e := controller.TrustedTLSClient(f.document.TLS.CertificateFile)
	if e != nil {
		t.Fatal(e)
	}
	client.Timeout = time.Second
	deadline := time.After(5 * time.Second)
	for {
		response, e := client.Get(url + "/health")
		if e == nil {
			response.Body.Close()
			if response.StatusCode == 200 {
				break
			}
		}
		select {
		case e := <-serverDone:
			serverJoined = true
			t.Fatalf("server exited: %v %s", e, serverErr.String())
		case <-deadline:
			t.Fatal("server not ready")
		case <-time.After(5 * time.Millisecond):
		}
	}
	invitation := filepath.Join(f.dir, "cli-invitation")
	issue := exec.Command(binaries["syt-server"], "admin", "invite", "--config", configPath, "--issuer", endpoint, "--output", invitation)
	issue.Env = cleanEnvironment()
	if output, e := issue.CombinedOutput(); e != nil || len(output) != 0 {
		t.Fatalf("issuer failed or disclosed output: %v", e)
	}
	// A new session has no controlling terminal: typed stdin is never consent.
	denial := exec.Command(binaries["syt"], "host", "--lang", "en", "--relay", url, "--invitation-file", invitation)
	denial.Env = cleanEnvironment()
	denial.Stdin = strings.NewReader("yes\n")
	denial.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var denialOut, denialErr bytes.Buffer
	denial.Stdout = &denialOut
	denial.Stderr = &denialErr
	if e := denial.Run(); e == nil || denial.ProcessState.ExitCode() != 3 || denialOut.Len() != 0 || denialErr.String() != "share-your-terminal: no interactive terminal for consent, so access was refused; to consent at launch, rerun with --yes\nshare-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n" {
		t.Fatalf("non-TTY denial did not fail closed: %q", denialErr.String())
	}

	health := exec.Command(binaries["syt-server"], "health", "--config", configPath, "--tls-ca-file", f.document.TLS.CertificateFile)
	health.Env = cleanEnvironment()
	if output, e := health.CombinedOutput(); e != nil || len(output) != 0 {
		t.Fatalf("health failed: %v", e)
	}
	var hostOut, hostErr compiledLockedOutput
	var hostMu sync.Mutex
	hostOut.mu, hostErr.mu = &hostMu, &hostMu
	hostOut.out, hostErr.out = &bytes.Buffer{}, &bytes.Buffer{}
	host := exec.Command(binaries["syt"], "host", "--yes", "--show-tui=false", "--lang", "en", "--relay", url, "--invitation-file", invitation, "--tls-ca-file", f.document.TLS.CertificateFile)
	host.Env = cleanEnvironment()
	host.Stdout = &hostOut
	host.Stderr = &hostErr
	if e = host.Start(); e != nil {
		t.Fatal(e)
	}
	hostJoined := false
	hostDone := make(chan error, 1)
	go func() { hostDone <- host.Wait() }()
	defer func() {
		if !hostJoined {
			host.Process.Kill()
			<-hostDone
		}
	}()
	snapshot := func(b *bytes.Buffer) string { hostMu.Lock(); defer hostMu.Unlock(); return b.String() }
	var line0 helperclient.Endpoint
	deadline = time.After(5 * time.Second)
	for {
		if line, _, ok := strings.Cut(snapshot(hostOut.out), "\n"); ok {
			if line0, e = helperclient.ParseCommand(line); e != nil || line0.Gateway != f.document.Server.SSHListen {
				t.Fatal("host printed no helper line", e)
			}
			break
		}
		select {
		case e := <-hostDone:
			hostJoined = true
			t.Fatalf("host exited: %v %s", e, snapshot(hostErr.out))
		case <-deadline:
			t.Fatal("host did not print its helper line")
		case <-time.After(5 * time.Millisecond):
		}
	}
	// The registered helper key reaches the consented host through that line.
	helper := helperclient.Config{Endpoint: line0, Known: fetchKnownHosts(t, client, url), Signer: f.helper.Signer, Timeout: 3 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, e := helperclient.Dial(ctx, helper)
	if e != nil {
		t.Fatal("helper could not reach the consented host", e)
	}
	c.Close()
	if e = host.Process.Signal(syscall.SIGTERM); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-hostDone:
		hostJoined = true
		if e != nil {
			t.Fatal("host did not gracefully exit", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("host did not join")
	}
	// Graceful exit ends the grant: the printed line routes nowhere.
	if c, e := helperclient.Dial(ctx, helper); e == nil || !helperclient.FailedAt(e, helperclient.StageTunnel) {
		if c != nil {
			c.Close()
		}
		t.Fatal("session still routable after graceful exit", e)
	}
	if snapshot(hostOut.out) != "ssh -J "+line0.Jump+" "+line0.SessionID+"\n" || !headlessStateOnly(snapshot(hostErr.out)) {
		t.Fatal("host leaked diagnostics", snapshot(hostErr.out))
	}
	if e = server.Process.Signal(syscall.SIGTERM); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-serverDone:
		serverJoined = true
		if e != nil {
			t.Fatal("server did not gracefully exit", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not join")
	}
	if _, e = os.Stat(endpoint); !os.IsNotExist(e) {
		t.Fatal("issuer endpoint retained")
	}
	if serverOut.Len() != 0 || serverErr.Len() != 0 {
		t.Fatal("server emitted content")
	}
}
func cleanEnvironment() []string {
	var result []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(entry), "SYT_") {
			result = append(result, entry)
		}
	}
	return result
}

func canaryCommand(path string) string { return "touch '" + path + "'" }

func agentCanary(t *testing.T) (string, <-chan struct{}, func()) {
	t.Helper()
	dir, e := os.MkdirTemp("", "syt-agent-")
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "agent")
	l, e := net.Listen("unix", path)
	if e != nil {
		t.Fatal(e)
	}
	used := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, e := l.Accept()
		if e == nil {
			close(used)
			c.Close()
		}
	}()
	var once sync.Once
	return path, used, func() { once.Do(func() { l.Close(); <-done; os.RemoveAll(dir) }) }
}

func startOwnedSSH(cmd *exec.Cmd) (func() error, func() error, error) {
	return controller.StartOpenSSH(cmd)
}

func watchDescendant(t *testing.T, pid int) func() {
	t.Helper()
	return func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "ps", "-p", strconv.Itoa(pid), "-o", "stat=").Output()
		if err != nil {
			if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 1 && ctx.Err() == nil {
				return // No process matched.
			}
			t.Fatalf("query controlled group descendant: %v", err)
		}
		if status := strings.TrimSpace(string(out)); status != "" && !strings.HasPrefix(status, "Z") {
			t.Fatal("controlled group descendant alive")
		}
	}
}
