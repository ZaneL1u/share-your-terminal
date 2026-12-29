package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"golang.org/x/term"
	"net/http/httptest"
)

// lockedBuffer is a concurrency-safe diagnostics sink.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type invitationRelay struct {
	service *relay.Service
	server  *httptest.Server
	args    []string
	dir     string
}

func newInvitationRelay(t *testing.T, require bool) *invitationRelay {
	t.Helper()
	d := config.Defaults()
	d.Registration.RequireInvitation = require
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	service, e := relay.NewService(d, relay.Infrastructure{Signing: signing, Gateway: gateway, HostCA: ca})
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewTLSServer(service)
	t.Cleanup(func() { service.Close(); server.Close() })
	// Protected local files require an owner-only, non-symlinked directory.
	// os.Chmod does not change a Windows DACL, and hosted runners' temporary
	// directories grant other principals access, so the fixture is created
	// with the product's own private-directory primitive on every OS.
	base, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal("temporary directory", e)
	}
	dir := filepath.Join(base, "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal("private directory", e)
	}
	caFile := filepath.Join(dir, "ca.pem")
	// WritePrivate sets the current user as owner; an elevated Windows
	// token would otherwise make the Administrators group the owner.
	if e = controller.WritePrivate(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})); e != nil {
		t.Fatal(e)
	}
	args := []string{"host", "--yes", "--relay", server.URL, "--tls-ca-file", caFile}
	return &invitationRelay{service: service, server: server, args: args, dir: dir}
}

// runHost runs share-your-terminal host until stderr contains want or the host exits. With
// headless set it runs the host assembly directly with the TUI disabled, so
// a developer's terminal is never taken over; exit codes are then 0 or 1.
func runHost(t *testing.T, args []string, want string, headless bool) (code int, stderr string, matched bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out, errout lockedBuffer
	done := make(chan int, 1)
	if headless {
		values := map[string]string{}
		for i := 1; i+1 < len(args); i += 2 {
			if args[i] == "--yes" {
				i--
				continue
			}
			values[strings.TrimPrefix(args[i], "--")] = args[i+1]
		}
		d := config.Defaults()
		d.Launch.ShowTUI = false
		o := cli.Options{Command: cli.Host, Values: values, Switches: map[string]bool{"yes": true}}
		go func() {
			if e := hostWithOutput(ctx, o, d, &out, &errout); e != nil {
				done <- 1
				return
			}
			done <- 0
		}()
	} else {
		go func() { done <- runContext(ctx, args, &out, &errout) }()
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case code = <-done:
			return code, errout.String(), strings.Contains(errout.String(), want)
		case <-tick.C:
			if strings.Contains(errout.String(), want) {
				cancel()
				return <-done, errout.String(), true
			}
		}
	}
}

// TestP09HostRegistersWithoutInvitation: against the default platform the
// host neither reads nor prompts for an invitation and starts sharing.
func TestP09HostRegistersWithoutInvitation(t *testing.T) {
	r := newInvitationRelay(t, false)
	code, stderr, matched := runHost(t, r.args, "share-your-terminal: SHARING:", true)
	if !matched || code != 0 || strings.Contains(stderr, "INVITATION") || strings.Contains(stderr, "REGISTRATION") {
		t.Fatalf("open registration: %d %q", code, stderr)
	}
	if issued, routes, _, _ := r.service.Authority().Counts(); issued != 0 || routes != 1 {
		t.Fatal("counts", issued, routes)
	}
}

// TestP09HostRequiredInvitationFromFile: a platform that requires an
// invitation accepts one from the protected local file, never argv.
func TestP09HostRequiredInvitationFromFile(t *testing.T) {
	r := newInvitationRelay(t, true)
	invite, e := r.service.Authority().Issue()
	if e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(r.dir, "invitation")
	if e = controller.WritePrivate(file, relay.InvitationText(invite)); e != nil {
		t.Fatal(e)
	}
	code, stderr, matched := runHost(t, append(append([]string(nil), r.args...), "--invitation-file", file), "share-your-terminal: SHARING:", true)
	if !matched || code != 0 {
		t.Fatalf("invited registration: %d %q", code, stderr)
	}
	if strings.Contains(strings.Join(r.args, " "), string(relay.InvitationText(invite))[:16]) {
		t.Fatal("invitation in argv")
	}
}

// hasLocalTerminal mirrors consent.LocalInput's terminal requirement.
func hasLocalTerminal() bool {
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	f, e := os.OpenFile(name, os.O_RDWR, 0)
	if e != nil {
		return false
	}
	defer f.Close()
	return term.IsTerminal(int(f.Fd()))
}

// TestP09HostRequiredInvitationWithoutTerminal: without a file or a local
// terminal the host stops with an explicit, fixed diagnostic.
func TestP09HostRequiredInvitationWithoutTerminal(t *testing.T) {
	if hasLocalTerminal() {
		t.Skip("a local terminal is attached; the hidden prompt path needs interactive input")
	}
	r := newInvitationRelay(t, true)
	code, stderr, _ := runHost(t, r.args, "\x00never", false)
	want := pauseDiagnostic(session.ErrInvitationRequired) + "share-your-terminal: INVITATION_REQUIRED: this platform requires a registration invitation; supply it with --invitation-file FILE or on a local terminal\n"
	if code != 1 || stderr != want {
		t.Fatalf("required without terminal: %d %q", code, stderr)
	}
	if _, routes, _, _ := r.service.Authority().Counts(); routes != 0 {
		t.Fatal("route admitted without invitation")
	}
}

func TestP09InvitationRequiredDiagnostic(t *testing.T) {
	if pauseDiagnostic(session.ErrInvitationRequired) != "share-your-terminal: INVITATION_REQUIRED: this platform requires a registration invitation; enter it locally; this process retains local consent\n" {
		t.Fatal("invitation diagnostic changed")
	}
	var out bytes.Buffer
	if run([]string{"host", "--help"}, &out, &out) != 0 || !strings.Contains(out.String(), "only when the platform requires one") {
		t.Fatal("help does not describe the optional invitation")
	}
}
