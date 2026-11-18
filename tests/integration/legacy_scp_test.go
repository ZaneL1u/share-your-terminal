package integration

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"golang.org/x/crypto/ssh"
)

// fr017Target registers an in-process consenting target with the given policy
// and process options, and returns its helper route plus an inner client.
func fr017Target(t *testing.T, sink activity.Sink, o process.Options, configure func(*config.Document)) (*fixture, helperRoute, func() *ssh.Client) {
	t.Helper()
	f := newFixture(t)
	id, _ := target(t)
	d := f.document
	d.Server.PublicURL = f.server.URL
	d.Access.AllowSFTP = true
	configure(&d)
	o.Sink = sink
	reg, e := id.DialExecutionConfigured(context.Background(), d, f.invite(), f.server.Client(), o)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(reg.Close)
	b := f.route(t, id)
	return f, b, func() *ssh.Client {
		t.Helper()
		gs := f.helper.Signer
		g, e := gatewayClient(t, f, b, gs)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { g.Close() })
		ls := f.helper.Signer
		c, e := innerClient(t, g, b, ls)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
}

func fr017FileEvents(events []activity.Event) int {
	n := 0
	for _, e := range events {
		if e.Kind == activity.FileOperation || e.Kind == activity.FileProgress || e.Kind == activity.FileResult {
			n++
		}
	}
	return n
}

// TestFR017LegacySCPNotSupported pins the FR-017 contract: the target serves
// SFTP (and modern SFTP-based SCP) only. It has no legacy SCP (rcp-style
// `scp -t`/`scp -f` over an exec channel, OpenSSH `scp -O`) implementation:
// those requests are never routed into the transfer subsystem. When exec is
// disabled they are refused like any other exec; when exec is enabled they are
// an ordinary command delegated verbatim to the target's own PATH, which the
// product neither interprets nor claims as a supported file path.
func TestFR017LegacySCPNotSupported(t *testing.T) {
	fileOnly := func(d *config.Document) { d.Access.AllowExec = false; d.Access.AllowShell = false }
	t.Run("file-only-refuses-legacy-requests", func(t *testing.T) {
		r := newP04Recorder()
		_, _, connect := fr017Target(t, r, process.Options{Shell: "/does/not/exist"}, fileOnly)
		c := connect()
		dir := t.TempDir()
		seed := filepath.Join(dir, "seed")
		if e := os.WriteFile(seed, []byte("keep"), 0600); e != nil {
			t.Fatal(e)
		}
		upload := filepath.Join(dir, "legacy-upload")
		for _, command := range []string{"scp -t " + filepath.ToSlash(upload), "scp -f " + filepath.ToSlash(seed), "scp -r -t " + filepath.ToSlash(dir)} {
			s, e := c.NewSession()
			if e != nil {
				t.Fatal("legacy probe lost connection", e)
			}
			if s.Start(command) == nil {
				s.Close()
				t.Fatal("legacy scp exec accepted", command)
			}
			s.Close()
		}
		for _, name := range []string{"scp", "rcp", "SFTP", "sftp-server"} {
			s, e := c.NewSession()
			if e != nil {
				t.Fatal(e)
			}
			if s.RequestSubsystem(name) == nil {
				s.Close()
				t.Fatal("non-sftp subsystem accepted", name)
			}
			s.Close()
		}
		if n := fr017FileEvents(r.snapshot()); n != 0 {
			t.Fatal("legacy probe reached the transfer subsystem", n)
		}
		if _, e := os.Lstat(upload); !os.IsNotExist(e) {
			t.Fatal("legacy upload created a target file")
		}
		if b, e := os.ReadFile(seed); e != nil || string(b) != "keep" {
			t.Fatal("legacy probe changed target file")
		}
		// The same connection still serves the supported SFTP subsystem.
		p04RoundTrip(t, p04SFTP(t, c), filepath.Join(dir, "sftp-still-works"), 4096)
	})
	t.Run("file-only-openssh-scp-O-fails-modern-succeeds", func(t *testing.T) {
		f, b, _ := fr017Target(t, nil, process.Options{Shell: "/does/not/exist"}, fileOnly)
		tools := f.openSSH(t)
		endpoint := b.config().Endpoint
		remoteDir := t.TempDir()
		localDir := t.TempDir()
		source := filepath.Join(localDir, "input")
		payload := bytes.Repeat([]byte("synthetic\x00\xff"), 1000)
		if e := os.WriteFile(source, payload, 0600); e != nil {
			t.Fatal(e)
		}
		seed := filepath.Join(remoteDir, "seed")
		if e := os.WriteFile(seed, payload, 0600); e != nil {
			t.Fatal(e)
		}
		// The helper's own `scp -J` with only the published known_hosts and the
		// registered key; a nonzero exit is a refused transfer.
		run := func(args ...string) ([]byte, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			r, e := tools.Run(ctx, localDir, nil, tools.SCP, tools.CopyArgsTo(endpoint, args...)...)
			if e == nil && r.Exit != 0 {
				e = fmt.Errorf("scp exit %d", r.Exit)
			}
			return append(r.Stdout, r.Stderr...), e
		}
		redact := func(b []byte) string {
			return strings.NewReplacer(remoteDir, "[remote]", localDir, "[local]", tools.Dir, "[profile]").Replace(string(b))
		}
		legacyRemote := filepath.Join(remoteDir, "legacy")
		legacyLocal := filepath.Join(localDir, "legacy-download")
		if out, e := run("-O", source, endpoint.SessionID+":"+filepath.ToSlash(legacyRemote)); e == nil {
			t.Fatal("legacy scp -O upload succeeded", redact(out))
		}
		if out, e := run("-O", endpoint.SessionID+":"+filepath.ToSlash(seed), legacyLocal); e == nil {
			t.Fatal("legacy scp -O download succeeded", redact(out))
		}
		for _, p := range []string{legacyRemote, legacyLocal} {
			if _, e := os.Lstat(p); !os.IsNotExist(e) {
				t.Fatal("legacy scp left an effect")
			}
		}
		// Control: the same verified profile and policy accept modern SCP.
		modern := filepath.Join(remoteDir, "modern")
		if out, e := run("-X", "buffer=65536", source, endpoint.SessionID+":"+filepath.ToSlash(modern)); e != nil {
			t.Fatal("modern scp control failed", e, redact(out))
		}
		if got, e := os.ReadFile(modern); e != nil || !bytes.Equal(got, payload) {
			t.Fatal("modern scp payload")
		}
	})
	t.Run("exec-enabled-legacy-is-ordinary-exec", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the PATH shim is a POSIX sh script; the Windows exec path is PowerShell and is covered by the file-only cases")
		}
		// A shim named scp proves the request is delegated verbatim to the
		// target environment's PATH, not handled by a product SCP server.
		bin := t.TempDir()
		marker := filepath.Join(t.TempDir(), "argv")
		shim := "#!/bin/sh\nprintf '%s ' \"$@\" > '" + marker + "'\nexit 7\n"
		if e := os.WriteFile(filepath.Join(bin, "scp"), []byte(shim), 0700); e != nil {
			t.Fatal(e)
		}
		r := newP04Recorder()
		_, _, connect := fr017Target(t, r, process.Options{Shell: "/bin/sh", Environment: []string{"PATH=" + bin}}, func(d *config.Document) { d.Access.AllowExec = true; d.Access.AllowShell = false })
		s, e := connect().NewSession()
		if e != nil {
			t.Fatal(e)
		}
		defer s.Close()
		dest := filepath.Join(t.TempDir(), "never")
		e = s.Run("scp -t " + dest)
		exit, ok := e.(*ssh.ExitError)
		if !ok || exit.ExitStatus() != 7 {
			t.Fatal("legacy command not delegated as ordinary exec", e)
		}
		if b, e := os.ReadFile(marker); e != nil || string(b) != "-t "+dest+" " {
			t.Fatal("shim argv", string(b), e)
		}
		if _, e := os.Lstat(dest); !os.IsNotExist(e) {
			t.Fatal("product wrote a legacy scp destination")
		}
		events := r.snapshot()
		started := false
		for _, e := range events {
			started = started || e.Kind == activity.Started
		}
		if !started || fr017FileEvents(events) != 0 {
			t.Fatal("legacy exec classified as file transfer", len(events))
		}
	})
}
