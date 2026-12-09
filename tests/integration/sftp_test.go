package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"github.com/ZaneL1u/share-your-terminal/internal/transfer"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/hostedci"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func p04Clients(t *testing.T, sink activity.Sink, configure func(*config.Document)) func() *ssh.Client {
	connect, _, _ := p04ClientsObserved(t, sink, configure)
	return connect
}

func p04ClientsObserved(t *testing.T, sink activity.Sink, configure func(*config.Document)) (func() *ssh.Client, *fixture, *session.Registration) {
	t.Helper()
	f := newFixture(t)
	id, _ := target(t)
	d := f.document
	d.Server.PublicURL = f.server.URL
	d.Access.AllowSFTP = true
	if configure != nil {
		configure(&d)
	}
	o := process.Options{Sink: sink}
	if runtime.GOOS != "windows" {
		o.Shell = "/bin/sh"
	}
	if !d.Access.AllowExec && !d.Access.AllowShell {
		o.Shell = "/does/not/exist"
	}
	reg, e := id.DialExecutionConfigured(context.Background(), d, f.invite(), f.server.Client(), o)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(reg.Close)
	b := f.route(t, id)
	return func() *ssh.Client {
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
	}, f, reg
}
func p04SFTP(t *testing.T, c *ssh.Client) *sftp.Client {
	t.Helper()
	s, e := sftp.NewClient(c, sftp.MaxPacketUnchecked(transfer.ChunkSize), sftp.UseConcurrentReads(false), sftp.UseConcurrentWrites(false))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func p04RoundTrip(t *testing.T, s *sftp.Client, path string, total int64) {
	t.Helper()
	f, e := s.OpenFile(filepath.ToSlash(path), os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, transfer.ChunkSize)
	for i := range buf {
		buf[i] = byte(i*31 + i/251)
	}
	want := sha256.New()
	for off := int64(0); off < total; {
		n := int64(len(buf))
		if total-off < n {
			n = total - off
		}
		if got, e := f.WriteAt(buf[:n], off); e != nil || int64(got) != n {
			t.Fatal("upload", e)
		}
		want.Write(buf[:n])
		off += n
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	f, e = s.Open(filepath.ToSlash(path))
	if e != nil {
		t.Fatal(e)
	}
	got := sha256.New()
	var received int64
	for {
		n, e := f.ReadAt(buf, received)
		if n > 0 {
			got.Write(buf[:n])
			received += int64(n)
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal("download", e)
		}
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if received != total || !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
		t.Fatal("streaming hash/length mismatch")
	}
	local, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	hash := sha256.New()
	n, e := io.CopyBuffer(hash, local, buf)
	local.Close()
	if e != nil || n != total || !bytes.Equal(hash.Sum(nil), want.Sum(nil)) {
		t.Fatal("target payload hash mismatch")
	}
}
func TestP04SFTPTransfer(t *testing.T) {
	t.Run("real-0-and-1GiB-two-way", func(t *testing.T) {
		hostedci.Without(t, hostedci.SuiteTransferBudget)
		if !p04Child(t, "transfer") {
			ctx, cancel := p04ParentContext(t)
			defer cancel()
			executable, e := os.Executable()
			if e != nil {
				t.Fatal(e)
			}
			if e = p04Process(ctx, executable, p04LargeSelector, "transfer"); e != nil {
				t.Fatal(e)
			}
			return
		}
		connect, fixture, reg := p04ClientsObserved(t, nil, nil)
		p04SampleDiagnostics(t, fixture, reg)
		s := p04SFTP(t, connect())
		dir := t.TempDir()
		p04RoundTrip(t, s, filepath.Join(dir, "空 文件 zero"), 0)
		p04RoundTrip(t, s, filepath.Join(dir, "大 文件 1GiB"), 1<<30)
	})
	t.Run("file-only-disabled-and-operations", func(t *testing.T) {
		connect := p04Clients(t, nil, func(d *config.Document) { d.Access.AllowExec = false; d.Access.AllowShell = false })
		c := connect()
		s := p04SFTP(t, c)
		dir := t.TempDir()
		p := filepath.Join(dir, "目录 space")
		if e := s.Mkdir(filepath.ToSlash(p)); e != nil {
			t.Fatal(e)
		}
		p04RoundTrip(t, s, filepath.Join(p, "文件"), 128<<10)
		if _, e := s.Stat(filepath.ToSlash(p)); e != nil {
			t.Fatal(e)
		}
		if _, e := s.Lstat(filepath.ToSlash(p)); e != nil {
			t.Fatal(e)
		}
		if list, e := s.ReadDir(filepath.ToSlash(p)); e != nil || len(list) != 1 {
			t.Fatal("list", e)
		}
		old := filepath.Join(p, "文件")
		next := filepath.Join(p, "rename")
		if e := s.Rename(filepath.ToSlash(old), filepath.ToSlash(next)); e != nil {
			t.Fatal(e)
		}
		if e := s.Link(filepath.ToSlash(next), filepath.ToSlash(old)); e == nil {
			t.Fatal("unsupported hardlink accepted")
		}
		if e := s.Remove(filepath.ToSlash(next)); e != nil {
			t.Fatal(e)
		}
		if e := s.RemoveDirectory(filepath.ToSlash(p)); e != nil {
			t.Fatal(e)
		}
		session, e := c.NewSession()
		if e != nil {
			t.Fatal(e)
		}
		if session.Start("true") == nil {
			t.Fatal("file only enabled exec")
		}
		session.Close()
		c = p04Clients(t, nil, func(d *config.Document) {
			d.Access.AllowSFTP = false
			d.Access.AllowExec = false
			d.Access.AllowShell = false
		})()
		if s, e := sftp.NewClient(c); e == nil {
			s.Close()
			t.Fatal("disabled subsystem accepted")
		}
	})
	t.Run("normal-subsystem-exit-keeps-connection", func(t *testing.T) {
		c := p04Clients(t, nil, nil)()
		s := p04SFTP(t, c)
		if e := s.Close(); e != nil {
			t.Fatal(e)
		}
		session, e := c.NewSession()
		if e != nil {
			t.Fatal("normal SFTP exit lost connection", e)
		}
		defer session.Close()
		e = session.Run(exactCommand(19))
		exit, ok := e.(*ssh.ExitError)
		if !ok || exit.ExitStatus() != 19 {
			t.Fatal("normal subsystem exit lost exact exec completion", e)
		}
	})
	t.Run("permission-denial", func(t *testing.T) {
		s := p04SFTP(t, p04Clients(t, nil, nil)())
		dir := t.TempDir()
		path := filepath.Join(dir, "readonly")
		if e := os.WriteFile(path, []byte("keep"), 0400); e != nil {
			t.Fatal(e)
		}
		defer os.Chmod(path, 0600)
		if f, e := s.OpenFile(filepath.ToSlash(path), os.O_WRONLY); e == nil {
			f.Close()
			t.Fatal("OS permission not enforced")
		}
	})
	t.Run("authentication-no-file-effects", p04Authentication)
	t.Run("compiled-public-host-modern-scp", p04PublicSCP)
}

// p04PublicSCP: the compiled headless host prints its one `ssh -J` line and
// the helper's standard modern OpenSSH scp (SFTP protocol, `scp -J`) moves
// exact bytes both ways through a remote path with spaces and CJK text.
func p04PublicSCP(t *testing.T) {
	f := newFixture(t)
	tools := f.openSSH(t)
	host, endpoint := f.startCompiledHost(t, compiledBinary(t, "syt"), nil)
	source := filepath.Join(f.dir, "scp-input")
	remote := filepath.Join(f.dir, "远端 space")
	download := filepath.Join(f.dir, "scp-output")
	payload := bytes.Repeat([]byte("synthetic\x00\xff"), 10000)
	if e := os.WriteFile(source, payload, 0600); e != nil {
		t.Fatal(e)
	}
	for _, pair := range [][2]string{{source, endpoint.SessionID + ":" + filepath.ToSlash(remote)}, {endpoint.SessionID + ":" + filepath.ToSlash(remote), download}} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		r, e := tools.Run(ctx, f.dir, nil, tools.SCP, tools.CopyArgsTo(endpoint, "-X", "buffer=65536", pair[0], pair[1])...)
		cancel()
		if e != nil || r.Exit != 0 || len(r.Stdout) != 0 || len(r.Stderr) != 0 {
			t.Fatalf("standard modern scp failed: exit %d %v (%s)", r.Exit, e, strings.ReplaceAll(string(r.Stderr), f.dir, "[private-test-dir]"))
		}
	}
	raw, e := os.ReadFile(download)
	if e != nil || !bytes.Equal(raw, payload) {
		t.Fatal("public modern scp payload")
	}
	host.join(t)
	if host.out.String() != "ssh -J "+endpoint.Jump+" "+endpoint.SessionID+"\n" || strings.Contains(host.err.String(), "synthetic") {
		t.Fatal("public host leaked content")
	}
}

type p04Unsigned struct{ ssh.Signer }

func (p p04Unsigned) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, errors.New("synthetic unsigned probe")
}
func p04Authentication(t *testing.T) {
	f := newFixture(t)
	id, _ := target(t)
	r := newP04Recorder()
	d := f.document
	d.Server.PublicURL = f.server.URL
	d.Access.AllowExec = false
	d.Access.AllowShell = false
	reg, e := id.DialExecutionConfigured(context.Background(), d, f.invite(), f.server.Client(), process.Options{Sink: r, Shell: "/invalid/shell"})
	if e != nil {
		t.Fatal(e)
	}
	defer reg.Close()
	b := f.route(t, id)
	gs := f.helper.Signer
	login := f.helper.Signer
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	ws, _ := ssh.NewSignerFromKey(wrong)
	for _, signer := range []ssh.Signer{ws, p04Unsigned{login}} {
		g, e := gatewayClient(t, f, b, gs)
		if e != nil {
			t.Fatal(e)
		}
		c, e := innerClient(t, g, b, signer)
		g.Close()
		if e == nil {
			c.Close()
			t.Fatal("unauthenticated SFTP-capable connection admitted")
		}
	}
	if len(r.snapshot()) != 0 {
		t.Fatal("probe generated file effects")
	}
}
