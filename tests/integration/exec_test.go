package integration

import (
	"bytes"
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"golang.org/x/crypto/ssh"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// executionConnection registers an execution target and returns two
// independent helper connections to it (registered key, native gateway,
// host certificate verified), as two `ssh -J` sessions would be.
func executionConnection(t *testing.T, sink activity.Sink) (*ssh.Client, *ssh.Client) {
	return executionConnectionConfigured(t, sink, nil)
}
func executionConnectionConfigured(t *testing.T, sink activity.Sink, configure func(*config.Document)) (*ssh.Client, *ssh.Client) {
	t.Helper()
	f := newFixture(t)
	id, _ := target(t)
	d := f.document
	d.Server.PublicURL = f.server.URL
	d.Access.AllowSFTP = false
	if configure != nil {
		configure(&d)
	}
	o := process.Options{Sink: sink}
	if runtime.GOOS != "windows" {
		o.Shell = "/bin/sh"
	}
	reg, e := id.DialExecutionConfigured(context.Background(), d, f.invite(), f.server.Client(), o)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(reg.Close)
	r := f.route(t, id)
	return r.dial(t).Inner(), r.dial(t).Inner()
}

// p03Exec runs one command over an inner helper connection with stdout and
// stderr streamed separately and byte for byte, as OpenSSH does. A transport
// loss or cancellation yields Missing (unknown outcome), never a status.
func p03Exec(ctx context.Context, c *ssh.Client, command string, stdin io.Reader, stdout, stderr io.Writer) helperclient.Result {
	r, _ := helperclient.RunInner(ctx, c, helperclient.RunOptions{Command: command, Stdin: stdin, Stdout: stdout, Stderr: stderr})
	return r
}
func exactCommand(exit int) string {
	if runtime.GOOS == "windows" {
		return "$o=[Console]::OpenStandardOutput();$o.Write([byte[]](0,255,111),0,3);$e=[Console]::OpenStandardError();$e.Write([byte[]](0,254,101),0,3);exit " + fmtInt(exit)
	}
	return "printf '\\000\\377o'; printf '\\000\\376e' >&2; exit " + fmtInt(exit)
}
func fmtInt(v int) string {
	if v == 37 {
		return "37"
	}
	return "19"
}
func TestP03ExactExec(t *testing.T) {
	t.Run("actual-openssh-pty-modes", actualOpenSSHPtyModes)
	conn, inner := executionConnection(t, nil)
	t.Run("independent-concurrent-binary", func(t *testing.T) {
		var wg sync.WaitGroup
		for _, exit := range []int{37, 19} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var out, err bytes.Buffer
				r := p03Exec(context.Background(), conn, exactCommand(exit), strings.NewReader(""), &out, &err)
				if !r.HasExit || r.Exit != exit || r.Missing || !bytes.Equal(out.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(err.Bytes(), []byte{0, 254, 'e'}) {
					t.Error("exact concurrent transport result", r, len(out.Bytes()), len(err.Bytes()))
				}
			}()
		}
		wg.Wait()
	})
	t.Run("known-exit-sibling-and-next-channel", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "release")
		sibling, e := inner.NewSession()
		if e != nil {
			t.Fatal(e)
		}
		defer sibling.Close()
		ready := &barrierWriter{ready: make(chan struct{})}
		sibling.Stdout = ready
		command := "printf READY;while [ ! -f '" + strings.ReplaceAll(path, "'", `'\''`) + "' ];do :;done;exit 37"
		if runtime.GOOS == "windows" {
			command = "[Console]::Write('READY');while (![IO.File]::Exists('" + strings.ReplaceAll(path, "'", "''") + "')){};exit 37"
		}
		if e = sibling.Start(command); e != nil {
			t.Fatal(e)
		}
		p03Await(t, ready.ready, 5*time.Second, "same-connection sibling not running")
		for range 2 {
			session, e := inner.NewSession()
			if e != nil {
				t.Fatal("known completion lost subsequent channel", e)
			}
			var out, errout bytes.Buffer
			session.Stdout = &out
			session.Stderr = &errout
			e = session.Run(exactCommand(19))
			session.Close()
			exit, ok := e.(*ssh.ExitError)
			if !ok || exit.ExitStatus() != 19 || !bytes.Equal(out.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(errout.Bytes(), []byte{0, 254, 'e'}) {
				t.Fatal("same-connection exact result lost")
			}
		}
		if e = os.WriteFile(path, []byte("release"), 0600); e != nil {
			t.Fatal(e)
		}
		e = sibling.Wait()
		exit, ok := e.(*ssh.ExitError)
		if !ok || exit.ExitStatus() != 37 {
			t.Fatal("completed channel aborted parallel sibling")
		}
	})
	t.Run("request-denial-one-shot", func(t *testing.T) {
		ch, rs, e := inner.OpenChannel("session", nil)
		if e != nil {
			t.Fatal(e)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range rs {
			}
		}()
		defer func() { ch.Close(); <-done }()
		for _, r := range []struct {
			name    string
			payload []byte
		}{{"env", ssh.Marshal(struct{ K, V string }{"SECRET", "bad"})}, {"x11-req", nil}, {"auth-agent-req@openssh.com", nil}, {"cwd", ssh.Marshal(struct{ S string }{"/tmp"})}, {"subsystem", ssh.Marshal(struct{ S string }{"sftp"})}, {"exec", ssh.Marshal(struct{ S string }{"true"})}} {
			if ok, e := ch.SendRequest(r.name, true, r.payload); e != nil || ok {
				t.Fatal("denial/one shot failed", r.name, e)
			}
		}
		for _, kind := range []string{"direct-tcpip", "forwarded-tcpip", "auth-agent@openssh.com", "x11", "local-rpc"} {
			if c, _, e := inner.OpenChannel(kind, nil); e == nil {
				c.Close()
				t.Fatal("reverse capability accepted")
			}
		}
		if ok, _, e := inner.SendRequest("tcpip-forward", true, nil); e != nil || ok {
			t.Fatal("global request accepted", e)
		}
	})
	t.Run("raw-command-limit-and-stdin", func(t *testing.T) {
		command := "cat; exit 19"
		if runtime.GOOS == "windows" {
			command = "[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput());exit 19"
		}
		command += "\n#" + strings.Repeat("a", 32768-len(command)-2)
		var out, err bytes.Buffer
		r := p03Exec(context.Background(), conn, command, strings.NewReader("stdin\x00\xff"), &out, &err)
		if !r.HasExit || r.Exit != 19 || out.String() != "stdin\x00\xff" {
			t.Fatal("full command/stdin semantics", r, out.Len())
		}
	})
	t.Run("channel-budget", func(t *testing.T) {
		_, client := executionConnectionConfigured(t, nil, func(d *config.Document) { d.Limits.MaxChannelsPerConnection = 1 })
		first, reqs, e := client.OpenChannel("session", nil)
		if e != nil {
			t.Fatal(e)
		}
		defer first.Close()
		go func() {
			for range reqs {
			}
		}()
		if second, _, e := client.OpenChannel("session", nil); e == nil {
			second.Close()
			t.Fatal("channel budget exceeded")
		}
	})
	t.Run("access-policy", func(t *testing.T) {
		_, client := executionConnectionConfigured(t, nil, func(d *config.Document) { d.Access.AllowExec = false; d.Access.AllowShell = false })
		s, e := client.NewSession()
		if e != nil {
			t.Fatal(e)
		}
		defer s.Close()
		if s.Start("true") == nil {
			t.Fatal("effective AllowExec ignored")
		}
	})
	t.Run("revoked-grant", func(t *testing.T) {
		f := newFixture(t)
		id, a := target(t)
		a.Stop()
		d := f.document
		d.Server.PublicURL = f.server.URL
		d.Access.AllowSFTP = false
		if _, e := id.DialExecutionConfigured(context.Background(), d, f.invite(), f.server.Client(), process.Options{}); e == nil {
			t.Fatal("revoked grant opened execution registration")
		}
	})
	if runtime.GOOS == "windows" {
		t.Run("unsigned-exit", func(t *testing.T) {
			r := p03Exec(context.Background(), conn, "exit -2147483647", strings.NewReader(""), io.Discard, io.Discard)
			if !r.HasExit || r.Exit != 2147483649 {
				t.Fatal("unsigned exit lost", r)
			}
		})
	}
}

// actualOpenSSHPtyModes runs the helper's real `ssh -tt -J` from inside a
// local PTY, so OpenSSH sends the real terminal modes of a terminal it owns,
// and requires the target to accept them and report the exact status.
func actualOpenSSHPtyModes(t *testing.T) {
	f := newFixture(t)
	id, a := target(t)
	d := f.document
	d.Server.PublicURL = f.server.URL
	d.Access.AllowSFTP = false
	o := process.Options{}
	if runtime.GOOS != "windows" {
		o.Shell = "/bin/sh"
	}
	registration, e := id.DialExecutionConfigured(context.Background(), d, f.invite(), f.server.Client(), o)
	if e != nil {
		t.Fatal(e)
	}
	defer registration.Close()
	tools := f.openSSH(t)
	r := f.route(t, id)
	args := append([]string{"-tt"}, tools.SSHArgsTo(r.config().Endpoint, "printf 'openssh-marker';exit 19")...)
	if runtime.GOOS == "windows" {
		args = append([]string{"-tt"}, tools.SSHArgsTo(r.config().Endpoint, "[Console]::Write('openssh-marker');exit 19")...)
	}
	o.Cwd = tools.Dir
	o.Admission = a
	o.Environment = tools.Env()
	runner, e := process.New(o)
	if e != nil {
		t.Fatal(e)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	if runtime.GOOS == "windows" {
		quote = func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	}
	command := "exec " + quote(tools.SSH)
	if runtime.GOOS == "windows" {
		command = "& " + quote(tools.SSH)
	}
	for _, arg := range args {
		command += " " + quote(arg)
	}
	if runtime.GOOS == "windows" {
		command += ";exit $LASTEXITCODE"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	h, e := runner.Start(ctx, process.Request{Command: command, Terminal: &process.Terminal{Name: "xterm", Columns: 80, Rows: 24}})
	if e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	result := h.RunStreams(strings.NewReader(""), &out, io.Discard, func() {}, func(process.Result) {})
	if !result.HasExit || result.Exit != 19 || !bytes.Contains(out.Bytes(), []byte("openssh-marker")) {
		t.Fatalf("native OpenSSH tty mode compatibility: %+v %q", result, out.Bytes())
	}
}
