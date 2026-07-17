package helperclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Result is the exact outcome of one remote command. Stdout and Stderr are
// kept separate byte for byte.
type Result struct {
	Stdout, Stderr []byte
	// HasExit is true when the target sent exit-status; Exit is that status.
	HasExit bool
	Exit    int
	// Signal is the exit-signal name without "SIG" when the target reported
	// termination by a signal.
	Signal string
	// Missing is true when the channel ended without exit-status or
	// exit-signal, so the outcome is unknown and must not be replayed.
	Missing bool
}

// buffer is a byte buffer safe for one writer and concurrent snapshots.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.b.Bytes()...)
}

// Command is one running remote exec or shell.
type Command struct {
	session        *ssh.Session
	stdout, stderr buffer
	done           chan struct{}
	err            error
	stdin          io.WriteCloser
}

// Start runs command on the target. stdin, when non-nil, is copied to the
// remote process and then closed; when nil the remote stdin stays open for
// Write/CloseStdin.
func (c *Client) Start(command string, stdin io.Reader) (*Command, error) {
	return c.start(command, stdin, nil)
}

// TerminalOptions request a PTY for a shell.
type TerminalOptions struct {
	Term       string
	Cols, Rows int
}

// Shell starts an interactive login shell on a PTY of the requested size.
// Its standard input stays open for Write until CloseStdin.
func (c *Client) Shell(o TerminalOptions) (*Command, error) {
	if o.Term == "" {
		o.Term = "xterm-256color"
	}
	return c.start("", nil, &o)
}

func (c *Client) start(command string, stdin io.Reader, terminal *TerminalOptions) (*Command, error) {
	s, e := c.inner.NewSession()
	if e != nil {
		return nil, e
	}
	x := &Command{session: s, done: make(chan struct{})}
	s.Stdout, s.Stderr = &x.stdout, &x.stderr
	if stdin != nil {
		s.Stdin = stdin
	} else if x.stdin, e = s.StdinPipe(); e != nil {
		_ = s.Close()
		return nil, e
	}
	if terminal != nil {
		modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}
		if e = s.RequestPty(terminal.Term, terminal.Rows, terminal.Cols, modes); e != nil {
			_ = s.Close()
			return nil, e
		}
		e = s.Shell()
	} else {
		e = s.Start(command)
	}
	if e != nil {
		_ = s.Close()
		return nil, e
	}
	go func() { x.err = s.Wait(); close(x.done) }()
	return x, nil
}

// Write sends bytes to the remote standard input.
func (x *Command) Write(p []byte) (int, error) {
	if x.stdin == nil {
		return 0, io.ErrClosedPipe
	}
	return x.stdin.Write(p)
}

// CloseStdin sends EOF to the remote process.
func (x *Command) CloseStdin() error {
	if x.stdin == nil {
		return nil
	}
	return x.stdin.Close()
}

// Resize sends a window-change request for a PTY command.
func (x *Command) Resize(cols, rows int) error { return x.session.WindowChange(rows, cols) }

// Signal asks the target to deliver sig to the remote process.
func (x *Command) Signal(sig ssh.Signal) error { return x.session.Signal(sig) }

// Stdout and Stderr return snapshots of the output received so far.
func (x *Command) Stdout() []byte { return x.stdout.Bytes() }

// Stderr returns a snapshot of the standard error received so far.
func (x *Command) Stderr() []byte { return x.stderr.Bytes() }

// Done is closed when the command channel has ended.
func (x *Command) Done() <-chan struct{} { return x.done }

// WaitOutput waits until stdout contains want, the command ends, or ctx ends.
func (x *Command) WaitOutput(ctx context.Context, want string) error {
	t := time.NewTicker(5 * time.Millisecond)
	defer t.Stop()
	for {
		if strings.Contains(string(x.stdout.Bytes()), want) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-x.done:
			if strings.Contains(string(x.stdout.Bytes()), want) {
				return nil
			}
			return io.ErrUnexpectedEOF
		case <-t.C:
		}
	}
}

// Wait returns the exact result. If ctx ends first the channel is closed
// (cancellation), the partial output is returned with Missing set, and the
// error is ctx.Err(). A transport error other than a missing exit is
// returned as is.
func (x *Command) Wait(ctx context.Context) (Result, error) {
	select {
	case <-x.done:
	case <-ctx.Done():
		_ = x.session.Close()
		<-x.done
		r := x.result()
		r.HasExit, r.Exit, r.Signal, r.Missing = false, 0, "", true
		return r, ctx.Err()
	}
	r := x.result()
	var exit *ssh.ExitError
	var missing *ssh.ExitMissingError
	switch {
	case x.err == nil:
		r.HasExit = true
	case errors.As(x.err, &exit) && exit.Signal() != "":
		r.Signal = exit.Signal()
	case errors.As(x.err, &exit):
		r.HasExit, r.Exit = true, exit.ExitStatus()
	case errors.As(x.err, &missing):
		r.Missing = true
	default:
		r.Missing = true
		return r, x.err
	}
	return r, nil
}

func (x *Command) result() Result { return Result{Stdout: x.Stdout(), Stderr: x.Stderr()} }

// Close closes the command channel without waiting.
func (x *Command) Close() error { return x.session.Close() }

// Exec runs command with stdin (nil means an empty, closed stdin) and returns
// the exact result, honoring ctx cancellation as Wait does.
func (c *Client) Exec(ctx context.Context, command string, stdin io.Reader) (Result, error) {
	if stdin == nil {
		stdin = bytes.NewReader(nil)
	}
	x, e := c.Start(command, stdin)
	if e != nil {
		return Result{}, e
	}
	return x.Wait(ctx)
}

// RunOptions is one streamed remote command: exec of Command, or an
// interactive shell when Terminal is set (Command is then ignored).
type RunOptions struct {
	Command  string
	Terminal *TerminalOptions
	// Stdin is copied to the remote process and then closed (EOF); nil is an
	// empty, closed input.
	Stdin io.Reader
	// Stdout and Stderr receive the remote streams byte for byte as they
	// arrive; nil discards. A write error closes the channel.
	Stdout, Stderr io.Writer
}

// Run streams one command over the helper's inner connection; see RunInner.
func (c *Client) Run(ctx context.Context, o RunOptions) (Result, error) {
	return RunInner(ctx, c.inner, o)
}

// RunInner streams one command over any inner SSH client exactly as an
// OpenSSH client does: one session channel, an optional pty-req, exec or
// shell, stdin copied then EOF, stdout and stderr delivered separately to the
// caller's writers, and the RFC 4254 exit-status (unsigned, kept in Exit) or
// exit-signal. Stdout/Stderr in the returned Result are always empty.
//
// If ctx ends first the channel is closed (cancellation), Missing is set and
// ctx.Err() is returned; nothing is retried. A channel that ends without a
// status (for example a dropped connection) returns Missing and no error.
func RunInner(ctx context.Context, inner *ssh.Client, o RunOptions) (Result, error) {
	ch, requests, e := inner.OpenChannel("session", nil)
	if e != nil {
		return Result{Missing: true}, e
	}
	var r Result
	var seen, malformed bool
	requestsDone := make(chan struct{})
	go func() {
		defer close(requestsDone)
		for q := range requests {
			if q.WantReply {
				_ = q.Reply(false, nil)
			}
			switch q.Type {
			case "exit-status":
				var v struct{ Status uint32 }
				if seen || ssh.Unmarshal(q.Payload, &v) != nil {
					malformed = true
					continue
				}
				seen, r.HasExit, r.Exit = true, true, int(v.Status)
			case "exit-signal":
				var v struct {
					Signal            string
					Core              bool
					Message, Language string
				}
				if seen || ssh.Unmarshal(q.Payload, &v) != nil {
					malformed = true
					continue
				}
				seen, r.Signal = true, v.Signal
			}
		}
	}()
	fail := func(e error) (Result, error) {
		_ = ch.Close()
		<-requestsDone
		return Result{Missing: true}, e
	}
	kind, payload := "exec", ssh.Marshal(struct{ Command string }{o.Command})
	if o.Terminal != nil {
		term := o.Terminal.Term
		if term == "" {
			term = "xterm-256color"
		}
		modes := ssh.Marshal(struct {
			Op1 byte
			V1  uint32
			Op2 byte
			V2  uint32
			Op3 byte
			V3  uint32
			End byte
		}{ssh.ECHO, 1, ssh.TTY_OP_ISPEED, 38400, ssh.TTY_OP_OSPEED, 38400, 0})
		ok, e := ch.SendRequest("pty-req", true, ssh.Marshal(struct {
			Term                 string
			Cols, Rows, PxW, PxH uint32
			Modes                string
		}{term, uint32(o.Terminal.Cols), uint32(o.Terminal.Rows), 0, 0, string(modes)}))
		if e == nil && !ok {
			e = ErrRefused
		}
		if e != nil {
			return fail(e)
		}
		kind, payload = "shell", nil
	}
	ok, e := ch.SendRequest(kind, true, payload)
	if e == nil && !ok {
		e = ErrRefused
	}
	if e != nil {
		return fail(e)
	}
	stdin := o.Stdin
	if stdin == nil {
		stdin = bytes.NewReader(nil)
	}
	stdout, stderr := o.Stdout, o.Stderr
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	cancelled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(cancelled); _ = ch.Close() })
	// The stdin copy is not joined: it may block on a reader the caller
	// still owns. Output copies end with the channel and are always joined,
	// so every byte the target sent before its status is delivered.
	go func() { _, _ = io.Copy(ch, stdin); _ = ch.CloseWrite() }()
	var wg sync.WaitGroup
	wg.Add(2)
	var writeMu sync.Mutex
	var writeErr error
	copyOut := func(w io.Writer, rd io.Reader) {
		defer wg.Done()
		if _, e := io.Copy(w, rd); e != nil {
			writeMu.Lock()
			if writeErr == nil {
				writeErr = e
			}
			writeMu.Unlock()
			_ = ch.Close()
		}
	}
	go copyOut(stdout, ch)
	go copyOut(stderr, ch.Stderr())
	<-requestsDone
	wg.Wait()
	_ = ch.Close()
	if !stop() {
		<-cancelled
	}
	switch {
	case ctx.Err() != nil:
		return Result{Missing: true}, ctx.Err()
	case malformed || !seen:
		return Result{Missing: true}, nil
	case writeErr != nil:
		return r, writeErr
	}
	return r, nil
}

// ErrRefused reports a channel request the target declined.
var ErrRefused = errors.New("helperclient: request refused")
