package tui

import (
	"context"
	"errors"
	"golang.org/x/term"
	"os"
	"sync"
)

// ErrNoTerminal means no interactive local terminal is available. The caller
// must explicitly choose a headless policy; redirected stdin is never consumed.
var ErrNoTerminal = errors.New("local interactive terminal unavailable")

// Terminal owns independent real-terminal handles. Read and Write observe ctx
// within bounded OS waits. Close is idempotent, restores modes, then closes.
type Terminal interface {
	Read(context.Context, []byte) (int, error)
	Write(context.Context, []byte) (int, error)
	Size() (int, int, error)
	Close() error
}
type terminalLease struct {
	input, output *os.File
	state         *term.State
	platform      platformMode
	once          sync.Once
	closeErr      error
}

// OpenTerminal acquires /dev/tty or CONIN$/CONOUT$, regardless of os.Stdin and
// os.Stdout redirection. It never creates consoles, services or persistent state.
func OpenTerminal() (Terminal, error) {
	in, out, err := openHandles()
	if err != nil {
		return nil, ErrNoTerminal
	}
	fail := func() { in.Close(); out.Close() }
	if !term.IsTerminal(int(in.Fd())) || !term.IsTerminal(int(out.Fd())) {
		fail()
		return nil, ErrNoTerminal
	}
	old, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		fail()
		return nil, ErrNoTerminal
	}
	platform, err := setupPlatform(in, out)
	if err != nil {
		term.Restore(int(in.Fd()), old)
		fail()
		return nil, ErrNoTerminal
	}
	return &terminalLease{input: in, output: out, state: old, platform: platform}, nil
}
func (t *terminalLease) Read(ctx context.Context, p []byte) (int, error) {
	return readHandle(ctx, t.input, p, &t.platform)
}
func (t *terminalLease) Write(ctx context.Context, p []byte) (int, error) {
	return writeHandle(ctx, t.output, p)
}
func (t *terminalLease) Size() (int, int, error) { return term.GetSize(int(t.output.Fd())) }
func (t *terminalLease) Close() error {
	t.once.Do(func() {
		a := restorePlatform(t.output, t.platform)
		b := term.Restore(int(t.input.Fd()), t.state)
		c := t.input.Close()
		d := t.output.Close()
		t.closeErr = errors.Join(a, b, c, d)
	})
	return t.closeErr
}
