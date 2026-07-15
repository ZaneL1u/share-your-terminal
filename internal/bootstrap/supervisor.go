package bootstrap

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

// Run starts one authenticated child, waits exactly once, then releases its
// lease. Cancellation requests graceful interruption before a bounded kill;
// this shutdown bound never expires an active assistance session.
func Run(ctx context.Context, a *Asset, m release.Manifest, args []string, stdin io.Reader, stdout, stderr io.Writer) (code int, err error) {
	if a == nil || len(args) > 64 {
		return 1, ErrPath
	}
	defer func() {
		if e := a.Close(); e != nil {
			err = e
			if code == 0 {
				code = 1
			}
		}
	}()
	if a.Check(m) != nil {
		return 1, ErrTrust
	}
	if ctx.Err() != nil {
		return 1, ctx.Err()
	}
	cmd := exec.CommandContext(ctx, a.Path, args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = 4 * time.Second
	cmd.Cancel = func() error { return interruptChild(cmd) }
	if e := cmd.Start(); e != nil {
		return 1, ErrTrust
	}
	e := cmd.Wait()
	if e == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if errors.As(e, &exit) {
		return childExitCode(exit), nil
	}
	return 1, ErrCleanup
}
