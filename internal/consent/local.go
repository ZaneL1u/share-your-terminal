package consent

import (
	"context"
	"golang.org/x/term"
	"io"
	"os"
)

// LocalInput reads bounded input from a verified local terminal. Secret input
// disables echo. Bounded terminal waits observe cancellation without closing a
// handle underneath an active OS wait; process stdin is never closed.
func LocalInput(ctx context.Context, message string, secret bool, max int) ([]byte, error) {
	return localInput(ctx, message, secret, max, localTerminalAccess{openTerminal, openTerminalOutput, term.Restore})
}

// localTerminalAccess lets same-package tests observe the real owned resources.
// Dependencies are passed per call; there is no global observer or public hook.
type localTerminalAccess struct {
	input, output func() (*os.File, error)
	restore       func(int, *term.State) error
}

func localInput(ctx context.Context, message string, secret bool, max int, access localTerminalAccess) (value []byte, err error) {
	if ctx == nil || ctx.Err() != nil || max <= 0 || max > 65536 {
		return nil, refused()
	}
	f, e := access.input()
	if e != nil {
		return nil, refused()
	}
	defer f.Close()
	if !term.IsTerminal(int(f.Fd())) {
		return nil, refused()
	}
	out, e := access.output()
	if e != nil {
		return nil, refused()
	}
	defer out.Close()
	if !term.IsTerminal(int(out.Fd())) {
		return nil, refused()
	}
	// A raw terminal bounds input before accumulation. All echo is disabled; the
	// previous terminal mode is restored before the owned descriptor is closed.
	restoreFile, e := access.input()
	if e != nil {
		return nil, refused()
	}
	defer restoreFile.Close()
	if !term.IsTerminal(int(restoreFile.Fd())) {
		return nil, refused()
	}
	state, e := term.MakeRaw(int(f.Fd()))
	if e != nil {
		return nil, refused()
	}
	defer func() {
		if access.restore(int(restoreFile.Fd()), state) != nil {
			value, err = nil, refused()
		}
	}()
	if _, e = io.WriteString(out, message); e != nil {
		return nil, refused()
	}
	result := make([]byte, 0, 128)
	var one [1]byte
	for {
		if ctx.Err() != nil {
			return nil, refused()
		}
		n, e := readTerminal(ctx, f, one[:])
		if e != nil || n != 1 {
			return nil, refused()
		}
		switch one[0] {
		case 3, 4, 27:
			return nil, refused()
		case '\n', '\r':
			_, _ = io.WriteString(out, "\r\n")
			return result, nil
		case 8, 127:
			if len(result) > 0 {
				result = result[:len(result)-1]
			}
		default:
			if one[0] < 32 || len(result) >= max {
				return nil, refused()
			}
			result = append(result, one[0])
		}
	}
}

// LocalPrompt defaults to No and accepts only a deliberate local Yes.
func LocalPrompt(ctx context.Context) (Decision, error) {
	return PromptFor(Locale("auto"))(ctx)
}

// WriteLocal writes secret output only to an explicitly requested trusted tty.
func WriteLocal(ctx context.Context, data []byte) error {
	return writeLocal(ctx, data, openTerminalOutput)
}

func writeLocal(ctx context.Context, data []byte, openOutput func() (*os.File, error)) error {
	if ctx == nil || ctx.Err() != nil || len(data) > 65536 {
		return refused()
	}
	f, e := openOutput()
	if e != nil {
		return refused()
	}
	defer f.Close()
	if !term.IsTerminal(int(f.Fd())) {
		return refused()
	}
	stop := context.AfterFunc(ctx, func() { _ = f.Close() })
	defer stop()
	if n, e := f.Write(data); e != nil || n != len(data) {
		return refused()
	}
	return nil
}
