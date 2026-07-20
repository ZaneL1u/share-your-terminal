package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

const outputLimit = 1 << 20

type boundedOutput struct {
	mu       sync.Mutex
	b        bytes.Buffer
	cancel   context.CancelFunc
	overflow bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) > outputLimit-b.b.Len() {
		b.overflow = true
		b.cancel()
		return 0, errors.New("native output bound exceeded")
	}
	return b.b.Write(p)
}
func capture(ctx context.Context, root string, env []string, input io.Reader, name string, args ...string) ([]byte, error) {
	return captureWithStarter(ctx, root, env, input, controller.StartOpenSSH, name, args...)
}

func captureWithStarter(ctx context.Context, root string, env []string, input io.Reader, start func(*exec.Cmd) (func() error, func() error, error), name string, args ...string) ([]byte, error) {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	out := &boundedOutput{cancel: cancel}
	cmd := exec.CommandContext(child, name, args...)
	cmd.Dir = root
	cmd.Env = env
	cmd.Stdin = input
	cmd.Stdout = out
	cmd.Stderr = out
	before := observeStartFiles(cmd)
	stop, wait, e := start(cmd)
	if e != nil {
		return nil, diagnoseCommandStart(cmd, e, before)
	}
	e = errors.Join(wait(), stop())
	out.mu.Lock()
	defer out.mu.Unlock()
	if out.overflow {
		return nil, errors.New("native command output exceeded bound")
	}
	return append([]byte(nil), out.b.Bytes()...), e
}
func ownedRemoval(path string) func() error {
	info, e := os.Lstat(path)
	if e == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !noReparse(path)) {
		e = errors.New("owned stage boundary invalid")
	}
	if e == nil {
		// Capture identity from the original directory handle. Windows Lstat
		// defers file-ID lookup, so keeping only its pathname can bind a later
		// replacement instead. This matches the controller profile boundary.
		directory, openErr := os.Open(path)
		if openErr != nil {
			e = openErr
		} else {
			info, e = directory.Stat()
			e = errors.Join(e, directory.Close())
			if e == nil && !info.IsDir() {
				e = errors.New("owned stage boundary invalid")
			}
		}
	}
	return func() error {
		current, err := os.Lstat(path)
		if e != nil || err != nil || !os.SameFile(info, current) || !noReparse(path) || current.Mode()&os.ModeSymlink != 0 {
			return errors.New("owned stage identity changed")
		}
		if os.RemoveAll(path) != nil {
			return errors.New("owned stage cleanup failed")
		}
		if _, e = os.Lstat(path); !os.IsNotExist(e) {
			return errors.New("owned stage cleanup incomplete")
		}
		return nil
	}
}
func safeEnvName(name string) string { return strings.ToUpper(name) }

// interruptedExit removes only the expected killed-child exit status. Joined
// process-group/job cleanup failures remain failures rather than being masked.
func interruptedExit(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := err.(*exec.ExitError); ok {
		return nil
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var remaining []error
		for _, e := range joined.Unwrap() {
			remaining = append(remaining, interruptedExit(e))
		}
		return errors.Join(remaining...)
	}
	return err
}

// startFiles is an ephemeral observation of the two owned inputs. FileInfo is
// never retained in a result; only presence/type/identity booleans are emitted.
type startFiles struct{ executable, directory os.FileInfo }

func observeStartFiles(cmd *exec.Cmd) startFiles {
	executable := startFileIdentity(cmd.Path)
	root := cmd.Dir
	if root == "" {
		root = "."
	}
	directory := startFileIdentity(root)
	return startFiles{executable, directory}
}

func startFileIdentity(path string) os.FileInfo {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, _ := f.Stat()
	return info
}

// commandStartFailure stores only fixed vocabulary and scalar observations. It
// retains only a safe sentinel or native scalar cause, never an OS wrapper,
// Cmd, FileInfo, pathname or argv. processAssigned only observes cmd.Process;
// it cannot identify the failing controller/Windows API or prove execution.
type commandStartFailure struct {
	stage, class                                         string
	processAssigned                                      bool
	cause                                                error
	nativeCode                                           uint32
	executablePresent, executableRegular, executableSame bool
	directoryPresent, directoryValid, directorySame      bool
	goroutines                                           int
}

func (e *commandStartFailure) Error() string {
	return fmt.Sprintf("native command start failed: stage=%s process_assigned=%t class=%s native_code=%d executable_present=%t executable_regular=%t executable_same=%t directory_present=%t directory_valid=%t directory_same=%t goroutines=%d", e.stage, e.processAssigned, e.class, e.nativeCode, e.executablePresent, e.executableRegular, e.executableSame, e.directoryPresent, e.directoryValid, e.directorySame, e.goroutines)
}
func (e *commandStartFailure) Unwrap() error { return e.cause }

func diagnoseCommandStart(cmd *exec.Cmd, err error, before startFiles) *commandStartFailure {
	after := observeStartFiles(cmd)
	d := &commandStartFailure{stage: "owned-start", class: "unknown", goroutines: runtime.NumGoroutine()}
	if cmd.Process != nil {
		d.processAssigned = true
	}
	switch {
	case errors.Is(err, context.Canceled):
		d.class = "cancelled"
		d.cause = context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		d.class = "deadline"
		d.cause = context.DeadlineExceeded
	case errors.Is(err, controller.ErrPrivate):
		d.class = "isolation"
		d.cause = controller.ErrPrivate
	case errors.Is(err, exec.ErrNotFound):
		d.class = "executable-not-found"
		d.cause = exec.ErrNotFound
	case errors.Is(err, os.ErrNotExist):
		d.class = "not-found"
		d.cause = os.ErrNotExist
	case errors.Is(err, os.ErrPermission):
		d.class = "permission"
		d.cause = os.ErrPermission
	}
	var code syscall.Errno
	if errors.As(err, &code) {
		d.nativeCode = uint32(code)
		d.cause = errors.Join(d.cause, code)
		if d.class == "unknown" {
			d.class = "native"
		}
	}
	// Retain every recognized primitive in joined failures without OS wrappers.
	d.cause = safePrimitiveCommandCause(err)
	d.executablePresent = after.executable != nil
	d.executableRegular = after.executable != nil && after.executable.Mode().IsRegular()
	d.executableSame = before.executable != nil && after.executable != nil && os.SameFile(before.executable, after.executable)
	d.directoryPresent = after.directory != nil
	d.directoryValid = after.directory != nil && after.directory.IsDir()
	d.directorySame = before.directory != nil && after.directory != nil && os.SameFile(before.directory, after.directory)
	return d
}
