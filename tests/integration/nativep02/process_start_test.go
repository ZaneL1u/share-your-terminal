package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

func TestNativeCommandStartDiagnostics(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	root := t.TempDir()
	for _, tc := range []struct {
		name, directory, executable         string
		executablePresent, directoryPresent bool
	}{
		{"missing-executable", root, filepath.Join(root, "synthetic-secret-missing"), false, true},
		{"missing-directory", filepath.Join(root, "synthetic-secret-directory"), os.Args[0], true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := capture(ctx, tc.directory, os.Environ(), nil, tc.executable, "-test.run=^TestNativeCommandStartChild$")
			t.Log(safeCommandFailure(err))
			var d *commandStartFailure
			if len(raw) != 0 || !errors.As(err, &d) {
				t.Fatal("start failure did not preserve typed bounded diagnostic")
			}
			wantClass, wantCode := "not-found", uint32(2)
			if runtime.GOOS == "windows" {
				if tc.name == "missing-executable" {
					wantClass, wantCode = "executable-not-found", 0
				} else {
					wantClass, wantCode = "native", 267
				}
			}
			if d.stage != "owned-start" || d.processAssigned || d.class != wantClass || d.nativeCode != wantCode || d.executablePresent != tc.executablePresent || d.directoryPresent != tc.directoryPresent || d.goroutines < 1 {
				t.Fatal("incorrect native start observation")
			}
			if got := safeCommandFailure(err); strings.Contains(got, "synthetic-secret") || strings.Contains(got, root) || len(got) > 512 {
				t.Fatal("start diagnostic leaked input or exceeded bound")
			}
		})
	}
	t.Run("exact-child-exit", func(t *testing.T) {
		raw, err := capture(ctx, root, append(os.Environ(), "SYT_NATIVE_START_CHILD=1"), nil, os.Args[0], "-test.run=^TestNativeCommandStartChild$")
		t.Logf("child_probe raw_bytes=%d %s", len(raw), safeCommandFailure(err))
		var exit *exec.ExitError
		if len(raw) != 0 || !errors.As(err, &exit) || exit.ExitCode() != 23 {
			t.Fatal("owned child exit changed")
		}
	})
}
func TestNativeCommandStartChild(t *testing.T) {
	if os.Getenv("SYT_NATIVE_START_CHILD") == "1" {
		os.Exit(23)
	}
}
func TestNativeCommandStartDiagnosticSanitization(t *testing.T) {
	root := t.TempDir()
	cmd := exec.Command(os.Args[0])
	cmd.Dir = root
	before := observeStartFiles(cmd)
	wrapped := &os.PathError{Op: "synthetic-secret-op", Path: "synthetic-secret-path", Err: syscall.Errno(5)}
	d := diagnoseCommandStart(cmd, wrapped, before)
	if !errors.Is(d, syscall.Errno(5)) || d.nativeCode != 5 || !d.executableSame || !d.directorySame {
		t.Fatal("identity or native code lost")
	}
	cmd.Process = &os.Process{}
	d = diagnoseCommandStart(cmd, errors.New("synthetic-secret-error"), before)
	if !d.processAssigned || d.stage != "owned-start" || d.class != "unknown" || d.nativeCode != 0 {
		t.Fatal("invented native cause")
	}
	for _, err := range []error{wrapped, errors.New("synthetic-secret-error"), context.Canceled, context.DeadlineExceeded} {
		got := safeCommandFailure(diagnoseCommandStart(cmd, err, before))
		if strings.Contains(got, "synthetic-secret") || strings.Contains(got, root) || len(got) > 512 {
			t.Fatal("raw start error escaped")
		}
	}
	replacement := filepath.Join(root, "replace")
	if err := os.WriteFile(replacement, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(replacement)
	before = observeStartFiles(cmd)
	if err := os.Remove(replacement); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(replacement, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	// Replacement identity may be immediately reused by the filesystem; removal
	// is deterministic evidence of unavailable identity, rather than inode lore.
	if err := os.Remove(replacement); err != nil {
		t.Fatal(err)
	}
	d = diagnoseCommandStart(cmd, os.ErrNotExist, before)
	if d.executablePresent || d.executableSame {
		t.Fatal("removed executable identity retained")
	}
}

func TestNativeCommandStartInjectedFailures(t *testing.T) {
	for _, cause := range []error{syscall.Errno(5), exec.ErrNotFound, controller.ErrPrivate, context.Canceled, context.DeadlineExceeded, errors.New("synthetic-secret-error")} {
		for _, assigned := range []bool{false, true} {
			called := 0
			raw, err := captureWithStarter(context.Background(), t.TempDir(), os.Environ(), nil, func(cmd *exec.Cmd) (func() error, func() error, error) {
				called++
				if assigned {
					cmd.Process = &os.Process{}
				}
				return nil, nil, cause
			}, os.Args[0])
			var d *commandStartFailure
			if called != 1 || len(raw) != 0 || !errors.As(err, &d) || d.processAssigned != assigned {
				t.Fatal("start retried or observed state lost")
			}
			if cause != nil && d.class != "unknown" && !errors.Is(err, cause) {
				t.Fatal("safe cause discarded")
			}
			if got := safeCommandFailure(err); strings.Contains(got, "synthetic-secret") {
				t.Fatal("raw failure disclosed")
			}
		}
	}
}

func TestNativeCommandStartJoinedSafeCauses(t *testing.T) {
	for _, tc := range []struct {
		sentinel error
		class    string
	}{
		{context.Canceled, "cancelled"},
		{context.DeadlineExceeded, "deadline"},
		{controller.ErrPrivate, "isolation"},
	} {
		cmd := exec.Command(os.Args[0])
		cmd.Dir = t.TempDir()
		original := errors.Join(tc.sentinel, &os.PathError{Op: "synthetic-secret-op", Path: "synthetic-secret-path", Err: syscall.Errno(5)})
		d := diagnoseCommandStart(cmd, original, observeStartFiles(cmd))
		if !errors.Is(d, tc.sentinel) || !errors.Is(d, syscall.Errno(5)) || d.class != tc.class || d.nativeCode != 5 {
			t.Fatal("joined primitive cause or priority lost")
		}
		var path *os.PathError
		var lookup *exec.Error
		if errors.As(d, &path) || errors.As(d, &lookup) {
			t.Fatal("raw OS wrapper retained")
		}
		got := safeCommandFailure(d)
		if strings.Contains(got, "synthetic-secret") || len(got) > 512 {
			t.Fatal("joined cause disclosed raw text")
		}
	}
}
