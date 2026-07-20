package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

// nativeCommandDiagnostic holds already sanitized evidence, never the original
// error wrapper or command output. It is used when no result envelope exists yet.
type nativeCommandDiagnostic struct {
	message, output, command string
	cause                    error
}

func (e *nativeCommandDiagnostic) Error() string {
	return e.message + ": " + e.output + "; " + e.command
}
func nativeCommandError(message string, raw []byte, err error) error {
	return &nativeCommandDiagnostic{message: message, output: safeFailure(raw), command: safeCommandFailure(err), cause: safePrimitiveCommandCause(err)}
}
func (e *nativeCommandDiagnostic) Unwrap() error { return e.cause }
func safePrimitiveCommandCause(err error) error {
	var causes []error
	for _, sentinel := range []error{context.Canceled, context.DeadlineExceeded, controller.ErrPrivate, exec.ErrNotFound, os.ErrNotExist, os.ErrPermission} {
		if errors.Is(err, sentinel) {
			causes = append(causes, sentinel)
		}
	}
	var code syscall.Errno
	if errors.As(err, &code) {
		causes = append(causes, code)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		causes = append(causes, &exec.ExitError{ProcessState: exit.ProcessState})
	}
	return errors.Join(causes...)
}
func recordNativeCommandFailure(r *nativeResult, raw []byte, err error) {
	var diagnostic *nativeCommandDiagnostic
	if errors.As(err, &diagnostic) {
		r.Limits = append(r.Limits, diagnostic.output, diagnostic.command)
		return
	}
	r.Limits = append(r.Limits, safeFailure(raw), safeCommandFailure(err))
}

// compilerFailureCategory is only a bounded pattern observation, not a causal
// claim. Matched text, filenames, source lines and compiler errors are excluded.
func compilerFailureCategory(raw []byte) string {
	if len(raw) > outputLimit {
		raw = raw[:outputLimit]
	}
	text := strings.ToLower(string(raw))
	for _, category := range []struct {
		name    string
		markers []string
	}{
		{"memory-resource", []string{"fatal error: out of memory", "cannot allocate memory", "not enough memory", "not enough storage is available to process this command"}},
		{"process-resource", []string{"failed to create new os thread", "resource temporarily unavailable", "too many open files", "not enough quota"}},
		{"storage-resource", []string{"no space left on device", "disk is full", "disk full"}},
		{"file-access", []string{"access is denied", "permission denied"}},
		{"compiler-internal", []string{"internal compiler error", "unexpected fault address"}},
		{"link", []string{"link: running", "link: error", "link: failed"}},
		{"compile", []string{"compile: running", "compile: error", "compile: failed"}},
	} {
		for _, marker := range category.markers {
			if strings.Contains(text, marker) {
				return category.name
			}
		}
	}
	return ""
}

// sshFailureCategory records a bounded pattern observation only. It does not
// preserve endpoint, key, command, OS exception or SSH diagnostic text.
func sshFailureCategory(raw []byte) string {
	if len(raw) > outputLimit {
		raw = raw[:outputLimit]
	}
	text := strings.ToLower(string(raw))
	for _, category := range []struct {
		name     string
		patterns []string
	}{
		{"authentication", []string{"permission denied (publickey", "no supported authentication methods"}},
		{"host-key", []string{"host key verification failed", "remote host identification has changed"}},
		{"name-resolution", []string{"could not resolve hostname"}},
		{"connect-refused", []string{"connection refused"}},
		{"connect-timeout", []string{"connection timed out", "operation timed out"}},
		{"connection-closed", []string{"connection closed", "connection reset", "broken pipe"}},
		{"remote-command", []string{"command not found", "not recognized as an internal or external command"}},
	} {
		for _, pattern := range category.patterns {
			if strings.Contains(text, pattern) {
				return category.name
			}
		}
	}
	return ""
}

// Preflight observations contain only a fixed stage and returned primitive code.
var nativePreflightPattern = regexp.MustCompile(`^NATIVE_PREFLIGHT stage=(source|go-version|ssh-version|platform|profile|dispatcher-path|dispatcher-read|source-archive) class=(unknown|evidence|cancelled|deadline|permission|missing|os-code|child-exit) code_available=(true|false) code=([0-9]{1,10})$`)

func nativePreflightFailure(stage string, err error) string {
	class, available, code := "unknown", false, uint64(0)
	var errno syscall.Errno
	var exit *exec.ExitError
	switch {
	case errors.Is(err, context.Canceled):
		class = "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		class = "deadline"
	case errors.Is(err, errEvidence), errors.Is(err, controller.ErrPrivate):
		class = "evidence"
	case errors.Is(err, os.ErrPermission):
		class = "permission"
	case errors.Is(err, os.ErrNotExist), errors.Is(err, exec.ErrNotFound):
		class = "missing"
	case errors.As(err, &errno) && uint64(errno) <= 4294967295:
		class, available, code = "os-code", true, uint64(errno)
	case errors.As(err, &exit) && exit.ExitCode() >= 0:
		class, available, code = "child-exit", true, uint64(exit.ExitCode())
	}
	marker := fmt.Sprintf("NATIVE_PREFLIGHT stage=%s class=%s code_available=%t code=%d", stage, class, available, code)
	if nativePreflightPattern.FindStringSubmatch(marker) == nil || err == nil {
		return ""
	}
	return marker
}
func nativePreflightObservation(raw []byte) (string, bool) {
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "NATIVE_PREFLIGHT") {
			found = true
		}
	}
	if !found || len(raw) > outputLimit {
		return "", found
	}
	marker := ""
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" || line == "native staging failed" {
			continue
		}
		m := nativePreflightPattern.FindStringSubmatch(line)
		if m == nil || marker != "" {
			return "", true
		}
		n, err := strconv.ParseUint(m[4], 10, 64)
		if err != nil || n > 4294967295 || (m[3] == "true") != (m[2] == "os-code" || m[2] == "child-exit") || m[3] == "false" && n != 0 {
			return "", true
		}
		marker = line
	}
	return marker, true
}
func remoteResultRetrievalFailure(raw []byte, runErr, retrievalErr error) error {
	label := "original native Windows run failed"
	if runErr == nil {
		label = "original native Windows run observation"
	}
	return errors.Join(nativeCommandError(label, raw, runErr), nativeCommandError("native Windows result retrieval failed", nil, retrievalErr))
}
