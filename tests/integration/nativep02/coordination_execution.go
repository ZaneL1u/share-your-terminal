package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
)

// publicCoordinatedTarget builds and launches the compiled consenting
// headless host from the frozen source and returns the helper line it
// printed on stdout (its only stdout) and the binary path.
func publicCoordinatedTarget(ctx context.Context, root, local string, service *relay.Service, origin string, certificate []byte) (helperclient.Endpoint, string, func() error, error) {
	var endpoint helperclient.Endpoint
	binary := filepath.Join(local, "local-syt")
	if raw, e := command(ctx, root, environment("CGO_ENABLED=0"), "go", "build", "-trimpath", "-buildvcs=false", "-o", binary, "./cmd/syt"); e != nil {
		return endpoint, "", nil, errors.Join(errEvidence, nativeCommandError("coordinated target binary build failed", raw, e))
	}
	invitation := filepath.Join(local, "target-invitation")
	ca := filepath.Join(local, "target-ca")
	token, e := service.Authority().Issue()
	if e != nil {
		return endpoint, "", nil, errEvidence
	}
	if controller.WritePrivate(invitation, relay.InvitationText(token)) != nil || controller.WritePrivate(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})) != nil {
		return endpoint, "", nil, errEvidence
	}
	cmd := exec.Command(binary, "host", "--yes", "--show-tui=false", "--lang", "en", "--relay", origin, "--invitation-file", invitation, "--tls-ca-file", ca)
	cmd.Dir = local
	cmd.Env = append(environment(), "SHELL=/bin/sh")
	stdout := &boundedOutput{cancel: func() {}}
	cmd.Stdout = stdout
	cmd.Stderr = io.Discard
	stop, wait, e := startCoordinated(cmd)
	if e != nil {
		return endpoint, "", nil, errEvidence
	}
	cleanup := func() error { return errors.Join(stop(), interruptedExit(wait())) }
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if line, rest, ok := strings.Cut(stdout.String(), "\n"); ok {
			if endpoint, e = helperclient.ParseCommand(line); e != nil || rest != "" {
				cleanup()
				return endpoint, "", nil, errEvidence
			}
			return endpoint, binary, cleanup, nil
		}
		select {
		case <-ctx.Done():
			cleanup()
			return endpoint, "", nil, errEvidence
		case <-timer.C:
			cleanup()
			return endpoint, "", nil, errEvidence
		case <-ticker.C:
		}
	}
}

// coordinatedOpenSSH is the local helper's system OpenSSH, isolated from the
// operator's own configuration: a private -F config (which OpenSSH also passes
// to the -J jump), the platform's known_hosts lines and one identity.
type coordinatedOpenSSH struct{ dir, config string }

func newCoordinatedOpenSSH(local, name string, privateKey, knownHosts []byte) (*coordinatedOpenSSH, error) {
	dir := filepath.Join(local, name)
	if e := controller.PrivateDirectory(dir); e != nil {
		return nil, e
	}
	identity, known, config := filepath.Join(dir, "id_ed25519"), filepath.Join(dir, "known_hosts"), filepath.Join(dir, "config")
	text := "Host *\n UserKnownHostsFile " + strconv.Quote(known) + "\n GlobalKnownHostsFile none\n IdentityFile " + strconv.Quote(identity) + "\n IdentitiesOnly yes\n IdentityAgent none\n BatchMode yes\n StrictHostKeyChecking yes\n CheckHostIP no\n UpdateHostKeys no\n PasswordAuthentication no\n KbdInteractiveAuthentication no\n ForwardAgent no\n ForwardX11 no\n ClearAllForwardings yes\n PermitLocalCommand no\n ControlMaster no\n ControlPath none\n LogLevel ERROR\n ConnectTimeout 15\n"
	for path, content := range map[string][]byte{identity: privateKey, known: knownHosts, config: []byte(text)} {
		if e := controller.WritePrivate(path, content); e != nil {
			return nil, e
		}
	}
	return &coordinatedOpenSSH{dir: dir, config: config}, nil
}

// run executes `ssh -F CONFIG -J JUMP SESSION-ID command` and returns its
// exact stdout, stderr and exit status.
func (o *coordinatedOpenSSH) run(ctx context.Context, root string, endpoint helperclient.Endpoint, stdin []byte, command string) ([]byte, []byte, int, error) {
	args := []string{"-F", o.config, "-o", "IdentityAgent=none", "-o", "ClearAllForwardings=yes", "-J", endpoint.Jump, endpoint.SessionID, command}
	env := append(environment(), "HOME="+o.dir)
	out, errout, e := separateCapture(ctx, root, env, "ssh", args...)
	var exit *exec.ExitError
	switch {
	case e == nil:
		return out, errout, 0, nil
	case errors.As(e, &exit):
		return out, errout, exit.ExitCode(), nil
	}
	return out, errout, -1, e
}

// localCoordinatedExecution: exact exec through the local system OpenSSH, an
// interactive PTY shell and a cancellation through the helper client; the
// cancelled command's side effect happens exactly once.
func localCoordinatedExecution(ctx context.Context, root, local string, tools *coordinatedOpenSSH, helper helperclient.Config) error {
	if e := localCoordinatedCancellation(ctx, local, helper); e != nil {
		return e
	}
	out, errout, code, e := tools.run(ctx, root, helper.Endpoint, nil, "printf 'cross-exec';printf 'cross-stderr' >&2;exit 19")
	if e != nil || code != 19 || string(out) != "cross-exec" || string(errout) != "cross-stderr" {
		return errors.New("same-session native execution failed")
	}
	c, e := helperclient.Dial(ctx, helper)
	if e != nil {
		return errors.New("same-session native execution failed")
	}
	defer c.Close()
	var shellOut, shellErr bytes.Buffer
	r, e := c.Run(ctx, helperclient.RunOptions{Terminal: &helperclient.TerminalOptions{Term: "xterm", Cols: 80, Rows: 24}, Stdin: strings.NewReader("printf 'cross-exec';printf 'cross-stderr' >&2;exit 19\n"), Stdout: &shellOut, Stderr: &shellErr})
	if e != nil || !r.HasExit || r.Exit != 19 || !strings.Contains(shellOut.String(), "cross-exec") || !strings.Contains(shellOut.String(), "cross-stderr") || shellErr.Len() != 0 {
		return errors.New("same-session native execution failed")
	}
	return nil
}

func separateCapture(ctx context.Context, root string, env []string, name string, args ...string) ([]byte, []byte, error) {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	out, errout := &boundedOutput{cancel: cancel}, &boundedOutput{cancel: cancel}
	cmd := exec.CommandContext(child, name, args...)
	cmd.Dir = root
	cmd.Env = env
	cmd.Stdout = out
	cmd.Stderr = errout
	stop, wait, e := controller.StartOpenSSH(cmd)
	if e != nil {
		return nil, nil, errEvidence
	}
	e = errors.Join(wait(), stop())
	if out.overflow || errout.overflow {
		return nil, nil, errEvidence
	}
	return append([]byte(nil), out.b.Bytes()...), append([]byte(nil), errout.b.Bytes()...), e
}

func localCoordinatedCancellation(ctx context.Context, local string, helper helperclient.Config) error {
	c, e := helperclient.Dial(ctx, helper)
	if e != nil {
		return errors.New("same-session local cancellation failed")
	}
	defer c.Close()
	x, e := c.Start("printf x >> same-session-local-effects;printf cross-ready;sleep 600", strings.NewReader(""))
	if e != nil {
		return errors.New("same-session local cancellation failed")
	}
	ready, cancelReady := context.WithTimeout(ctx, 10*time.Second)
	e = x.WaitOutput(ready, "cross-ready")
	cancelReady()
	if e != nil {
		return errors.New("same-session local cancellation failed")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	r, e := x.Wait(cancelled)
	if e == nil || r.HasExit || r.Signal != "" || !r.Missing || string(r.Stdout) != "cross-ready" || len(r.Stderr) != 0 {
		return errors.New("same-session local cancellation failed")
	}
	effects, e := os.ReadFile(filepath.Join(local, "same-session-local-effects"))
	if e != nil || string(effects) != "x" {
		return errors.New("same-session unknown command replayed")
	}
	return nil
}

// String is a locked snapshot of the bounded output so far.
func (b *boundedOutput) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}
