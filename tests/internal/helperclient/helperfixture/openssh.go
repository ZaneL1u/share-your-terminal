package helperfixture

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
)

// OpenSSH runs the system OpenSSH client tools as a helper would, isolated
// from the developer's own configuration: a private -F config file (which
// OpenSSH also passes to the -J jump process, unlike -o options), the
// platform's two known_hosts lines as the only known hosts, one identity
// file, no agent, no forwarding and no interactive prompts.
type OpenSSH struct {
	SSH, SCP, SFTP string
	// Dir holds the config, known_hosts and identity; it is private.
	Dir string
	// ConfigFile is passed with -F to every tool.
	ConfigFile string
	// KnownHostsFile is the user known_hosts file the config names.
	KnownHostsFile string
	env            []string
}

// IsolationOptions are passed explicitly as -o as well, for the outer hop,
// so the command line itself shows the helper is not using any agent or
// forwarding even if the config were ignored.
var IsolationOptions = []string{"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes"}

// SystemOpenSSH prepares the tools for helper h against platform p. It skips
// the test honestly when the ssh, scp or sftp client is not installed.
func SystemOpenSSH(t testing.TB, p *Platform, h *Helper) *OpenSSH {
	t.Helper()
	return NewOpenSSH(t, p.KnownHostsText, h)
}

// NewOpenSSH prepares the tools for helper h with knownHosts as the only
// known hosts (the platform's published /ssh/known_hosts lines). It skips the
// test honestly when the ssh, scp or sftp client is not installed.
func NewOpenSSH(t testing.TB, knownHosts []byte, h *Helper) *OpenSSH {
	t.Helper()
	o := &OpenSSH{}
	for _, tool := range []struct {
		name string
		path *string
	}{{"ssh", &o.SSH}, {"scp", &o.SCP}, {"sftp", &o.SFTP}} {
		path, e := exec.LookPath(tool.name)
		if e != nil {
			t.Skipf("system OpenSSH client %s not installed; system OpenSSH path not verified", tool.name)
		}
		*tool.path = path
	}
	o.Dir = filepath.Join(t.TempDir(), "helper-ssh")
	if e := controller.PrivateDirectory(o.Dir); e != nil {
		t.Fatal(e)
	}
	identity := filepath.Join(o.Dir, "id_ed25519")
	o.KnownHostsFile = filepath.Join(o.Dir, "known_hosts")
	o.ConfigFile = filepath.Join(o.Dir, "config")
	if e := controller.WritePrivate(identity, h.PrivateKeyPEM); e != nil {
		t.Fatal(e)
	}
	if e := controller.WritePrivate(o.KnownHostsFile, knownHosts); e != nil {
		t.Fatal(e)
	}
	config := "Host *\n" +
		" UserKnownHostsFile " + quote(o.KnownHostsFile) + "\n" +
		" GlobalKnownHostsFile none\n" +
		" IdentityFile " + quote(identity) + "\n" +
		" IdentitiesOnly yes\n" +
		" IdentityAgent none\n" +
		" AddKeysToAgent no\n" +
		" BatchMode yes\n" +
		" StrictHostKeyChecking yes\n" +
		" CheckHostIP no\n" +
		" UpdateHostKeys no\n" +
		" HashKnownHosts no\n" +
		" PasswordAuthentication no\n" +
		" KbdInteractiveAuthentication no\n" +
		" HostbasedAuthentication no\n" +
		" PubkeyAuthentication yes\n" +
		" ForwardAgent no\n" +
		" ForwardX11 no\n" +
		" ForwardX11Trusted no\n" +
		" ClearAllForwardings yes\n" +
		" PermitLocalCommand no\n" +
		" ControlMaster no\n" +
		" ControlPath none\n" +
		" Tunnel no\n" +
		" LogLevel ERROR\n" +
		" ConnectTimeout 15\n"
	if e := controller.WritePrivate(o.ConfigFile, []byte(config)); e != nil {
		t.Fatal(e)
	}
	o.env = CleanEnvironment()
	home := filepath.Join(o.Dir, "home")
	if e := controller.PrivateDirectory(home); e != nil {
		t.Fatal(e)
	}
	o.env = append(withoutKeys(o.env, "HOME", "USERPROFILE"), "HOME="+home)
	if runtime.GOOS == "windows" {
		o.env = append(o.env, "USERPROFILE="+home)
	}
	return o
}

// WithKnownHosts returns a copy of o whose known_hosts file holds text
// instead of the platform's lines (for host identity negative tests).
func (o *OpenSSH) WithKnownHosts(t testing.TB, text []byte) *OpenSSH {
	t.Helper()
	c := *o
	dir := filepath.Join(t.TempDir(), "alternate-ssh")
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	c.Dir = dir
	c.KnownHostsFile = filepath.Join(dir, "known_hosts")
	c.ConfigFile = filepath.Join(dir, "config")
	raw, e := os.ReadFile(o.ConfigFile)
	if e != nil {
		t.Fatal(e)
	}
	raw = bytes.Replace(raw, []byte(quote(o.KnownHostsFile)), []byte(quote(c.KnownHostsFile)), 1)
	if e = controller.WritePrivate(c.KnownHostsFile, text); e != nil {
		t.Fatal(e)
	}
	if e = controller.WritePrivate(c.ConfigFile, raw); e != nil {
		t.Fatal(e)
	}
	return &c
}

// SSHArgs is the helper's pasted line `ssh -J JUMP SESSION-ID` with the
// isolation flags inserted before the destination and remote argv after it.
func (o *OpenSSH) SSHArgs(target *Target, remote ...string) []string {
	return o.SSHArgsTo(target.Endpoint, remote...)
}

// SSHArgsTo is SSHArgs for an endpoint parsed from any printed line.
func (o *OpenSSH) SSHArgsTo(e helperclient.Endpoint, remote ...string) []string {
	args := append([]string{"-F", o.ConfigFile}, IsolationOptions...)
	args = append(args, "-J", e.Jump, e.SessionID)
	return append(args, remote...)
}

// CopyArgs are scp/sftp arguments with the same -J and isolation.
func (o *OpenSSH) CopyArgs(target *Target, rest ...string) []string {
	return o.CopyArgsTo(target.Endpoint, rest...)
}

// CopyArgsTo is CopyArgs for an endpoint parsed from any printed line.
func (o *OpenSSH) CopyArgsTo(e helperclient.Endpoint, rest ...string) []string {
	args := append([]string{"-F", o.ConfigFile}, IsolationOptions...)
	args = append(args, "-J", e.Jump)
	return append(args, rest...)
}

// Env is the isolated environment the tools run with (no agent, askpass or
// display; HOME is a private empty directory).
func (o *OpenSSH) Env() []string { return append([]string(nil), o.env...) }

// Output is one completed OpenSSH tool run.
type Output struct {
	Stdout, Stderr []byte
	// Exit is the tool's exit code (-1 if it did not exit normally).
	Exit int
}

// Run executes tool (o.SSH, o.SCP or o.SFTP) with stdin and returns its
// exact output. Only failure to start or ctx expiry is an error. A caller
// deadline wins (large transfers set their own); otherwise 60 seconds apply.
func (o *OpenSSH) Run(ctx context.Context, dir string, stdin []byte, tool string, args ...string) (Output, error) {
	cancel := context.CancelFunc(func() {})
	if _, ok := ctx.Deadline(); !ok {
		ctx, cancel = context.WithTimeout(ctx, 60*time.Second)
	}
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Dir = dir
	cmd.Env = o.env
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdin = bytes.NewReader(stdin)
	collect, e := outputSinks(cmd)
	if e != nil {
		return Output{Exit: -1}, e
	}
	e = cmd.Run()
	outBytes, errBytes, ce := collect()
	if cmd.ProcessState == nil {
		return Output{Exit: -1}, errors.Join(e, ce)
	}
	if ce != nil {
		return Output{Exit: -1}, ce
	}
	r := Output{Stdout: outBytes, Stderr: errBytes, Exit: cmd.ProcessState.ExitCode()}
	var exit *exec.ExitError
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	if e != nil && !errors.As(e, &exit) {
		return r, e
	}
	return r, nil
}

// outputSinks gives the tool its stdout and stderr. On Windows they are
// private temporary files: Win32-OpenSSH 9.5 ssh.exe receives exit-status
// and EOF but never exits while its stdout is a pipe (it blocks in
// chan_shutdown_write), whereas a console or a file, which is what a helper
// sees interactively or with redirection, behaves normally. Bytes are read
// back exactly after the process exits.
func outputSinks(cmd *exec.Cmd) (func() ([]byte, []byte, error), error) {
	if runtime.GOOS != "windows" {
		var out, errout bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errout
		return func() ([]byte, []byte, error) { return out.Bytes(), errout.Bytes(), nil }, nil
	}
	so, e := os.CreateTemp("", "syt-openssh-stdout-*")
	if e != nil {
		return nil, e
	}
	se, e := os.CreateTemp("", "syt-openssh-stderr-*")
	if e != nil {
		_ = so.Close()
		_ = os.Remove(so.Name())
		return nil, e
	}
	cmd.Stdout, cmd.Stderr = so, se
	return func() ([]byte, []byte, error) {
		_ = so.Close()
		_ = se.Close()
		out, e1 := os.ReadFile(so.Name())
		errout, e2 := os.ReadFile(se.Name())
		_ = os.Remove(so.Name())
		_ = os.Remove(se.Name())
		return out, errout, errors.Join(e1, e2)
	}, nil
}

func quote(path string) string {
	return strconv.Quote(filepath.ToSlash(path))
}

func withoutKeys(env []string, keys ...string) []string {
	out := env[:0:0]
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		drop := false
		for _, key := range keys {
			if strings.EqualFold(k, key) {
				drop = true
			}
		}
		if !drop {
			out = append(out, kv)
		}
	}
	return out
}
