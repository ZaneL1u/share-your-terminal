//go:build !windows

package native_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func p05Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
func p05Issuer(t *testing.T, _ string) string {
	t.Helper()
	d, e := os.MkdirTemp("", "p05-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return filepath.Join(d, "issuer.sock")
}
func p05Shells(t *testing.T) []string   { return []string{"/bin/sh"} }
func p05Malicious(marker string) string { return "printf malicious > " + p05Quote(marker) + "\n" }
func p05Launcher(t *testing.T, f *p05Fixture, line, mode, cache, shell string, args []string) *exec.Cmd {
	t.Helper()
	argv := []string{"--download", f.publisher.URL, mode, cache}
	argv = append(argv, args...)
	for _, a := range argv {
		line += " " + p05Quote(a)
	}
	cmd := exec.Command(shell, "-c", line)
	cmd.Dir = f.root
	cmd.Env = p05Environment("PATH=/usr/bin:/bin", "CURL_CA_BUNDLE="+f.publisherCA, "SSL_CERT_FILE="+f.publisherCA, "TMPDIR="+f.root, "SHELL=/bin/sh")
	return cmd
}
func p05SignalStop(t *testing.T, p *p05Process) {
	t.Helper()
	if p.cmd.Process.Pid <= 0 {
		t.Fatal("owned process-group identity absent")
	}
	if e := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGINT); e != nil {
		t.Fatal(e)
	}
}
func p05Graceful(t *testing.T, p *p05Process) {
	t.Helper()
	p05SignalStop(t, p)
	select {
	case <-p.done:
		p.joined = true
	case <-time.After(5 * time.Second):
		t.Fatal("native Ctrl+C parent wait exceeded5s")
	}
}
func p05ExactCommand() string { return "printf 'P05-OUT';printf 'P05-ERR' >&2;exit 19" }
func p05LongCommand(marker string) string {
	return "printf x >> " + p05Quote(marker) + ";printf READY;read x"
}
func p05TerminalCommand(cmd *exec.Cmd) string {
	parts := []string{}
	for _, e := range cmd.Env {
		if strings.HasPrefix(e, "PATH=") || strings.HasPrefix(e, "CURL_CA_BUNDLE=") || strings.HasPrefix(e, "SSL_CERT_FILE=") || strings.HasPrefix(e, "TMPDIR=") {
			parts = append(parts, e[:strings.IndexByte(e, '=')+1]+p05Quote(e[strings.IndexByte(e, '=')+1:]))
		}
	}
	parts = append(parts, "exec")
	for _, a := range cmd.Args {
		parts = append(parts, p05Quote(a))
	}
	return strings.Join(parts, " ")
}
func p05VerifierRejection(t *testing.T, f *p05Fixture, shell string) {
	t.Helper()
	sandbox := "/usr/bin/sandbox-exec"
	if _, e := os.Stat(sandbox); e != nil {
		t.Fatal("native executable-denial primitive absent; cannot claim missing-verifier acceptance")
	}
	cmd := f.launcher("ephemeral", f.cache, shell, "version")
	args := append([]string{"-p", `(version 1)(allow default)(deny process-exec (literal "/usr/bin/openssl"))`}, cmd.Args...)
	denied := exec.Command(sandbox, args...)
	denied.Env = cmd.Env
	denied.Dir = cmd.Dir
	if e := denied.Run(); e == nil {
		t.Fatal("native verifier execution denial accepted")
	}
}

func p05PrivateWrite(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	return errors.Join(e, f.Close())
}

func p05NoTTY(cmd *exec.Cmd, _ string) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

func p05ObserveProcess(t *testing.T, p *p05Process) {}

func p05NativeResultContract(t *testing.T, _ *p05Fixture, _ []p05ResultFixtureProof, _ string) {
	t.Fatal("Windows result contract invoked on another OS")
}
