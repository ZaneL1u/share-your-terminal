//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

type boundedAccountOutput struct{ bytes.Buffer }

func (b *boundedAccountOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 65536 {
		return 0, admin.ErrAccount
	}
	return b.Buffer.Write(p)
}

func TestClaimTTYUnavailableDoesNotConsume(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	base, e := os.MkdirTemp("", "syt-no-tty-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	dir := filepath.Join(base, "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	s, e := config.Initialize(ctx, filepath.Join(dir, "config.toml"), config.Defaults(), config.Overrides{})
	if e != nil {
		t.Fatal(e)
	}
	a, e := admin.Open(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	endpoint := filepath.Join(dir, "claim.sock")
	server, e := admin.StartEndpoint(ctx, endpoint, a)
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	binary := filepath.Join(dir, "syt-server")
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, ".")
	build.WaitDelay = time.Second
	build.Env = configurationEnvironment()
	out := &boundedAccountOutput{}
	build.Stdout = out
	build.Stderr = out
	stop, wait, e := controller.StartOpenSSH(build)
	if e != nil {
		t.Fatal(e)
	}
	if e = wait(); e != nil {
		stop()
		t.Fatal("compile failed", e)
	}
	if e = stop(); e != nil {
		t.Fatal(e)
	}
	before := s.Snapshot()
	childCtx, childStop := context.WithTimeout(ctx, 3*time.Second)
	defer childStop()
	// Setsid creates a new session with no controlling terminal. It does not
	// detach or modify the parent console. This child performs no subprocess work.
	cmd := exec.CommandContext(childCtx, binary, "admin", "claim", "--bootstrap", endpoint, "--tty")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Env = configurationEnvironment()
	cmd.WaitDelay = time.Second
	out.Reset()
	cmd.Stdout = out
	cmd.Stderr = out
	if e = cmd.Run(); e == nil || childCtx.Err() != nil {
		t.Fatal("unavailable tty did not fail bounded", e)
	}
	if out.String() != "share-your-terminal-server: INTERNAL: operation failed\n" {
		t.Fatal("unexpected/unsafe tty error")
	}
	if s.Snapshot().Digest() != before.Digest() {
		t.Fatal("unavailable tty consumed account")
	}
	password, e := admin.RequestClaim(ctx, endpoint)
	if e != nil || a.Verify(ctx, password) != nil {
		t.Fatal("claim lost after absent tty", e)
	}
}
