//go:build !windows

package native_test

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/tests/native/p08proof"
)

func p08NativeSecurity(t *testing.T) p08proof.Security {
	t.Helper()
	const command = p08proof.MacProbe
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Env = p05Environment("PATH=/usr/bin:/bin")
	out, e := cmd.Output()
	if e != nil {
		t.Fatal("actual macOS environment probe", e)
	}
	parts := strings.Fields(string(out))
	if len(parts) != 3 || parts[1] != "arm64" {
		t.Fatal("native macOS host mismatch")
	}
	return p08proof.Security{Raw: string(out), ProbeSource: command, OSVersion: "macOS " + parts[0], Elevated: os.Geteuid() == 0, Realtime: "unsupported", DefenderEngine: "unsupported", DefenderDefinitions: "unsupported", SmartScreen: "unsupported", SmartAppControl: "unsupported", ProbeSHA256: p05Hash([]byte(command)), Observed: time.Now().UTC().Format(time.RFC3339Nano)}
}

func p08DeniedDirectory(t *testing.T, path string) {
	t.Helper()
	if e := os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(path, 0500); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0700) })
}
