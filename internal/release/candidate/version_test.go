package candidate

import (
	"context"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/cli"
)

func TestP08BuildParameters(t *testing.T) {
	want := []string{"-mod=readonly", "-trimpath", "-buildvcs=true", "-ldflags=-s -w -X " + cli.VersionSymbol + "=0.1.0-private.6", "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=", "GOENV=off", "GOEXPERIMENT=", "GOAMD64=v1", "GOARM64=v8.0"}
	if got := BuildParameters("0.1.0-private.6"); !reflect.DeepEqual(got, want) {
		t.Fatalf("recipe %q", got)
	}
	legacy := []string{"-mod=readonly", "-trimpath", "-buildvcs=true", "-ldflags=-s -w", "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=", "GOENV=off", "GOEXPERIMENT=", "GOAMD64=v1", "GOARM64=v8.0"}
	for _, v := range []string{"0.1.0-private.4", "0.1.0-private.5", "0.1.0-private.6"} {
		if reflect.DeepEqual(BuildParameters(v), legacy) {
			t.Fatal("historical dev recipe accepted as current")
		}
	}
	if reflect.DeepEqual(BuildParameters("0.1.0-private.6"), BuildParameters("0.1.0-private.7")) {
		t.Fatal("recipe does not bind the version")
	}
}

// TestP08CompiledVersion compiles both programs on this host and executes them.
func TestP08CompiledVersion(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles programs")
	}
	root, e := filepath.Abs("../../..")
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	dir := t.TempDir()
	exe := func(name string) string {
		if runtime.GOOS == "windows" {
			return name + ".exe"
		}
		return name
	}
	build := func(out, pkg, flag string) string {
		t.Helper()
		path := filepath.Join(dir, exe(out))
		args := []string{"build", "-trimpath", "-buildvcs=false", "-o", path}
		if flag != "" {
			args = append(args, flag)
		}
		if _, e := command(ctx, root, ToolEnvironment(), "go", append(args, pkg)...); e != nil {
			t.Fatal(e)
		}
		return path
	}
	for _, p := range []struct{ program, pkg string }{{"share-your-terminal", "./cmd/syt"}, {"share-your-terminal-server", "./cmd/syt-server"}} {
		versioned := build(p.program+"-versioned", p.pkg, versionLDFlags("0.1.0-private.6"))
		if e := verifyVersionOutput(ctx, versioned, p.program, "0.1.0-private.6"); e != nil {
			t.Fatalf("%s version: %v", p.program, e)
		}
		if verifyVersionOutput(ctx, versioned, p.program, "0.1.0-private.5") == nil {
			t.Fatalf("%s accepted a different version", p.program)
		}
		for _, arg := range []string{"version", "--version"} {
			assertOutput(t, versioned, arg, p.program+" 0.1.0-private.6\n", 0)
		}
		dev := build(p.program+"-dev", p.pkg, "")
		assertOutput(t, dev, "version", p.program+" dev\n", 0)
		if verifyVersionOutput(ctx, dev, p.program, "0.1.0-private.6") == nil {
			t.Fatalf("%s dev build accepted as candidate", p.program)
		}
		bad := build(p.program+"-bad", p.pkg, "-ldflags=-X "+cli.VersionSymbol+"=1.2.3/x")
		assertOutput(t, bad, "version", "", 1)
	}
}

func assertOutput(t *testing.T, path, arg, want string, code int) {
	t.Helper()
	c := exec.Command(path, arg)
	c.Env = []string{}
	var out, errout strings.Builder
	c.Stdout, c.Stderr = &out, &errout
	e := c.Run()
	got := 0
	if x, ok := e.(*exec.ExitError); ok {
		got = x.ExitCode()
	} else if e != nil {
		t.Fatal(e)
	}
	if got != code || out.String() != want || code == 0 && errout.Len() != 0 {
		t.Fatalf("%s %s: exit=%d stdout=%q stderr=%q", filepath.Base(path), arg, got, out.String(), errout.String())
	}
}
