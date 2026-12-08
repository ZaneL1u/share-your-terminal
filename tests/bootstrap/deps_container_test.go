//go:build !windows

package bootstrap

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/hostedci"
)

// minimalLinuxImage is a pinned slim Debian image. It ships perl-base only and
// no curl, unzip or openssl CLI, like many minimal cloud and container
// systems that run `curl … | sh` after installing curl alone.
const minimalLinuxImage = "debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3"

// TestP09BootstrapNamesMissingDependencies runs the real rendered Linux
// bootstrap on a minimal Linux system. Before the fix it died midway with a
// raw "Can't locate File/Copy.pm" Perl error (or "unzip: not found" followed by
// a misleading "cleanup incomplete") and left an empty cache directory. It must
// now name every missing tool, print the distribution's install command, exit
// 1 with empty stdout, and create nothing. Docker is required: an unavailable
// daemon is a failure, not a skip, like the other container tests.
func TestP09BootstrapNamesMissingDependencies(t *testing.T) {
	hostedci.Without(t, hostedci.LinuxDocker)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	arch, e := exec.CommandContext(ctx, "docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").Output()
	if e != nil {
		t.Fatalf("docker daemon required: %v", e)
	}
	osArch := strings.TrimSpace(string(arch))
	if osArch != "linux/amd64" && osArch != "linux/arm64" {
		t.Fatalf("unsupported docker daemon platform %q", osArch)
	}
	goarch := strings.TrimPrefix(osArch, "linux/")

	f := newFixture(t)
	tpl, e := os.ReadFile(filepath.Join(bootstrapSource(t), "scripts", "bootstrap", "bootstrap.sh"))
	if e != nil {
		t.Fatal(e)
	}
	w := release.Expectation{Version: f.want.Version, OS: "linux", Arch: goarch, Asset: "syt-linux-" + goarch + ".zip"}
	script, e := release.RenderBootstrap(tpl, f.policy, w)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	if e = os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, "bootstrap"), script, 0644); e != nil {
		t.Fatal(e)
	}

	// Pull first so a cold cache's progress lines never reach the probe's
	// exactly compared stderr.
	if raw, e := exec.CommandContext(ctx, "docker", "pull", "--quiet", minimalLinuxImage).CombinedOutput(); e != nil {
		t.Fatalf("pull minimal Linux image: %v %q", e, raw)
	}
	// The download URL is never contacted: the preflight must stop first.
	probe := `sh /syt/bootstrap --download https://relay.example/releases/linux-` + goarch + ` cached /tmp/syt-cache host; status=$?
[ -e /tmp/syt-cache ] && echo CACHE-CREATED >&2
exit $status`
	c := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "none", "--user", "1000:1000",
		"-v", dir+":/syt:ro", minimalLinuxImage, "sh", "-c", probe)
	var stdout, stderr bytes.Buffer
	c.Stdout, c.Stderr = &stdout, &stderr
	e = c.Run()
	exit := -1
	if c.ProcessState != nil {
		exit = c.ProcessState.ExitCode()
	}
	want := "share-your-terminal: missing required tools: curl unzip openssl perl(core-modules)\n" +
		"share-your-terminal: install them, then run the same command again: sudo apt-get install -y curl unzip openssl perl\n"
	if exit != 1 || stdout.Len() != 0 || stderr.String() != want {
		t.Fatalf("minimal Linux preflight: exit=%d err=%v\nstdout=%q\nstderr=%q\nwant stderr=%q", exit, e, stdout.String(), stderr.String(), want)
	}
}
