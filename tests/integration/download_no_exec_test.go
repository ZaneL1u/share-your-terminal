package integration

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
)

// TestFR019DownloadNeverExecutes is FR-019 as re-scoped by research R9: with
// `syt connect` removed, local landing of a download is the helper's standard
// OpenSSH. The product guarantee that remains is one-way capability: the
// target can never open a channel or send a request toward the helper, so it
// has no way to run anything on the helper's machine. The standard client's
// own name checks are verified against a target that sends hostile names.
func TestFR019DownloadNeverExecutes(t *testing.T) {
	t.Run("compiled-public-scp-download-is-inert", func(t *testing.T) {
		p := p04PublicHost(t)
		marker := filepath.Join(t.TempDir(), "executed-marker")
		remoteName, localName := "remote-chosen.sh", "operator-chosen.sh"
		script := "#!/bin/sh\necho executed > '" + marker + "'\n"
		if runtime.GOOS == "windows" {
			remoteName, localName = "remote-chosen.cmd", "operator-chosen.cmd"
			script = "@echo executed> \"" + marker + "\"\r\n"
		}
		sourceDir := filepath.Join(p.f.dir, "remote-source")
		if e := os.Mkdir(sourceDir, 0700); e != nil {
			t.Fatal(e)
		}
		source := filepath.Join(sourceDir, remoteName)
		if e := os.WriteFile(source, []byte(script), 0700); e != nil {
			t.Fatal(e)
		}
		if info, e := os.Stat(source); e != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0o100 == 0 {
			t.Fatal("executable remote fixture required", e)
		}
		root := t.TempDir()
		out, errout, code := p.download(t, root, source, localName)
		if code != 0 || len(out) != 0 || len(errout) != 0 {
			t.Fatal("download failed", code, string(errout))
		}
		// The same session through the helper client: an SFTP download and an
		// exec, while recording everything the target initiates toward the helper.
		c := p.f.endpointRoute(p.endpoint).dial(t)
		sc, e := c.SFTP()
		if e != nil {
			t.Fatal(e)
		}
		remote, e := sc.Open(filepath.ToSlash(source))
		if e != nil {
			t.Fatal(e)
		}
		got, e := io.ReadAll(remote)
		remote.Close()
		sc.Close()
		if e != nil || !bytes.Equal(got, []byte(script)) {
			t.Fatal("helper SFTP read", e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if r, e := c.Exec(ctx, exactCommand(19), nil); e != nil || !r.HasExit || r.Exit != 19 {
			t.Fatalf("%+v %v", r, e)
		}
		if channels, requests := c.Reverse(); len(channels) != 0 || len(requests) != 0 {
			t.Fatalf("target initiated toward the helper: channels %q requests %q", channels, requests)
		}
		c.Close()
		p.host.join(t)
		// Every process has exited; nothing any of them started ran the file.
		if _, e := os.Lstat(marker); !os.IsNotExist(e) {
			t.Fatal("downloaded content was executed")
		}
		entries, e := os.ReadDir(root)
		if e != nil || len(entries) != 1 || entries[0].Name() != localName {
			t.Fatal("unexpected local effects", len(entries))
		}
		for _, path := range []string{remoteName, filepath.Join(filepath.Dir(root), remoteName), filepath.Join(root, remoteName)} {
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				t.Fatal("remote name chose a local path")
			}
		}
		published := filepath.Join(root, localName)
		info, e := os.Lstat(published)
		if e != nil || !info.Mode().IsRegular() {
			t.Fatal("published file type", e)
		}
		if got, e := os.ReadFile(published); e != nil || !bytes.Equal(got, []byte(script)) {
			t.Fatal("published content changed")
		}
		if entries, e := os.ReadDir(sourceDir); e != nil || len(entries) != 1 {
			t.Fatal("remote side effects")
		}
		if p.host.out.String() != "ssh -J "+p.endpoint.Jump+" "+p.endpoint.SessionID+"\n" || strings.Contains(p.host.err.String(), "executed") {
			t.Fatal("host content leak")
		}
		// Positive control: the fixture really does leave the marker when run,
		// so its absence above is meaningful.
		run := exec.Command("/bin/sh", published)
		if runtime.GOOS == "windows" {
			run = exec.Command("cmd.exe", "/d", "/c", published)
		}
		if e := run.Run(); e != nil {
			t.Fatal("marker control", e)
		}
		if _, e := os.Lstat(marker); e != nil {
			t.Fatal("marker control did not observe execution")
		}
	})
	t.Run("system-scp-refuses-hostile-remote-names", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the hostile remote is a POSIX sh shim; native Windows OpenSSH name checks are not verified here")
		}
		// The target's PATH resolves `scp` to a hostile source that answers a
		// legacy `scp -O` download with a name outside the requested directory.
		// FR-017: the product has no legacy SCP server; the exec is ordinary.
		for _, hostile := range []string{"../escape", "/tmp/syt-fr019-absolute-escape", ".."} {
			t.Run(strings.NewReplacer("/", "_", ".", "dot").Replace(hostile), func(t *testing.T) {
				bin := t.TempDir()
				shim := "#!/bin/sh\nprintf 'C0755 5 " + hostile + "\\n'\ndd bs=1 count=1 >/dev/null 2>&1\nprintf 'evil\\n'\nprintf '\\000'\ndd bs=1 count=1 >/dev/null 2>&1\n"
				if e := os.WriteFile(filepath.Join(bin, "scp"), []byte(shim), 0700); e != nil {
					t.Fatal(e)
				}
				f, b, _ := fr017Target(t, nil, process.Options{Shell: "/bin/sh", Environment: []string{"PATH=" + bin + ":/usr/bin:/bin"}}, func(d *config.Document) { d.Access.AllowExec = true; d.Access.AllowShell = false })
				tools := f.openSSH(t)
				parent := t.TempDir()
				local := filepath.Join(parent, "downloads")
				if e := os.Mkdir(local, 0700); e != nil {
					t.Fatal(e)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				r, e := tools.Run(ctx, local, nil, tools.SCP, tools.CopyArgsTo(b.config().Endpoint, "-O", b.SessionID+":requested", local+"/")...)
				if e != nil || r.Exit == 0 || !bytes.Contains(r.Stderr, []byte("unexpected filename")) {
					t.Fatalf("hostile name accepted: exit %d stderr %q %v", r.Exit, r.Stderr, e)
				}
				for _, dir := range []string{local, parent} {
					entries, e := os.ReadDir(dir)
					want := 0
					if dir == parent {
						want = 1
					}
					if e != nil || len(entries) != want {
						t.Fatal("hostile name wrote a local file", dir, len(entries))
					}
				}
				if _, e := os.Lstat("/tmp/syt-fr019-absolute-escape"); !os.IsNotExist(e) {
					t.Fatal("hostile absolute name written")
				}
			})
		}
	})
}
