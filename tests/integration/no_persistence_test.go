package integration

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fr039Home returns per-user location variables that all resolve inside home.
func fr039Home(home string) []string {
	env := []string{"HOME=" + home, "USERPROFILE=" + home, "APPDATA=" + filepath.Join(home, "AppData", "Roaming"), "LOCALAPPDATA=" + filepath.Join(home, "AppData", "Local"), "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"), "XDG_CACHE_HOME=" + filepath.Join(home, ".cache"), "XDG_DATA_HOME=" + filepath.Join(home, ".local", "share"), "XDG_STATE_HOME=" + filepath.Join(home, ".local", "state")}
	if runtime.GOOS != "windows" {
		env = append(env, "SHELL=/bin/sh")
	}
	return env
}

// fr039Seed pre-populates the per-user persistence locations a remote-access
// tool could plausibly touch, so both creation and modification are visible.
func fr039Seed(t *testing.T, home string) {
	t.Helper()
	for path, content := range map[string]string{
		filepath.Join(".ssh", "authorized_keys"): "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPreexistingSyntheticKeyOnly synthetic-preexisting\n",
		filepath.Join(".ssh", "config"):          "# synthetic preexisting\n",
		".profile":                               "# synthetic preexisting\n",
	} {
		full := filepath.Join(home, path)
		if e := os.MkdirAll(filepath.Dir(full), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(full, []byte(content), 0600); e != nil {
			t.Fatal(e)
		}
	}
	// Real Windows profiles always have these; Windows PowerShell, which runs
	// the controller's command, creates them at startup when they are missing.
	for _, dir := range []string{"AppData/Local/Microsoft/Windows", "AppData/Roaming"} {
		if e := os.MkdirAll(filepath.Join(home, filepath.FromSlash(dir)), 0700); e != nil {
			t.Fatal(e)
		}
	}
}

// fr039Snapshot records every entry's type and permissions, plus size, mtime
// and digest for files. Directory mtimes change for benign reasons (a shell
// creating and removing its own temporary files), so only their presence counts.
func fr039Snapshot(t *testing.T, home string) map[string]string {
	t.Helper()
	out := map[string]string{}
	e := filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(home, path)
		// Windows PowerShell, the shell running the controller's command, keeps
		// its own startup cache here; that is the user's shell, not the product.
		if filepath.ToSlash(rel) == "AppData/Local/Microsoft/Windows/PowerShell" {
			return filepath.SkipDir
		}
		value := info.Mode().String()
		if !info.IsDir() {
			value += fmt.Sprintf(" %d %d", info.Size(), info.ModTime().UnixNano())
		}
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			value += " " + hex.EncodeToString(sum[:])
		}
		out[filepath.ToSlash(rel)] = value
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return out
}

func fr039Compare(t *testing.T, role string, before, after map[string]string) {
	t.Helper()
	var changed []string
	for k, v := range after {
		if before[k] != v {
			changed = append(changed, fmt.Sprintf("%s: %q -> %q", k, before[k], v))
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			changed = append(changed, k+" (removed)")
		}
	}
	sort.Strings(changed)
	if len(changed) != 0 {
		t.Fatalf("%s changed per-user locations: %v", role, changed)
	}
}

// fr039Listening reports TCP listening sockets owned by one process. It errors
// rather than reporting none when the platform probe is unavailable.
func fr039Listening(pid int) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		out, e := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-iTCP", "-sTCP:LISTEN", "-Fn").Output()
		if exit, ok := e.(*exec.ExitError); ok && exit.ExitCode() == 1 && len(out) == 0 {
			return nil, nil // lsof exits 1 when no socket matches
		}
		if e != nil {
			return nil, e
		}
		var found []string
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "n") {
				found = append(found, line[1:])
			}
		}
		return found, nil
	case "linux":
		inodes := map[string]bool{}
		fds, e := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/fd")
		if e != nil {
			return nil, e
		}
		for _, fd := range fds {
			link, e := os.Readlink("/proc/" + strconv.Itoa(pid) + "/fd/" + fd.Name())
			if e == nil && strings.HasPrefix(link, "socket:[") {
				inodes[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
			}
		}
		var found []string
		for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
			f, e := os.Open(table)
			if e != nil {
				return nil, e
			}
			s := bufio.NewScanner(f)
			for s.Scan() {
				fields := strings.Fields(s.Text())
				if len(fields) > 9 && fields[3] == "0A" && inodes[fields[9]] {
					found = append(found, fields[1])
				}
			}
			f.Close()
		}
		return found, nil
	case "windows":
		script := "$ErrorActionPreference='Stop';@(Get-NetTCPConnection -State Listen | Where-Object { $_.OwningProcess -eq " + strconv.Itoa(pid) + " }) | ForEach-Object { [Console]::WriteLine(\"$($_.LocalAddress):$($_.LocalPort)\") }"
		out, e := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script).Output()
		if e != nil {
			return nil, e
		}
		return strings.Fields(string(out)), nil
	}
	return nil, fmt.Errorf("no listening-socket probe for %s", runtime.GOOS)
}

func fr039NoListener(t *testing.T, role string, pid int) {
	t.Helper()
	found, e := fr039Listening(pid)
	if e != nil {
		t.Fatal("listening probe failed", role, e)
	}
	if len(found) != 0 {
		t.Fatalf("%s listens for inbound TCP: %v", role, found)
	}
}

// TestFR039NoPersistenceOrInboundListener runs the compiled public host with a
// temporary per-user home through registration, an active helper exec, and a
// helper download. (Helpers use standard OpenSSH, so no product process runs
// on the helper side.) It proves only what it observes: the host creates or
// modifies nothing under its temporary HOME/USERPROFILE (including
// ~/.ssh/authorized_keys, LaunchAgents, systemd user units, XDG autostart and
// the Windows Startup folder), and owns no listening TCP socket. It
// does not inspect system-wide services, accounts, firewall rules or Windows
// registry Run keys, and a process that ignored HOME would escape it.
func TestFR039NoPersistenceOrInboundListener(t *testing.T) {
	// Positive control: the probe must see a listener this process owns.
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	found, e := fr039Listening(os.Getpid())
	l.Close()
	if e != nil || len(found) == 0 {
		t.Fatal("listening probe control failed", found, e)
	}

	f := newFixture(t)
	bin := compiledBinary(t, "syt")
	hostHome := t.TempDir()
	fr039Seed(t, hostHome)
	hostBefore := fr039Snapshot(t, hostHome)
	host, endpoint := f.startCompiledHost(t, bin, fr039Home(hostHome))
	fr039NoListener(t, "registered host", host.cmd.Process.Pid)

	// Hold one helper exec open so the host is inspected while a session is
	// active, then release it and require the exact output. The helper side is
	// standard OpenSSH (here the test helper client); no product process runs
	// on the helper's machine any more, so only the host is inspected.
	c := f.endpointRoute(endpoint).dial(t)
	work := t.TempDir()
	ready, release := filepath.Join(work, "ready"), filepath.Join(work, "release")
	command := ": > '" + ready + "'; while [ ! -e '" + release + "' ]; do sleep 0.05; done; printf fr039"
	if runtime.GOOS == "windows" {
		command = "New-Item -ItemType File -Path '" + ready + "' | Out-Null; while (-not (Test-Path -LiteralPath '" + release + "')) { Start-Sleep -Milliseconds 50 }; [Console]::Write('fr039')"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	x, e := c.Start(command, strings.NewReader(""))
	if e != nil {
		t.Fatal(e)
	}
	awaitPublic(t, func() bool { _, e := os.Stat(ready); return e == nil })
	fr039NoListener(t, "host with active session", host.cmd.Process.Pid)
	if e = os.WriteFile(release, nil, 0600); e != nil {
		t.Fatal(e)
	}
	if r, e := x.Wait(ctx); e != nil || !r.HasExit || r.Exit != 0 || string(r.Stdout) != "fr039" || len(r.Stderr) != 0 {
		t.Fatalf("helper exec: %+v %v", r, e)
	}

	source := filepath.Join(f.dir, "fr039-source")
	if e = os.WriteFile(source, []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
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
	if e != nil || string(got) != "synthetic" {
		t.Fatal("helper download", e)
	}
	c.Close()
	host.join(t)

	fr039Compare(t, "host", hostBefore, fr039Snapshot(t, hostHome))
	for _, home := range []string{hostHome} {
		for _, p := range []string{"Library/LaunchAgents", ".config/systemd", ".config/autostart", "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup", ".cache/share-your-terminal", "Library/Caches/share-your-terminal", "AppData/Local/share-your-terminal"} {
			if _, e := os.Lstat(filepath.Join(home, filepath.FromSlash(p))); !os.IsNotExist(e) {
				t.Fatal("persistence location created", p)
			}
		}
	}
}
