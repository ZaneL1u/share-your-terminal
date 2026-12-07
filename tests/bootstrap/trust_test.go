package bootstrap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

func TestP05BootstrapTrust(t *testing.T) {
	t.Run("completed-result-and-launch-failure", testCompletedLauncherResult)
	t.Run("bounded-native-network-retry", testNetworkRetry)
	t.Run("bounded-native-archive-rejection", testArchiveBound)
	f := newFixture(t)
	sig := f.sign(t, f.raw)
	t.Run("valid-signature-and-separate-artifacts", func(t *testing.T) {
		m, e := release.VerifyManifest(f.raw, sig, f.policy, f.want)
		if e != nil || m != f.manifest {
			t.Fatal(e)
		}
		if e = f.native(t, f.raw, sig, []byte("archive"), []byte("binary")); e != nil {
			t.Fatal("native verification", e)
		}
	})
	t.Run("bad-script-never-executes", func(t *testing.T) {
		sentinel := filepath.Join(f.dir, "executed")
		script := filepath.Join(f.dir, "malicious.sh")
		bad := []byte("printf bad > '" + sentinel + "'\n")
		ext := "sh"
		args := []string{filepath.Join(bootstrapSource(t), "scripts", "bootstrap", "launch.sh"), script, strings.Repeat("0", 64)}
		program := "/bin/sh"
		if runtime.GOOS == "windows" {
			ext = "ps1"
			script = filepath.Join(f.dir, "malicious.ps1")
			bad = []byte("[IO.File]::WriteAllText('" + strings.ReplaceAll(sentinel, "'", "''") + "','bad');exit 0")
			program = "powershell.exe"
			args = []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-File", filepath.Join(bootstrapSource(t), "scripts", "bootstrap", "launch."+ext), "-Script", script, "-Digest", strings.Repeat("0", 64)}
		}
		write(t, script, bad)
		if e := exec.Command(program, args...).Run(); e == nil {
			t.Fatal("malicious script accepted")
		}
		if _, e := os.Stat(sentinel); !os.IsNotExist(e) {
			t.Fatal("malicious script executed")
		}
		// Matching pin also exercises the successful native hash-before-interpret path.
		h := sha256.Sum256(bad)
		args[len(args)-1] = hex.EncodeToString(h[:])
		if out, e := exec.Command(program, args...).CombinedOutput(); e != nil {
			t.Fatal("valid script pin rejected", e, bounded(out))
		}
		if _, e := os.Stat(sentinel); e != nil {
			t.Fatal("verified fixture did not execute")
		}
	})
	if runtime.GOOS != "windows" {
		t.Run("generated-POSIX-launcher-pin", func(t *testing.T) {
			sentinel := filepath.Join(f.dir, "generated-executed")
			payload := []byte("printf fixture > '" + sentinel + "'\n")
			fetched := filepath.Join(f.dir, "fetched")
			write(t, fetched, payload)
			tools := filepath.Join(f.dir, "tools")
			if e := os.Mkdir(tools, 0700); e != nil {
				t.Fatal(e)
			}
			// This local transport stub copies data; the generated launcher still uses the native hash.
			curl := "#!/bin/sh\nset -eu\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = --output ]; then shift; out=$1; fi; shift; done\ncp \"$SYT_TEST_FETCHED\" \"$out\"\nprintf 200\n"
			write(t, filepath.Join(tools, "curl"), []byte(curl))
			if e := os.Chmod(filepath.Join(tools, "curl"), 0700); e != nil {
				t.Fatal(e)
			}
			p := f.policy
			h := sha256.Sum256([]byte("exit 0\n"))
			p.ScriptSHA256 = hex.EncodeToString(h[:])
			line, e := release.TrustedLauncher([]byte("exit 0\n"), "https://release.example/bootstrap", p, runtime.GOOS)
			if e != nil {
				t.Fatal(e)
			}
			invoke := func(line string) error {
				cmd := exec.Command("/bin/sh", "-c", line)
				cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"), "SYT_TEST_FETCHED="+fetched)
				return cmd.Run()
			}
			if invoke(line) == nil {
				t.Fatal("generated launcher accepted tampered script")
			}
			if _, e = os.Stat(sentinel); !os.IsNotExist(e) {
				t.Fatal("generated launcher executed tampered script")
			}
			h = sha256.Sum256(payload)
			p.ScriptSHA256 = hex.EncodeToString(h[:])
			line, e = release.TrustedLauncher(payload, "https://release.example/bootstrap", p, runtime.GOOS)
			if e != nil || invoke(line) != nil {
				t.Fatal("generated launcher rejected valid script", e)
			}
			if _, e = os.Stat(sentinel); e != nil {
				t.Fatal("valid generated launcher did not execute")
			}
		})
	}
	t.Run("tamper-and-truncated-signature", func(t *testing.T) {
		for _, s := range [][]byte{nil, sig[:383], append(append([]byte{}, sig...), 0)} {
			if f.native(t, f.raw, s, []byte("archive"), []byte("binary")) == nil {
				t.Fatal("bad signature accepted")
			}
		}
		raw := append([]byte{}, f.raw...)
		raw[0] ^= 1
		if f.native(t, raw, sig, []byte("archive"), []byte("binary")) == nil {
			t.Fatal("tamper accepted")
		}
	})
	cases := map[string]string{"issuer": "publisher=test-other", "version": "version=1.2.2-test", "OS": "os=plan9", "arch": "arch=386", "filename": "asset=../syt", "archive-size": "size=8", "archive-hash": "sha256=" + strings.Repeat("0", 64), "binary-size": "binary_size=7", "binary-hash": "binary_sha256=" + strings.Repeat("0", 64), "overflow": "size=18446744073709551616", "uppercase-hash": "sha256=" + strings.Repeat("A", 64)}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			key := strings.Split(value, "=")[0]
			lines := strings.Split(string(f.raw), "\n")
			for i, l := range lines {
				if strings.HasPrefix(l, key+"=") {
					lines[i] = value
				}
			}
			raw := []byte(strings.Join(lines, "\n"))
			sig := f.sign(t, raw)
			if _, e := release.VerifyManifest(raw, sig, f.policy, f.want); e == nil && name != "archive-size" && name != "archive-hash" && name != "binary-size" && name != "binary-hash" {
				t.Fatal("Go accepted invalid signed manifest")
			}
			if f.native(t, raw, sig, []byte("archive"), []byte("binary")) == nil {
				t.Fatal("native accepted invalid signed manifest")
			}
		})
	}
	malformed := map[string][]byte{"BOM": append([]byte{239, 187, 191}, f.raw...), "CRLF": []byte(strings.ReplaceAll(string(f.raw), "\n", "\r\n")), "blank": append(append([]byte{}, f.raw...), '\n'), "missing-final-LF": f.raw[:len(f.raw)-1], "unknown": []byte(strings.Replace(string(f.raw), "version=", "unknown=", 1)), "duplicate": []byte(strings.Replace(string(f.raw), "version=1.2.3-test", "publisher=test-bootstrap", 1)), "reorder": []byte(strings.Replace(string(f.raw), "os="+runtime.GOOS+"\narch="+runtime.GOARCH, "arch="+runtime.GOARCH+"\nos="+runtime.GOOS, 1))}
	for name, raw := range malformed {
		t.Run(name, func(t *testing.T) {
			if f.native(t, raw, f.sign(t, raw), []byte("archive"), []byte("binary")) == nil {
				t.Fatal("native accepted malformed signed raw bytes")
			}
		})
	}
	for name, b := range map[string][]byte{"truncated": []byte("archiv"), "extended": []byte("archivex"), "changed": []byte("Archive")} {
		t.Run("artifact-"+name, func(t *testing.T) {
			if f.native(t, f.raw, sig, b, []byte("binary")) == nil {
				t.Fatal("bad archive accepted")
			}
			if f.native(t, f.raw, sig, []byte("archive"), b) == nil {
				t.Fatal("bad final binary accepted")
			}
		})
	}
}

func testCompletedLauncherResult(t *testing.T) {
	dir := t.TempDir()
	ext, program := "sh", "/bin/sh"
	if runtime.GOOS == "windows" {
		ext, program = "ps1", "powershell.exe"
	}
	path := filepath.Join(dir, "completed."+ext)
	launch := filepath.Join(bootstrapSource(t), "scripts", "bootstrap", "launch."+ext)
	for _, code := range []int{0, 3, 19} {
		payload := []byte("printf OUT; printf ERR >&2; exit " + strconv.Itoa(code) + "\n")
		if runtime.GOOS == "windows" {
			payload = []byte("param([string]$Value='OUT');[Console]::Out.Write($Value);[Console]::Error.Write('ERR');exit " + strconv.Itoa(code))
		}
		write(t, path, payload)
		hash := sha256.Sum256(payload)
		digest := hex.EncodeToString(hash[:])
		args := []string{launch, path, digest}
		if runtime.GOOS == "windows" {
			args = []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-File", launch, "-Script", path, "-Digest", digest}
		}
		var out, stderr bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		actual := 0
		if err := cmd.Run(); err != nil {
			var e *exec.ExitError
			if !errors.As(err, &e) {
				t.Fatal(err)
			}
			actual = e.ExitCode()
		}
		if actual != code || out.String() != "OUT" || stderr.String() != "ERR" {
			t.Fatalf("completed launcher result: status=%d expected=%d stdout_exact=%t stderr_exact=%t stderr=%q", actual, code, out.String() == "OUT", stderr.String() == "ERR", bounded(stderr.Bytes()))
		}
	}
	if runtime.GOOS == "windows" {
		payload := []byte("param([string]$Value);if($ProgressPreference -ne [Management.Automation.ActionPreference]::Continue){throw 'handoff preference not restored'};[Console]::Out.Write($Value);exit 0")
		write(t, path, payload)
		hash := sha256.Sum256(payload)
		digest := hex.EncodeToString(hash[:])
		quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
		for _, parameters := range []string{"-Arguments @('legacy')", "-Parameters @{Value='named'}"} {
			text := "& " + quote(launch) + " -Script " + quote(path) + " -Digest " + quote(digest) + " " + parameters
			cmd := exec.Command(program, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", text)
			var out, stderr bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &stderr
			want := "legacy"
			if strings.Contains(parameters, "Parameters") {
				want = "named"
			}
			if err := cmd.Run(); err != nil || out.String() != want || stderr.Len() != 0 {
				t.Fatal("launcher argument compatibility failed")
			}
		}
		// A valid script pin is necessary, but cannot invent a child completion.
		payload = []byte("return\n")
		write(t, path, payload)
		hash = sha256.Sum256(payload)
		if exec.Command(program, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", launch, "-Script", path, "-Digest", hex.EncodeToString(hash[:])).Run() == nil {
			t.Fatal("script without completed result accepted")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	args := []string{launch, path, strings.Repeat("0", 64)}
	if runtime.GOOS == "windows" {
		args = []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-File", launch, "-Script", path, "-Digest", strings.Repeat("0", 64)}
	}
	if exec.Command(program, args...).Run() == nil {
		t.Fatal("missing script accepted")
	}
	if runtime.GOOS == "windows" {
		quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", "''") + "'" }
		text := "$ProgressPreference='Continue';$caught=$false;try{& " + quote(launch) + " -Script " + quote(path) + " -Digest " + quote(strings.Repeat("0", 64)) + "}catch{$caught=$true};if(-not $caught -or $ProgressPreference -ne [Management.Automation.ActionPreference]::Continue){exit 78};[Console]::Out.Write('STATE-RESTORED');exit 77"
		cmd := exec.Command(program, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", text)
		var out, stderr bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		actual := 0
		if err := cmd.Run(); err != nil {
			var e *exec.ExitError
			if !errors.As(err, &e) {
				t.Fatal(err)
			}
			actual = e.ExitCode()
		}
		if actual != 77 || out.String() != "STATE-RESTORED" || stderr.Len() != 0 {
			t.Fatal("failed local launcher did not restore caller state")
		}
	}

}
