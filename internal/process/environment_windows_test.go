package process

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

func ps7ModuleEncoded(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[2*i:], v)
	}
	return base64.StdEncoding.EncodeToString(b)
}
func ps7ModuleQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// TestPS7InheritedModuleBoundary is a causal process-local diagnostic, separate
// from the public-host proof. Its comparison changes one child-copy key only.
func TestPS7InheritedModuleBoundary(t *testing.T) {
	if os.Getenv("SYT_PS7_PROCESS_CHILD") == "1" {
		dir := filepath.Join(t.TempDir(), "synthetic-private")
		if controller.PrivateDirectory(dir) != nil {
			t.Fatal("private module fixture")
		}
		path := filepath.Join(dir, "synthetic")
		if controller.WritePrivate(path, []byte("synthetic module content")) != nil {
			t.Fatal("private module input")
		}
		command := "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';try{$null=Get-Acl -LiteralPath " + ps7ModuleQuote(path) + ";$null=Get-FileHash -LiteralPath " + ps7ModuleQuote(path) + ";[Console]::Write('MODULES_OK');exit 0}catch{if($_.FullyQualifiedErrorId -like '*CouldNotAutoloadMatchingModule*'){[Console]::Error.Write('MODULE_AUTOLOAD_FAILED')}else{[Console]::Error.Write('MODULE_OTHER_FAILED')};exit 94}"
		execute := func(env []string, shell string) (Result, []byte, []byte) {
			o := testOptions(t, nil)
			o.Environment = env
			o.Shell = shell
			r, e := New(o)
			if e != nil {
				t.Fatal("module process start boundary")
			}
			h, e := r.Start(context.Background(), Request{Command: command})
			if e != nil {
				t.Fatal("module process launch")
			}
			var out, errout bytes.Buffer
			result := h.RunStreams(strings.NewReader(""), &out, &errout, func() {}, func(Result) {})
			return result, out.Bytes(), errout.Bytes()
		}
		inherited := os.Environ()
		copyOnly := []string{}
		removed := 0
		for _, v := range inherited {
			k, _, _ := strings.Cut(v, "=")
			if strings.EqualFold(k, "PSModulePath") {
				removed++
				continue
			}
			copyOnly = append(copyOnly, v)
		}
		if removed != 1 {
			t.Fatal("PS7 inherited module-path key unverified")
		}
		baseline, out, errout := execute(inherited, "")
		baselineOut, baselineErr := append([]byte(nil), out...), append([]byte(nil), errout...)
		inheritedClass := "compatible"
		if baseline.Err == nil && baseline.HasExit && baseline.Exit == 94 && len(out) == 0 && string(errout) == "MODULE_AUTOLOAD_FAILED" {
			inheritedClass = "autoload-failed"
		} else if baseline.Err != nil || !baseline.HasExit || baseline.Exit != 0 || string(out) != "MODULES_OK" || len(errout) != 0 {
			t.Fatal("unclassified module boundary failure", baseline, len(out), len(errout))
		}
		normalized, out, errout := execute(copyOnly, "")
		if !normalized.HasExit || normalized.Exit != 0 || normalized.Err != nil || string(out) != "MODULES_OK" || len(errout) != 0 {
			t.Fatal("one-key child-copy module comparison failed", normalized, len(out), len(errout))
		}
		defaults, out, errout := execute(nil, "")
		defaultClass := "compatible"
		if defaults.Err == nil && defaults.HasExit && defaults.Exit == 94 && len(out) == 0 && string(errout) == "MODULE_AUTOLOAD_FAILED" {
			defaultClass = "autoload-failed"
		} else if defaults.Err != nil || !defaults.HasExit || defaults.Exit != 0 || string(out) != "MODULES_OK" || len(errout) != 0 {
			t.Fatal("unclassified default module result", defaults, len(out), len(errout))
		}
		explicitShell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		shellResult, shellOut, shellErr := execute(nil, explicitShell)
		if shellResult.Err != nil || shellResult.HasExit != baseline.HasExit || shellResult.Exit != baseline.Exit || !bytes.Equal(shellOut, baselineOut) || !bytes.Equal(shellErr, baselineErr) {
			t.Fatal("explicit shell changed inherited module-path policy")
		}
		t.Log("P03_PS7_MODULE_BOUNDARY explicit-inherited=" + inheritedClass + " one-key-child-copy=passed default=" + defaultClass)
		if defaultClass != "compatible" {
			t.Fatal("default inherited PS5 module compatibility regression")
		}
		return
	}
	pwsh, e := exec.LookPath("pwsh.exe")
	if e != nil {
		if os.Getenv("SYT_PS7_REQUIRED") == "1" {
			t.Fatal("required PS7 unavailable")
		}
		t.Skip("PS7 process-local diagnostic inapplicable")
	}
	binary, e := os.Executable()
	if e != nil {
		t.Fatal("test executable unavailable")
	}
	script := "if($PSVersionTable.PSVersion.Major -ne 7){exit 91};$env:SYT_PS7_PROCESS_CHILD='1';& " + ps7ModuleQuote(binary) + " '-test.run=^TestPS7InheritedModuleBoundary$' '-test.v' '-test.count=1';exit $LASTEXITCODE"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", ps7ModuleEncoded(script))
	var out, errout bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errout
	stop, wait, e := controller.StartOpenSSH(cmd)
	if e != nil {
		t.Fatal("PS7 diagnostic parent start")
	}
	e = wait()
	cleanup := stop()
	if e != nil || cleanup != nil {
		t.Fatal("PS7 diagnostic parent failed or cleanup incomplete", e, cleanup)
	}
	raw := out.String()
	marker := "P03_PS7_MODULE_BOUNDARY "
	at := strings.Index(raw, marker)
	if at < 0 || strings.Count(raw, marker) != 1 {
		t.Fatal("module diagnostic proof absent")
	}
	line := strings.Split(raw[at:], "\n")[0]
	t.Log(strings.TrimSpace(line))
}

func TestWindowsLaunchEnvironmentCaseCollisions(t *testing.T) {
	parent := []string{"pSmOdUlEpAtH=first", "PSMODULEPATH=second", "PaTh=keep", "OTHER=keep"}
	got := launchEnvironment(nil, parent, "")
	if len(got) != 2 || got[0] != "PaTh=keep" || got[1] != "OTHER=keep" || len(parent) != 4 {
		t.Fatal("default child normalization or parent preservation failed")
	}
	explicit := launchEnvironment(parent, nil, "")
	merged := processEnvironment(explicit, []string{"psmodulepath=request", "PATH=request-path"})
	values := map[string]string{}
	for _, entry := range merged {
		k, v, _ := strings.Cut(entry, "=")
		values[strings.ToUpper(k)] = v
	}
	if len(values) != 3 || values["PSMODULEPATH"] != "request" || values["PATH"] != "request-path" || values["OTHER"] != "keep" {
		t.Fatal("case-insensitive request precedence lost")
	}
	shell := launchEnvironment(nil, parent, "explicit-powershell.exe")
	if len(shell) != 4 || shell[0] != parent[0] || shell[1] != parent[1] {
		t.Fatal("explicit shell module path changed")
	}
}
