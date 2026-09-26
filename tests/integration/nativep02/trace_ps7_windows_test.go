package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

// The actual PS7 parent launches this Go test executable, which in turn launches
// PS5. The inherited path comparison remains a regression, never a fallback in
// the original boundary acceptance test.
func TestNativeTracePowerShell7Parent(t *testing.T) {
	if os.Getenv("SYT_TRACE_PS7_CHILD") == "1" {
		dir, e := privateTemp()
		if e != nil {
			t.Fatal("private fixture unavailable")
		}
		remove := ownedRemoval(dir)
		defer func() {
			if remove() != nil {
				t.Error("private fixture cleanup failed")
			}
		}()
		name := "p03-step-port.json"
		if controller.WritePrivate(filepath.Join(dir, name), []byte(`{"stage":"return"}`)) != nil {
			t.Fatal("private trace fixture write failed")
		}
		script, e := os.ReadFile("remote.ps1")
		if e != nil {
			t.Fatal("bound script unavailable")
		}
		identity, e := stageIdentityCode(string(script), "TraceBoundaryIdentity")
		if e != nil {
			t.Fatal("bound identity unavailable")
		}
		quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
		body := traceBoundaryScript(identity, quote(dir), quote(name))
		wrapper, e := framedPowerShell([]byte(body))
		if e != nil {
			t.Fatal("framing failed")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		old, oldErr := capture(ctx, "", environment(), strings.NewReader(body), "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", wrapper)
		cancel()
		inherited := "compatible"
		if oldErr != nil || !validTraceBoundaryProof(old) {
			if !strings.Contains(string(old), "stage=savedACL status=failed") || !strings.Contains(string(old), "reason=autoload") {
				t.Fatalf("unexpected inherited child failure: %s", traceBoundaryDiagnostic(old, oldErr))
			}
			inherited = "autoload-failed"
		}
		ctx, cancel = context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		fixed, fixedErr := capture(ctx, "", tracePowerShellEnvironment(environment()), strings.NewReader(body), "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", wrapper)
		if fixedErr != nil || !validTraceBoundaryProof(fixed) {
			t.Fatalf("normalized child rejected complete boundary proof: %s", traceBoundaryDiagnostic(fixed, fixedErr))
		}
		t.Log("P04_PS7_PARENT inherited=" + inherited + " normalized=passed")
		return
	}
	pwsh, e := exec.LookPath("pwsh.exe")
	if e != nil {
		t.Log("P04_PS7_PARENT inapplicable=pwsh-unavailable")
		return
	}
	binary, e := os.Executable()
	if e != nil {
		t.Fatal("source-bound test executable unavailable")
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	script := "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$env:SYT_TRACE_PS7_CHILD='1'; & " + quote(binary) + " '-test.run=^TestNativeTracePowerShell7Parent$' '-test.v' '-test.count=1';exit $LASTEXITCODE"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	raw, e := capture(ctx, "", environment(), nil, pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedPowerShell(script))
	re := regexp.MustCompile(`P04_PS7_PARENT inherited=(autoload-failed|compatible) normalized=passed`)
	proof := re.FindAllString(string(raw), 2)
	if e != nil || len(proof) != 1 {
		t.Fatal("actual PowerShell7-Go-PowerShell5 comparison failed")
	}
	t.Log(proof[0])
}
