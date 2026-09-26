package main

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeOwnedTraceReadBoundaries(t *testing.T) {
	dir, e := privateTemp()
	if e != nil {
		t.Fatal(e)
	}
	remove := ownedRemoval(dir)
	defer func() {
		if e := remove(); e != nil {
			t.Error(e)
		}
	}()
	name := "p03-step-port.json"
	if e = controller.WritePrivate(filepath.Join(dir, name), []byte(`{"stage":"return"}`)); e != nil {
		t.Fatal(e)
	}
	script, e := os.ReadFile("remote.ps1")
	if e != nil {
		t.Fatal(e)
	}
	identity, e := stageIdentityCode(string(script), "TraceBoundaryIdentity")
	if e != nil {
		t.Fatal(e)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	body := traceBoundaryScript(identity, quote(dir), quote(name))
	wrapper, e := framedPowerShell([]byte(body))
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	raw, e := capture(ctx, "", tracePowerShellEnvironment(environment()), strings.NewReader(body), "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", wrapper)
	if e != nil || !validTraceBoundaryProof(raw) {

		t.Fatalf("actual handle identity/ACL trace boundaries failed: %s", traceBoundaryDiagnostic(raw, e))
	}
	t.Log("P04_TRACE_PROOF " + strings.TrimSpace(string(raw)))
	t.Log("P04_TRACE positiveRead/wrongDir/savedACL/freshACL/foreignSID/foreignRule/addRule/setACL/effectiveACE/protectedReject/restoreACL/restoreVerify/restoredRead/PShelperEmission passed")
}

// Faults are injected only into the test fixture. Restoration faults occur
// after the actual saved DACL has been reapplied, so the harness never leaves
// the deliberate Everyone read rule on disk to manufacture failure evidence.
func TestNativeTraceBoundaryDiagnosticFailures(t *testing.T) {
	for _, fault := range []struct{ primary, restore string }{{"savedACL", ""}, {"freshACL", ""}, {"addRule", ""}, {"setACL", ""}, {"protectedReject", ""}, {"protectedReject", "restoreVerify"}, {"", "restoreVerify"}} {
		label := fault.primary + "_" + fault.restore
		t.Run(label, func(t *testing.T) {
			dir, e := privateTemp()
			if e != nil {
				t.Fatal("private fixture unavailable")
			}
			remove := ownedRemoval(dir)
			defer func() {
				if remove() != nil {
					t.Error("private cleanup failed")
				}
			}()
			name := "p03-step-port.json"
			path := filepath.Join(dir, name)
			content := []byte(`{"stage":"return"}`)
			if controller.WritePrivate(path, content) != nil {
				t.Fatal("private trace write failed")
			}
			script, e := os.ReadFile("remote.ps1")
			if e != nil {
				t.Fatal("bound script unavailable")
			}
			identity, e := stageIdentityCode(string(script), "TraceBoundaryIdentity")
			if e != nil {
				t.Fatal("bound identity missing")
			}
			quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
			body := traceBoundaryScript(identity, quote(dir), quote(name))
			for _, stage := range []string{fault.primary, fault.restore} {
				if stage != "" {
					needle := "$traceStage='" + stage + "';"
					if strings.Count(body, needle) != 1 {
						t.Fatal("fault stage is not unique")
					}
					body = strings.Replace(body, needle, needle+"throw 'synthetic private failure';", 1)
				}
			}
			wrapper, e := framedPowerShell([]byte(body))
			if e != nil {
				t.Fatal("fixture framing failed")
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			raw, e := capture(ctx, "", tracePowerShellEnvironment(environment()), strings.NewReader(body), "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", wrapper)
			if e == nil || validTraceBoundaryProof(raw) {
				t.Fatal("injected boundary failure accepted")
			}
			records := traceBoundaryPattern.FindAllString(string(raw), -1)
			want := 0
			for _, stage := range []string{fault.primary, fault.restore} {
				if stage != "" {
					want++
					if !strings.Contains(traceBoundaryDiagnostic(raw, e), "stage="+stage+" status=failed") {
						t.Fatal("primary/restoration diagnostic missing")
					}
				}
			}
			if len(records) != want {
				t.Fatal("missing/extra diagnostic records")
			}
			if strings.Contains(string(raw), "synthetic private failure") {
				t.Fatal("free exception text leaked")
			}
			restored, e := controller.ReadPrivate(path, 64)
			if e != nil || string(restored) != string(content) {
				t.Fatal("actual saved ACL/content not restored")
			}
		})
	}
}
