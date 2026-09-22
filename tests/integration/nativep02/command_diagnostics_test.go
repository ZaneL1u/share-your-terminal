package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

func TestNativeBuildCommandFailureEvidence(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
		class string
	}{
		{"native-start", syscall.Errno(12345), "native"},
		{"cancelled-start", errors.Join(context.Canceled, &os.PathError{Op: "synthetic-secret-op", Path: "synthetic-secret-path", Err: syscall.Errno(12345)}), "cancelled"},
		{"deadline-start", context.DeadlineExceeded, "deadline"},
		{"isolation-start", controller.ErrPrivate, "isolation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			raw, err := captureWithStarter(context.Background(), t.TempDir(), os.Environ(), nil, func(cmd *exec.Cmd) (func() error, func() error, error) { calls++; return nil, nil, tc.cause }, "go", "build", "synthetic-secret-argv")
			if calls != 1 || err == nil {
				t.Fatal("injected build failure lost or retried")
			}
			r := nativeResult{}
			recordNativeCommandFailure(&r, raw, err)
			if len(r.Limits) != 2 || !strings.Contains(r.Limits[1], "stage=owned-start") || !strings.Contains(r.Limits[1], "class="+tc.class) {
				t.Fatal("build report discarded typed start observation")
			}
			if tc.name == "native-start" || tc.name == "cancelled-start" {
				if !strings.Contains(r.Limits[1], "native_code=12345") {
					t.Fatal("build report lost native code")
				}
			}
			wrapped := nativeCommandError("native binary build failed", []byte("synthetic-secret-output"), err)
			if tc.class == "cancelled" && !errors.Is(wrapped, context.Canceled) {
				t.Fatal("build wrapper lost safe cancellation")
			}
			var path *os.PathError
			if errors.As(wrapped, &path) {
				t.Fatal("build wrapper retained private OS name")
			}
			if strings.Contains(strings.Join(r.Limits, " ")+wrapped.Error(), "synthetic-secret") {
				t.Fatal("build diagnostic disclosed transient input")
			}
		})
	}
	t.Run("executed-child-exit", func(t *testing.T) {
		raw, err := capture(context.Background(), t.TempDir(), append(os.Environ(), "SYT_NATIVE_START_CHILD=1"), nil, os.Args[0], "-test.run=^TestNativeCommandStartChild$")
		r := nativeResult{}
		recordNativeCommandFailure(&r, raw, err)
		if len(raw) != 0 || len(r.Limits) != 2 || r.Limits[1] != "native command failure: child exit code 23" {
			t.Fatal("executed build child mislabeled as start failure")
		}
		wrapped := nativeCommandError("native binary build failed", raw, err)
		var exit *exec.ExitError
		if !errors.As(wrapped, &exit) || exit.ExitCode() != 23 || len(exit.Stderr) != 0 {
			t.Fatal("safe child exit status lost")
		}
	})
}
func TestNativeCompilerFailureCategories(t *testing.T) {
	for _, tc := range []struct{ raw, class string }{
		{"cannot allocate memory", "memory-resource"},
		{"failed to create new OS thread", "process-resource"},
		{"no space left on device", "storage-resource"},
		{"Access is denied", "file-access"},
		{"internal compiler error", "compiler-internal"},
		{"link: running compiler failed", "link"},
		{"compile: failed", "compile"},
	} {
		raw := []byte(tc.raw + " synthetic-secret-source/path/content")
		if got := safeFailure(raw); got != "native compiler diagnostic: "+tc.class {
			t.Fatal("compiler category lost or leaked matched text")
		}
		r := nativeResult{}
		err := nativeCommandError("native binary build failed", raw, context.Canceled)
		recordNativeCommandFailure(&r, nil, err)
		if len(r.Limits) != 2 || r.Limits[0] != "native compiler diagnostic: "+tc.class || strings.Contains(strings.Join(r.Limits, " "), "synthetic-secret") {
			t.Fatal("early build diagnostic lost at envelope publication")
		}
	}
	if got := safeFailure([]byte(strings.Repeat("x", outputLimit) + "cannot allocate memory synthetic-secret")); got != "native command failed; raw output intentionally excluded" {
		t.Fatal("compiler scan exceeded output bound")
	}
}

func TestNativeProofRejectionCommandObservations(t *testing.T) {
	const noError = "native command observation: no execution error; output validation rejected"
	const unknown = "native command observation: validation/unclassified; raw error excluded"
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"nil-success-invalid-proof", nil, noError},
		{"generic-evidence", errEvidence, unknown},
		{"parse-proof", errors.New("synthetic-secret-path/content/credential/argv/route"), unknown},
		{"untyped-launch-text", errors.New("native command start failed"), unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := safeCommandFailure(tc.err); got != tc.want {
				t.Fatalf("unexpected bounded classification: %s", got)
			}
			wrapped := nativeCommandError("proof rejected", []byte("synthetic-secret-output"), tc.err)
			for _, err := range []error{tc.err, wrapped} {
				r := nativeResult{}
				recordNativeCommandFailure(&r, []byte("synthetic-secret-output"), err)
				if len(r.Limits) != 2 || r.Limits[1] != tc.want || strings.Contains(strings.Join(r.Limits, " "), "synthetic-secret") {
					t.Fatal("invalid proof fabricated execution failure or disclosed raw input")
				}
			}
			var path *os.PathError
			var lookup *exec.Error
			if errors.As(wrapped, &path) || errors.As(wrapped, &lookup) || strings.Contains(wrapped.Error(), "synthetic-secret") {
				t.Fatal("raw wrapper retained")
			}
		})
	}
}

func TestNativeCommandDiagnosticAllJoinedPrimitives(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Dir = t.TempDir()
	raw := errors.Join(context.Canceled, controller.ErrPrivate, &os.PathError{Op: "synthetic-secret-op", Path: "synthetic-secret-path", Err: syscall.Errno(12345)})
	typed := diagnoseCommandStart(cmd, raw, observeStartFiles(cmd))
	for _, err := range []error{typed, nativeCommandError("proof rejected", []byte("synthetic-secret-output"), typed), nativeCommandError("proof rejected", nil, raw)} {
		for _, cause := range []error{context.Canceled, controller.ErrPrivate, syscall.Errno(12345)} {
			if !errors.Is(err, cause) {
				t.Fatal("joined primitive lost")
			}
		}
		var path *os.PathError
		var lookup *exec.Error
		if errors.As(err, &path) || errors.As(err, &lookup) || strings.Contains(err.Error(), "synthetic-secret") {
			t.Fatal("private wrapper retained")
		}
	}
	if !strings.Contains(safeCommandFailure(typed), "stage=owned-start") || !strings.Contains(safeCommandFailure(typed), "native_code=12345") {
		t.Fatal("typed launch observation lost")
	}
}

func TestNativeSSHPatternDiagnosticClosed(t *testing.T) {
	for input, want := range map[string]string{"synthetic-secret Permission denied (publickey).": "authentication", "synthetic-secret Connection closed by synthetic-host": "connection-closed", "synthetic-secret Could not resolve hostname synthetic-host": "name-resolution"} {
		got := safeFailure([]byte(input))
		if got != "native SSH pattern observation: "+want || strings.Contains(got, "synthetic") {
			t.Fatal("SSH diagnostic lost or leaked input")
		}
	}
	if got := safeFailure([]byte("synthetic-secret unknown SSH exception")); strings.Contains(got, "synthetic") {
		t.Fatal("unclassified SSH output leaked")
	}
}

func TestNativePreflightDiagnosticsClosed(t *testing.T) {
	good := nativePreflightFailure("profile", errEvidence)
	if good != "NATIVE_PREFLIGHT stage=profile class=evidence code_available=false code=0" {
		t.Fatal("fixed preflight observation")
	}
	for _, raw := range []string{good, good + "\nnative staging failed\n"} {
		if safeFailure([]byte(raw)) != "native preflight diagnostic: "+good {
			t.Fatal("closed record unavailable")
		}
	}
	for _, bad := range []string{good + " secret=synthetic-secret", good + "\nsynthetic-secret", good + "\n" + good, "synthetic-secret " + good, strings.Replace(good, "stage=profile", "stage=unknown", 1), strings.Replace(good, "code=0", "code=4294967296", 1), strings.Replace(good, "code_available=false", "code_available=true", 1), strings.Replace(good, "code=0", "code=-1", 1), strings.Replace(good, "class=evidence", "class=synthetic-secret", 1), good + " ", strings.Repeat("x", outputLimit) + good} {
		if got := safeFailure([]byte(bad)); got != "native command failed; raw output intentionally excluded" {
			t.Fatal("malformed/duplicate/secret preflight forwarded")
		}
	}
	injected := &os.PathError{Op: "synthetic-secret-op", Path: "synthetic-secret-path", Err: syscall.Errno(12345)}
	if got := nativePreflightFailure("go-version", injected); got != "NATIVE_PREFLIGHT stage=go-version class=os-code code_available=true code=12345" {
		t.Fatal("returned native code unavailable")
	}
	if nativePreflightFailure("synthetic-secret", injected) != "" || nativePreflightFailure("source", nil) != "" {
		t.Fatal("unavailable preflight fabricated")
	}
}
func TestNativeMissingResultRetainsOriginalFailure(t *testing.T) {
	if os.Getenv("SYT_NATIVE_RESULT_CHILD") == "1" {
		os.Exit(1)
	}

	t.Run("successful-fetch-keeps-original", func(t *testing.T) {
		trace := remoteTrace{"syt-p02-" + strings.Repeat("a", 24), strings.Repeat("b", 24), "run", strings.Repeat("c", 64), strings.Repeat("d", 64)}
		legacy := fmt.Sprintf(`{"schema_version":1,"run_id":%q,"action":"run","stage":"after-check","source_manifest_sha256":%q,"script_sha256":%q}`, trace.RunID, trace.Source, trace.Script)
		known, err := decodeRemoteStage([]byte(legacy), trace)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name     string
			report   *nativeResult
			original error
			stage    bool
			class    string
		}{
			{"report-true-known-stage-deadline", &nativeResult{Passed: true}, errors.Join(known, &os.PathError{Op: "synthetic-secret-op", Path: "synthetic-secret-path", Err: errors.Join(context.DeadlineExceeded, syscall.Errno(12345))}), true, "deadline"},
			{"report-false-known-stage-cancel", &nativeResult{Passed: false}, errors.Join(known, context.Canceled), true, "cancelled"},
			{"report-true-missing-stage", &nativeResult{Passed: true}, &exec.Error{Name: "synthetic-secret-tool", Err: syscall.Errno(23456)}, false, "validation/unclassified"},
			{"missing-report-observation", nil, context.DeadlineExceeded, false, "deadline"},
			{"report-true-no-command-error", &nativeResult{Passed: true}, nil, false, "no execution error"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				available, passed := tc.report != nil, false
				if available {
					passed = tc.report.Passed
				}
				want := fmt.Sprintf("native dispatcher report observation: passed_available=%t passed=%t", available, passed)
				failure := remoteExecutionFailure([]byte("synthetic-secret-output/path"), tc.original, tc.report)
				if !strings.Contains(failure.Error(), want) || !strings.Contains(safeCommandFailure(failure), tc.class) {
					t.Fatal("original report or command classification lost after successful fetch")
				}
				if available {
					if tc.report.Passed != passed || len(tc.report.Limits) != 1 || tc.report.Limits[0] != want {
						t.Fatal("original dispatcher observation overwritten before publication")
					}
					// This is the existing remote.go deferred overall publication;
					// the safe original observation must survive its false result.
					tc.report.Passed = false
					if tc.report.Limits[0] != want {
						t.Fatal("overall rejection erased dispatcher observation")
					}
				}
				for _, primitive := range []error{context.Canceled, context.DeadlineExceeded, syscall.Errno(12345), syscall.Errno(23456)} {
					if errors.Is(tc.original, primitive) && !errors.Is(failure, primitive) {
						t.Fatal("successful fetch replaced original safe primitive")
					}
				}
				var observed remoteStageRecord
				if errors.As(failure, &observed) != tc.stage || tc.stage && observed != known {
					t.Fatal("typed stage lost or fabricated after successful fetch")
				}
				var path *os.PathError
				var lookup *exec.Error
				if errors.As(failure, &path) || errors.As(failure, &lookup) || strings.Contains(fmt.Sprintf("%v %+v %s", failure, failure, safeCommandFailure(failure)), "synthetic-secret") {
					t.Fatal("successful-fetch error retained raw output or OS wrapper")
				}
			})
		}
		_, original := capture(context.Background(), t.TempDir(), append(os.Environ(), "SYT_NATIVE_START_CHILD=1"), nil, os.Args[0], "-test.run=^TestNativeCommandStartChild$")
		report := nativeResult{Passed: true}
		failure := remoteExecutionFailure([]byte("synthetic-secret-output"), errors.Join(original, known), &report)
		var exit *exec.ExitError
		if !errors.As(failure, &exit) || exit.ExitCode() != 23 || len(exit.Stderr) != 0 || !strings.Contains(safeCommandFailure(failure), "child exit code 23") {
			t.Fatal("successful fetch erased actual original child exit")
		}
	})

	t.Run("stage-forwarding-gap", func(t *testing.T) {
		trace := remoteTrace{"syt-p02-" + strings.Repeat("a", 24), strings.Repeat("b", 24), "run", strings.Repeat("c", 64), strings.Repeat("d", 64)}
		raw := fmt.Sprintf(`{"schema_version":1,"run_id":%q,"action":"run","stage":"after-check","source_manifest_sha256":%q,"script_sha256":%q}`, trace.RunID, trace.Source, trace.Script)
		r, err := decodeRemoteStage([]byte(raw), trace)
		if err != nil {
			t.Fatal("legacy observation rejected")
		}
		observation, ok := any(r).(error)
		if !ok {
			t.Fatal("strict stage observation not typed for error forwarding")
		}
		runErr := errors.Join(syscall.Errno(12345), observation)
		joined := remoteResultRetrievalFailure([]byte("synthetic-secret-output/path"), runErr, context.DeadlineExceeded)
		if !strings.Contains(joined.Error(), "action=run stage=after-check report=unknown runner_exit_available=false runner_exit=0") || !errors.Is(joined, syscall.Errno(12345)) || !errors.Is(joined, context.DeadlineExceeded) {
			t.Fatal("strict stage or original failure lost on retrieval failure")
		}
		if strings.Contains(joined.Error(), "synthetic-secret") {
			t.Fatal("raw diagnostic disclosed")
		}
	})

	original := nativePreflightFailure("dispatcher-read", syscall.Errno(12345))
	err := remoteResultRetrievalFailure([]byte(original+"\nnative staging failed\n"), syscall.Errno(12345), context.DeadlineExceeded)
	if !errors.Is(err, syscall.Errno(12345)) || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), original) || !strings.Contains(err.Error(), "native Windows result retrieval failed") {
		t.Fatal("original error replaced by retrieval failure")
	}
	var private *os.PathError
	raw := &os.PathError{Op: "synthetic-secret", Path: "synthetic-secret", Err: syscall.Errno(12345)}
	err = remoteResultRetrievalFailure([]byte("synthetic-secret-output"), raw, raw)
	if strings.Contains(err.Error(), "synthetic-secret") || errors.As(err, &private) {
		t.Fatal("raw output or wrapper retained")
	}
	t.Run("stage-and-original-classification", func(t *testing.T) {
		bound := remoteTrace{"syt-p02-" + strings.Repeat("a", 24), strings.Repeat("b", 24), "run", strings.Repeat("c", 64), strings.Repeat("d", 64)}
		r := remoteStageRecord{Version: 1, RunID: bound.RunID, Action: "run", Stage: "run-report-observed", Source: bound.Source, Script: bound.Script, ReportAvailability: "present", RunnerExitAvailable: true, RunnerExit: 23}
		encoded, _ := json.Marshal(r)
		observed, e := decodeRemoteStage(encoded, bound)
		if e != nil {
			t.Fatal(e)
		}
		for _, tc := range []struct {
			name  string
			cause error
			class string
		}{
			{"deadline", context.DeadlineExceeded, "deadline"}, {"cancelled", context.Canceled, "cancelled"}, {"isolation", controller.ErrPrivate, "owned process cleanup or isolation"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw := &os.PathError{Op: "synthetic-secret-op", Path: "synthetic-secret-path", Err: errors.Join(tc.cause, syscall.Errno(12345))}
				original := errors.Join(raw, observed)
				failure := remoteResultRetrievalFailure([]byte("synthetic-secret-output"), original, &exec.Error{Name: "synthetic-secret-scp", Err: syscall.Errno(23456)})
				text := fmt.Sprintf("%v %+v %s", failure, failure, safeCommandFailure(failure))
				if !strings.Contains(text, "native command failure: "+tc.class) || !strings.Contains(text, observed.Error()) || !strings.Contains(failure.Error(), "native Windows result retrieval failed") {
					t.Fatal("classification/observation or retrieval failure lost")
				}
				for _, primitive := range []error{tc.cause, syscall.Errno(12345), syscall.Errno(23456)} {
					if !errors.Is(failure, primitive) {
						t.Fatal("joined safe primitive lost")
					}
				}
				var path *os.PathError
				var lookup *exec.Error
				if strings.Contains(text, "synthetic-secret") || errors.As(failure, &path) || errors.As(failure, &lookup) {
					t.Fatal("private wrapper or output retained")
				}
			})
		}
		for _, corrupt := range []func(*remoteStageRecord){func(v *remoteStageRecord) { v.Stage = "synthetic-secret/path/raw-wrapper" }, func(v *remoteStageRecord) { v.Action = "synthetic-secret" }, func(v *remoteStageRecord) { v.ReportAvailability = "synthetic-secret" }, func(v *remoteStageRecord) { v.Source = "synthetic-secret" }, func(v *remoteStageRecord) { v.RunnerExit = 2147483648 }} {
			v := observed
			corrupt(&v)
			failure := nativeCommandError("original native Windows run failed", []byte("synthetic-secret-output"), errors.Join(v, &os.PathError{Op: "synthetic-secret", Path: "synthetic-secret", Err: context.DeadlineExceeded}))
			if !errors.Is(failure, context.DeadlineExceeded) || strings.Contains(fmt.Sprintf("%v %+v %s", failure, v, safeCommandFailure(failure)), "synthetic-secret") || strings.Contains(failure.Error(), "action=") {
				t.Fatal("invalid typed observation forwarded or original deadline lost")
			}
		}
	})
	t.Run("both-child-exits-and-unknown-report", func(t *testing.T) {
		_, runErr := capture(context.Background(), t.TempDir(), append(os.Environ(), "SYT_NATIVE_START_CHILD=1"), nil, os.Args[0], "-test.run=^TestNativeCommandStartChild$")
		_, fetchErr := capture(context.Background(), t.TempDir(), append(os.Environ(), "SYT_NATIVE_RESULT_CHILD=1"), nil, os.Args[0], "-test.run=^TestNativeMissingResultRetainsOriginalFailure$")
		failure := remoteResultRetrievalFailure([]byte("synthetic-secret-output"), runErr, fetchErr)
		var exits []int
		var visit func(error)
		visit = func(e error) {
			if e == nil {
				return
			}
			if exit, ok := e.(*exec.ExitError); ok {
				if len(exit.Stderr) != 0 {
					t.Fatal("private child stderr retained")
				}
				exits = append(exits, exit.ExitCode())
			}
			if many, ok := e.(interface{ Unwrap() []error }); ok {
				for _, child := range many.Unwrap() {
					visit(child)
				}
			} else if one, ok := e.(interface{ Unwrap() error }); ok {
				visit(one.Unwrap())
			}
		}
		visit(failure)
		if len(exits) != 2 || exits[0] != 23 || exits[1] != 1 || !strings.Contains(failure.Error(), "child exit code 23") || !strings.Contains(failure.Error(), "child exit code 1") {
			t.Fatal("original run and retrieval exit statuses not both retained")
		}
		if strings.Contains(failure.Error(), "report=absent") || strings.Contains(failure.Error(), "synthetic-secret") {
			t.Fatal("SCP exit one inferred report absence or leaked input")
		}
		var observed remoteStageRecord
		if errors.As(failure, &observed) || strings.Contains(safeCommandFailure(failure), "runner_exit_available=true") {
			t.Fatal("missing observations fabricated")
		}
	})

}
func TestNativePreflightBeforeResultPublication(t *testing.T) {
	marker, err := capture(context.Background(), t.TempDir(), append(os.Environ(), "SYT_PREFLIGHT_CHILD=1"), nil, os.Args[0], "-test.run=^TestNativePreflightChild$")
	if err == nil || !strings.Contains(safeFailure(marker), "stage=source") || !strings.Contains(safeFailure(marker), "class=evidence") {
		t.Fatal("early source failure lost before result defer")
	}
}
func TestNativePreflightChild(t *testing.T) {
	if os.Getenv("SYT_PREFLIGHT_CHILD") != "1" {
		return
	}
	if runLocalBound(context.Background(), t.TempDir(), manifest{Phase: "P03"}, "", "", "", "", "", "", false, false) == nil {
		os.Exit(2)
	}
	if os.Getenv("SYT_PREFLIGHT_STDERR") == "1" {
		fmt.Fprintln(os.Stderr, "synthetic-secret-stderr")
	}
	os.Exit(23)
}

// The protected helper mode runs this on Windows, using the exact bound PS5
// forwarding function and an actual failed Go child with stderr under Stop.
func TestNativePreflightWindowsChannel(t *testing.T) {
	if runtime.GOOS != "windows" {
		return
	}
	root, err := privateTemp()
	if err != nil {
		t.Fatal("owned probe fixture unavailable")
	}
	remove := ownedRemoval(root)
	defer func() {
		if remove() != nil {
			t.Error("owned probe cleanup failed")
		}
	}()
	content, err := os.ReadFile("remote.ps1")
	if err != nil {
		t.Fatal("bound forwarding source unavailable")
	}
	_, forward, ok := strings.Cut(string(content), "function Write-NativePreflight([string]$path){")
	if !ok {
		t.Fatal("bound forwarder missing")
	}
	forward, _, ok = strings.Cut(forward, "# End-NativePreflight")
	if !ok {
		t.Fatal("bound forwarder boundary missing")
	}
	forward = "function Write-NativePreflight([string]$path){" + forward
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("owned child unavailable")
	}
	quote := func(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }
	output := filepath.Join(root, "runner-output.txt")
	// Process redirection avoids PowerShell 5 treating native stderr as a
	// terminating pipeline error before the Go child has been joined. Drain both
	// pipes independently, then prove the child's exit and complete captures
	// before exercising the unchanged restricted forwarding function.
	stderr := filepath.Join(root, "runner-stderr.txt")
	body := "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" + forward + `
$env:SYT_PREFLIGHT_CHILD='1';$env:SYT_PREFLIGHT_STDERR='1'
$start=New-Object System.Diagnostics.ProcessStartInfo
$start.FileName=` + quote(binary) + `
$start.Arguments='-test.run=^TestNativePreflightChild$'
$start.UseShellExecute=$false
$start.RedirectStandardOutput=$true
$start.RedirectStandardError=$true
$child=New-Object System.Diagnostics.Process
$child.StartInfo=$start
$started=$false
try{
 $started=$child.Start()
 if(!$started){exit 2}
 $stdoutTask=$child.StandardOutput.ReadToEndAsync()
 $stderrTask=$child.StandardError.ReadToEndAsync()
 if(!$child.WaitForExit(60000)){throw 'owned child completion timeout'}
 if(!$stdoutTask.Wait(5000) -or !$stderrTask.Wait(5000)){throw 'owned capture completion timeout'}
 $stdoutText=$stdoutTask.GetAwaiter().GetResult()
 $stderrText=$stderrTask.GetAwaiter().GetResult()
 $childExit=$child.ExitCode
 if(!$child.HasExited -or $childExit -ne 23){exit 2}
 [System.IO.File]::WriteAllText(` + quote(output) + `,$stdoutText,(New-Object System.Text.UTF8Encoding($false)))
 [System.IO.File]::WriteAllText(` + quote(stderr) + `,$stderrText,(New-Object System.Text.UTF8Encoding($false)))
 if($stdoutText.Trim() -cne 'NATIVE_PREFLIGHT stage=source class=evidence code_available=false code=0' -or $stderrText.Trim() -cne 'synthetic-secret-stderr'){exit 2}
}finally{
 try{
  if($started -and !$child.HasExited){
   try{$child.Kill()}finally{
    if(!$child.WaitForExit(5000)){throw 'owned child cleanup timeout'}
   }
  }
 }finally{$child.Dispose()}
}
Write-NativePreflight ` + quote(output) + `
exit 23`

	wrapper, err := framedPowerShell([]byte(body))
	if err != nil {
		t.Fatal("owned probe framing failed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	raw, err := capture(ctx, "", environment(), strings.NewReader(body), "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", wrapper)
	var exit *exec.ExitError
	want := "NATIVE_PREFLIGHT stage=source class=evidence code_available=false code=0"
	if !errors.As(err, &exit) || exit.ExitCode() != 23 || strings.TrimSpace(string(raw)) != want || strings.Contains(string(raw), "synthetic-secret") {
		t.Fatal("actual PS5 closed forwarding or terminal exit failed")
	}
	t.Log("NATIVE_PREFLIGHT_CHANNEL forwarded=true child_exit=23 joined=true")
}
