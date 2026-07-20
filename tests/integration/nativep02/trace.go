package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

type remoteTrace struct {
	RunID    string
	Identity string
	Action   string
	Source   string
	Script   string
}

type remoteStageRecord struct {
	Version             int    `json:"schema_version"`
	RunID               string `json:"run_id"`
	Action              string `json:"action"`
	Stage               string `json:"stage"`
	Source              string `json:"source_manifest_sha256"`
	Script              string `json:"script_sha256"`
	ReportAvailability  string `json:"report_availability"`
	RunnerExitAvailable bool   `json:"runner_exit_available"`
	RunnerExit          int64  `json:"runner_exit"`
}

// Error forwards only closed observations. Binding metadata remains in the
// protected sidecar; even an accidentally constructed invalid record is opaque.
func (r remoteStageRecord) Error() string {
	if !validRemoteStage(r) {
		return "native step observation unavailable"
	}
	return fmt.Sprintf("native step observation: action=%s stage=%s report=%s runner_exit_available=%t runner_exit=%d", r.Action, r.Stage, r.ReportAvailability, r.RunnerExitAvailable, r.RunnerExit)
}

func traceAction(s string) bool {
	switch s {
	case "run", "check", "port", "controller-prepare", "controller", "controller-stdio-proof":
		return true
	}
	return false
}
func traceStage(action, stage string) bool {
	switch stage {
	case "wrapper-before-read", "wrapper-after-read", "frame-validated", "body", "identity-compiled", "before-check", "after-check", "return":
		return traceAction(action)
	case "port-before-start", "port-started", "port-stopped":
		return action == "port"
	case "run-before-source-zip", "run-after-source-zip", "run-before-manifest", "run-after-manifest", "run-before-dispatcher", "run-after-dispatcher", "run-before-script", "run-after-script", "run-before-extract", "run-after-extract", "run-before-runner", "run-runner-returned", "run-report-before", "run-report-observed", "run-before-recheck", "run-after-recheck", "run-before-tool-recheck", "run-after-tool-recheck":
		return action == "run"
	}
	return false
}

func validRemoteStage(r remoteStageRecord) bool {
	if r.Version != 1 || !strings.HasPrefix(r.RunID, "syt-p02-") || !hexValue(strings.TrimPrefix(r.RunID, "syt-p02-"), 24) || !hexValue(r.Source, 64) || !hexValue(r.Script, 64) || !traceStage(r.Action, r.Stage) || r.RunnerExit < -2147483648 || r.RunnerExit > 2147483647 || !r.RunnerExitAvailable && r.RunnerExit != 0 {
		return false
	}
	switch r.ReportAvailability {
	case "unknown", "present", "absent":
	default:
		return false
	}
	switch r.Stage {
	case "run-runner-returned", "run-report-before":
		return r.ReportAvailability == "unknown"
	case "run-report-observed":
		return r.ReportAvailability != "unknown"
	case "run-before-recheck", "run-after-recheck", "run-before-tool-recheck", "run-after-tool-recheck":
		return r.ReportAvailability == "present" && r.RunnerExitAvailable && r.RunnerExit == 0
	default:
		return r.ReportAvailability == "unknown" && !r.RunnerExitAvailable
	}
}

func hexValue(s string, n int) bool { _, e := hex.DecodeString(s); return len(s) == n && e == nil }

// tracedWrapper reuses the frozen script's directory identity implementation.
// Trace records contain only fixed stages and public source/routing-of-the-test
// metadata. Parent identity/DACL are checked before any record is written.
func validRemoteTrace(trace remoteTrace) bool {
	return strings.HasPrefix(trace.RunID, "syt-p02-") && hexValue(strings.TrimPrefix(trace.RunID, "syt-p02-"), 24) && hexValue(trace.Identity, 24) && traceAction(trace.Action) && hexValue(trace.Source, 64) && hexValue(trace.Script, 64)
}
func stageIdentityCode(script, name string) (string, error) {
	start := strings.Index(script, "Add-Type -TypeDefinition @'\n")
	if start < 0 {
		return "", errEvidence
	}
	start += len("Add-Type -TypeDefinition @'\n")
	end := strings.Index(script[start:], "\n'@\n")
	if end < 0 {
		return "", errEvidence
	}
	return strings.Replace(script[start:start+end], "class NativeStageIdentity", "class "+name, 1), nil
}

func tracedWrapper(script string, trace remoteTrace) (string, error) {
	if !validRemoteTrace(trace) {
		return "", errEvidence
	}
	identity, e := stageIdentityCode(script, "NativeWrapperStageIdentity")
	if e != nil {
		return "", e
	}
	wrapper := "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';\nAdd-Type -TypeDefinition @'\n" + identity + "\n'@\n" +
		"$traceDirectory=Join-Path $HOME '" + trace.RunID + "';$traceIdentity='" + trace.Identity + "';\n" +
		`function Write-P03Stage([string]$value,[string]$report='unknown',[bool]$exitAvailable=$false,[long]$runnerExit=0){
 $common=@('wrapper-before-read','wrapper-after-read','frame-validated','body','identity-compiled','before-check','after-check','return')
 $port=@('port-before-start','port-started','port-stopped')
 $run=@('run-before-source-zip','run-after-source-zip','run-before-manifest','run-after-manifest','run-before-dispatcher','run-after-dispatcher','run-before-script','run-after-script','run-before-extract','run-after-extract','run-before-runner','run-runner-returned','run-report-before','run-report-observed','run-before-recheck','run-after-recheck','run-before-tool-recheck','run-after-tool-recheck')
 if($value -cnotin $common -and !('` + trace.Action + `' -ceq 'port' -and $value -cin $port) -and !('` + trace.Action + `' -ceq 'run' -and $value -cin $run)){throw 'trace stage invalid'}
 if($report -cnotin @('unknown','present','absent') -or $runnerExit -lt -2147483648 -or $runnerExit -gt 2147483647 -or (!$exitAvailable -and $runnerExit -ne 0)){throw 'trace observation invalid'}
 if($value -cin @('run-runner-returned','run-report-before')){if($report -cne 'unknown'){throw 'trace observation invalid'}}
 elseif($value -ceq 'run-report-observed'){if($report -ceq 'unknown'){throw 'trace observation invalid'}}
 elseif($value -cin @('run-before-recheck','run-after-recheck','run-before-tool-recheck','run-after-tool-recheck')){if($report -cne 'present' -or !$exitAvailable -or $runnerExit -ne 0){throw 'trace observation invalid'}}
 elseif($report -cne 'unknown' -or $exitAvailable){throw 'trace observation invalid'}
 if(!(Test-Path -LiteralPath $traceDirectory -PathType Container) -or ((Get-Item -LiteralPath $traceDirectory).Attributes -band [IO.FileAttributes]::ReparsePoint) -or [NativeWrapperStageIdentity]::Get($traceDirectory) -ne $traceIdentity){throw 'trace owner invalid'}
 $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
 $acl=Get-Acl -LiteralPath $traceDirectory
 if(!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value){throw 'trace owner invalid'}
 foreach($rule in $acl.Access){if($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value){throw 'trace owner invalid'}}
 $path=Join-Path $traceDirectory 'p03-step-` + trace.Action + `.json'
 $fileACL=New-Object Security.AccessControl.FileSecurity;$fileACL.SetOwner($sid);$fileACL.SetAccessRuleProtection($true,$false);$fileACL.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow')))
 if(Test-Path -LiteralPath $path){if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'trace file invalid'};$existing=Get-Acl -LiteralPath $path;if(!$existing.AreAccessRulesProtected -or $existing.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value){throw 'trace file invalid'};foreach($rule in $existing.Access){if($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value){throw 'trace file invalid'}}}
 $mode=[IO.FileMode]::CreateNew;if(Test-Path -LiteralPath $path){$mode=[IO.FileMode]::Truncate}
 $f=[IO.FileStream]::new($path,$mode,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::None,$fileACL)
 try{$record=[ordered]@{schema_version=1;run_id='` + trace.RunID + `';action='` + trace.Action + `';stage=$value;source_manifest_sha256='` + trace.Source + `';script_sha256='` + trace.Script + `';report_availability=$report;runner_exit_available=$exitAvailable;runner_exit=$runnerExit};$b=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Compress));if($b.Length -gt 2048){throw 'trace size invalid'};$f.Write($b,0,$b.Length);$f.Flush($true)}finally{$f.Dispose()}
}
Write-P03Stage 'frame-validated'

`
	return wrapper, nil
}

func decodeRemoteStage(raw []byte, trace remoteTrace) (remoteStageRecord, error) {
	var r remoteStageRecord
	if !validRemoteTrace(trace) || len(raw) > 2048 {
		return r, errEvidence
	}
	// Exact closed keys reject duplicate/case-fold/null input before struct decode.
	preflight := json.NewDecoder(bytes.NewReader(raw))
	token, e := preflight.Token()
	if e != nil || token != json.Delim('{') {
		return r, errEvidence
	}
	allowed := map[string]bool{"schema_version": true, "run_id": true, "action": true, "stage": true, "source_manifest_sha256": true, "script_sha256": true, "report_availability": true, "runner_exit_available": true, "runner_exit": true}
	seen := map[string]bool{}
	for preflight.More() {
		key, e := preflight.Token()
		name, ok := key.(string)
		if e != nil || !ok || !allowed[name] || seen[name] {
			return r, errEvidence
		}
		seen[name] = true
		var value json.RawMessage
		if preflight.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return r, errEvidence
		}
	}
	legacy := len(seen) == 6 && !seen["report_availability"] && !seen["runner_exit_available"] && !seen["runner_exit"]
	if !legacy && len(seen) != len(allowed) {
		return r, errEvidence
	}
	token, e = preflight.Token()
	if e != nil || token != json.Delim('}') {
		return r, errEvidence
	}
	var extra any
	if preflight.Decode(&extra) != io.EOF {
		return r, errEvidence
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(&extra) != io.EOF || r.Version != 1 || r.RunID != trace.RunID || r.Action != trace.Action || r.Source != trace.Source || r.Script != trace.Script {
		return r, errEvidence
	}
	if legacy {
		// Historical six-key records have no observations. New run stages must
		// never be accepted by dropping their required availability fields.
		if strings.HasPrefix(r.Stage, "run-") {
			return remoteStageRecord{}, errEvidence
		}
		r.ReportAvailability = "unknown"
	}
	if !validRemoteStage(r) {
		return remoteStageRecord{}, errEvidence
	}
	return r, nil
}

// readRemoteStage uses a fresh bounded diagnostic connection after failure.
// It neither retries the failed operation nor accepts incomplete native results.
func readRemoteStage(ctx context.Context, p hostProfile, trace remoteTrace, script string) (remoteStageRecord, error) {
	if !validRemoteTrace(trace) {
		return remoteStageRecord{}, errEvidence
	}
	identity, e := stageIdentityCode(script, "NativeTraceReader")
	if e != nil {
		return remoteStageRecord{}, e
	}
	query := "$ErrorActionPreference='Stop';Add-Type -TypeDefinition @'\n" + identity + "\n'@\n$directory=Join-Path $HOME '" + trace.RunID + "';[Console]::WriteLine([NativeTraceReader]::ReadTrace($directory,'" + trace.Identity + "','p03-step-" + trace.Action + ".json'))"
	wrapper, e := framedPowerShell([]byte(query))
	if e != nil {
		return remoteStageRecord{}, e
	}
	b, e := capture(ctx, "", environment(), strings.NewReader(query), "ssh", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-l", p.SSHUser, p.SSHHost, "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "+wrapper)
	if e != nil {
		return remoteStageRecord{}, errors.New("native step diagnostic unavailable")
	}
	return decodeRemoteStage(b, trace)
}
