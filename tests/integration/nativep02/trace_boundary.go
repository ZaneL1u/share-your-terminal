package main

import (
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

var traceBoundaryPattern = regexp.MustCompile(`P04_TRACE stage=(positiveRead|wrongDir|savedACL|savedDescriptor|freshACL|foreignSID|foreignRule|addRule|setACL|effectiveACE|protectedReject|restoreACL|restoreVerify|restoredRead|PShelperEmission|PShelperLaunch) status=(passed|failed) class=(none|access|io|runtime|other) code=(-?[0-9]{1,11})(?: reason=(autoload|command-missing|method|access|other) inner=(-?[0-9]{1,11}) security_module=(available|absent|unknown) ps_edition=(Desktop|Core|other))?`)

func validTraceBoundaryProof(raw []byte) bool {
	return strings.TrimSpace(string(raw)) == "READ-BOUNDARIES-PASSED"
}

func traceBoundaryDiagnostic(raw []byte, err error) string {
	matches := traceBoundaryPattern.FindAllString(string(raw), 2)
	stage := "PShelperLaunch"
	if len(matches) > 0 {
		stage = strings.Join(matches, "; ")
	}
	var exit *exec.ExitError
	status := "unknown"
	if err == nil {
		status = "emission-invalid"
	} else if errors.As(err, &exit) {
		status = fmt.Sprintf("child-exit-%d", exit.ExitCode())
	}
	return stage + " status=" + status
}

// traceBoundaryScript emits only the exact proof on success. Failure records use
// a closed stage/type/numeric vocabulary, including both primary and restoration
// failures; exception messages and endpoint contents never enter diagnostics.
func traceBoundaryScript(identity, quotedDir, quotedName string) string {
	return "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$traceStage='PShelperLaunch';" + `
 function TraceFailure($stage,$failure){
 $class='other';$value=$failure.Exception.HResult
 if($failure.Exception -is [UnauthorizedAccessException]){$class='access'}elseif($failure.Exception -is [IO.IOException]){$class='io'}elseif($failure.Exception -is [Management.Automation.RuntimeException]){$class='runtime'}
  $reason='other';$errorID=$failure.FullyQualifiedErrorId
 if($errorID -match 'CouldNotAutoloadMatchingModule|CouldNotAutoLoadModule'){$reason='autoload'}elseif($errorID -match 'CommandNotFound'){$reason='command-missing'}elseif($errorID -match 'MethodNotFound|MethodException'){$reason='method'}elseif($errorID -match 'UnauthorizedAccess|PermissionDenied'){$reason='access'}
 $inner=0;if($null -ne $failure.Exception.InnerException){$inner=$failure.Exception.InnerException.HResult}
 $module='unknown';try{if(@(Get-Module -ListAvailable Microsoft.PowerShell.Security -ErrorAction SilentlyContinue).Count -gt 0){$module='available'}else{$module='absent'}}catch{}
 $edition='other';if($PSVersionTable.PSEdition -eq 'Desktop'){$edition='Desktop'}elseif($PSVersionTable.PSEdition -eq 'Core'){$edition='Core'}
 [Console]::WriteLine(('P04_TRACE stage='+$stage+' status=failed class='+$class+' code='+$value+' reason='+$reason+' inner='+$inner+' security_module='+$module+' ps_edition='+$edition))
 }
 try{Add-Type -TypeDefinition @'
` + identity + "\n'@\n$traceStage='positiveRead';$dir=" + quotedDir + ";$name=" + quotedName + `; $id=[TraceBoundaryIdentity]::Get($dir)
 if([TraceBoundaryIdentity]::ReadTrace($dir,$id,$name) -ne '{"stage":"return"}'){throw 'positive trace read failed'}
 $traceStage='wrongDir'
 $rejected=$false;try{[TraceBoundaryIdentity]::ReadTrace($dir,'000000000000000000000000',$name)|Out-Null}catch{$rejected=$true};if(!$rejected){throw 'wrong directory accepted'}
 $path=Join-Path $dir $name
 $traceStage='savedACL';$saved=Get-Acl -LiteralPath $path
 $traceStage='savedDescriptor';$savedDescriptor=$saved.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
 $primary=$null;$primaryStage=$null;$restoreFailure=$null;$restoreStage=$null
 try{
 $traceStage='freshACL';$bad=Get-Acl -LiteralPath $path
 $traceStage='foreignSID';$everyone=[Security.Principal.SecurityIdentifier]::new('S-1-1-0')
 $traceStage='foreignRule';$rule=[Security.AccessControl.FileSystemAccessRule]::new($everyone,'Read','Allow')
 $traceStage='addRule';$bad.AddAccessRule($rule)
 $traceStage='setACL';Set-Acl -LiteralPath $path -AclObject $bad
 $traceStage='effectiveACE';$applied=Get-Acl -LiteralPath $path;$effective=$false
 foreach($ace in $applied.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
 if($ace.IdentityReference.Value -eq 'S-1-1-0' -and $ace.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and ([int]$ace.FileSystemRights -band [int][Security.AccessControl.FileSystemRights]::Read) -eq [int][Security.AccessControl.FileSystemRights]::Read -and ([int]$ace.PropagationFlags -band [int][Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0){$effective=$true}
 };if(!$effective){throw 'effective foreign read ACE absent'}
 $traceStage='protectedReject';$rejected=$false;try{[TraceBoundaryIdentity]::ReadTrace($dir,$id,$name)|Out-Null}catch{$rejected=$true};if(!$rejected){throw 'foreign file ACE accepted'}
 }catch{$primary=$_;$primaryStage=$traceStage}finally{
 try{
 $traceStage='restoreACL';Set-Acl -LiteralPath $path -AclObject $saved
 $traceStage='restoreVerify';$restored=Get-Acl -LiteralPath $path
 if($restored.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access) -ne $savedDescriptor){throw 'ACL restoration mismatch'}
 $traceStage='restoredRead';if([TraceBoundaryIdentity]::ReadTrace($dir,$id,$name) -ne '{"stage":"return"}'){throw 'restored trace read failed'}
 }catch{$restoreFailure=$_;$restoreStage=$traceStage}
 }
 if($null -ne $primary){TraceFailure $primaryStage $primary}
 if($null -ne $restoreFailure){TraceFailure $restoreStage $restoreFailure}
 if($null -ne $primary -or $null -ne $restoreFailure){exit 1}
 $traceStage='PShelperEmission';[Console]::WriteLine('READ-BOUNDARIES-PASSED')
 }catch{TraceFailure $traceStage $_;exit 1}
`
}
