# Source-bound staging. Caller supplies fixed actions, hashes and a typed private validation profile.
if(!$Phase){$Phase='P02'}
if($Phase -notin @('P02','P03','P04','P05','P06')){exit 2}
if($P06PTYDiagnosticOnly -eq $true -and $Phase -cne 'P06'){exit 2}
if($FixtureDiagnosticSelector){
 if(($FixtureDiagnosticSelector -cne 'target-stop-pty' -and $FixtureDiagnosticSelector -cne 'connection-drop-pty') -or $Phase -cne 'P03' -or $FixtureDiagnosticsOnly -eq $true -or $TraceBoundaryOnly -eq $true){exit 2}
}
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if(!(Test-Path function:Write-P03Stage)){function Write-P03Stage([string]$value,[string]$report='unknown',[bool]$exitAvailable=$false,[long]$runnerExit=0){}}
Write-P03Stage 'body'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
if($RunID -notmatch '^syt-p02-[a-f0-9]{24}$'){exit 2}
$stage=Join-Path $HOME $RunID
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class NativeStageIdentity {
 [StructLayout(LayoutKind.Sequential)] public struct Info {public uint Attributes;public uint CreationLow;public uint CreationHigh;public uint AccessLow;public uint AccessHigh;public uint WriteLow;public uint WriteHigh;public uint Volume;public uint SizeHigh;public uint SizeLow;public uint Links;public uint IndexHigh;public uint IndexLow;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFile(string path,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(IntPtr handle,out Info info);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 public static string Get(string path) {IntPtr h=CreateFile(path,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);if(h==new IntPtr(-1))throw new Exception("stage identity unavailable");try{Info i;if(!GetFileInformationByHandle(h,out i))throw new Exception("stage identity unavailable");return i.Volume.ToString("x8")+i.IndexHigh.ToString("x8")+i.IndexLow.ToString("x8");}finally{CloseHandle(h);}}
 [DllImport("advapi32.dll",SetLastError=true)] static extern uint GetSecurityInfo(IntPtr handle,uint type,uint flags,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr descriptor);
 [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr value);
 static void Owned(IntPtr handle) {IntPtr owner,group,dacl,sacl,descriptor;if(GetSecurityInfo(handle,1,5,out owner,out group,out dacl,out sacl,out descriptor)!=0)throw new Exception("trace ownership invalid");try{uint length=GetSecurityDescriptorLength(descriptor);if(length==0||length>65536)throw new Exception("trace ownership invalid");byte[] bytes=new byte[length];Marshal.Copy(descriptor,bytes,0,(int)length);var security=new System.Security.AccessControl.RawSecurityDescriptor(bytes,0);var sid=System.Security.Principal.WindowsIdentity.GetCurrent().User;if(security.Owner==null||!security.Owner.Equals(sid)||(security.ControlFlags&System.Security.AccessControl.ControlFlags.DiscretionaryAclProtected)==0||security.DiscretionaryAcl==null)throw new Exception("trace ownership invalid");foreach(System.Security.AccessControl.GenericAce entry in security.DiscretionaryAcl){var ace=entry as System.Security.AccessControl.CommonAce;if(ace==null||ace.AceQualifier!=System.Security.AccessControl.AceQualifier.AccessAllowed||!ace.SecurityIdentifier.Equals(sid))throw new Exception("trace ownership invalid");}}finally{LocalFree(descriptor);}}
 public static string ReadTrace(string directory,string expected,string name) {
  if(name.IndexOfAny(new char[]{'\\','/',':'})>=0)throw new Exception("trace name invalid");
  IntPtr dir=CreateFile(directory,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);if(dir==new IntPtr(-1))throw new Exception("trace owner invalid");
  try{Info di;if(!GetFileInformationByHandle(dir,out di)||(di.Attributes&0x400)!=0||(di.Attributes&0x10)==0||di.Volume.ToString("x8")+di.IndexHigh.ToString("x8")+di.IndexLow.ToString("x8")!=expected||Get(directory)!=expected)throw new Exception("trace owner invalid");Owned(dir);
   IntPtr file=CreateFile(System.IO.Path.Combine(directory,name),0x80020000,1,IntPtr.Zero,3,0x00200000,IntPtr.Zero);if(file==new IntPtr(-1))throw new Exception("trace file invalid");
   using(var safe=new Microsoft.Win32.SafeHandles.SafeFileHandle(file,true)){Info before;if(!GetFileInformationByHandle(file,out before)||(before.Attributes&0x410)!=0||before.SizeHigh!=0||before.SizeLow>2048)throw new Exception("trace file invalid");Owned(file);using(var stream=new System.IO.FileStream(safe,System.IO.FileAccess.Read)){byte[] bytes=new byte[2049];int total=0,n;while((n=stream.Read(bytes,total,bytes.Length-total))>0){total+=n;if(total>2048)throw new Exception("trace file invalid");}Info after;if(!GetFileInformationByHandle(file,out after)||before.Volume!=after.Volume||before.IndexHigh!=after.IndexHigh||before.IndexLow!=after.IndexLow||before.SizeLow!=after.SizeLow||total!=before.SizeLow||Get(directory)!=expected)throw new Exception("trace file changed");return new System.Text.UTF8Encoding(false,true).GetString(bytes,0,total);}}
  }finally{CloseHandle(dir);}
 }

}
'@
Write-P03Stage 'identity-compiled'
function Check-Stage {
 if(!(Test-Path -LiteralPath $stage -PathType Container)){throw 'stage unavailable'}
 if((Get-Item -LiteralPath $stage).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'stage boundary invalid'}
 if($StageIdentity -notmatch '^[a-f0-9]{24}$' -or [NativeStageIdentity]::Get($stage) -ne $StageIdentity){throw 'stage identity changed'}
 $acl=Get-Acl -LiteralPath $stage
 if(!$acl.AreAccessRulesProtected){throw 'stage permissions invalid'}
 $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
 if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid){throw 'stage owner invalid'}
 foreach($rule in $acl.Access){
  $ruleSID=$rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
  if($rule.AccessControlType -ne 'Allow' -or $ruleSID -ne $sid){throw 'stage access invalid'}
 }
}

# Native preflight forwarding uses only one closed record, including PS5 errors.
function Write-NativePreflight([string]$path){
  # Forward only one closed preflight record, never the runner's raw output.
  $diagnosticFile=$path
  $diagnosticInfo=Get-Item -LiteralPath $diagnosticFile
  if($diagnosticInfo.Length -le 1048576){
   $candidates=@(Get-Content -LiteralPath $diagnosticFile|Where-Object { $_.Contains('NATIVE_PREFLIGHT') })
   if($candidates.Count -eq 1){
    $match=[regex]::Match($candidates[0],'^NATIVE_PREFLIGHT stage=(source|go-version|ssh-version|platform|profile|dispatcher-path|dispatcher-read|source-archive) class=(unknown|evidence|cancelled|deadline|permission|missing|os-code|child-exit) code_available=(true|false) code=([0-9]{1,10})$')
    if($match.Success){
     $code=[UInt64]::Parse($match.Groups[4].Value)
     $available=$match.Groups[3].Value -eq 'true'
     $numericClass=$match.Groups[2].Value -in @('os-code','child-exit')
     if($code -le 4294967295 -and $available -eq $numericClass -and ($available -or $code -eq 0)){[Console]::Error.WriteLine($candidates[0])}
    }
   }
  }
}
# End-NativePreflight

try {
 # The caller supplies a bounded typed private profile, never arbitrary env/argv.
 if(!$NativeProfileData -or $NativeProfileData.Length -gt 24000){throw 'native profile invalid'}
 $binding=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($NativeProfileData))|ConvertFrom-Json
 if($binding.host -notin @('windows-legacy','windows-vm') -or $binding.digest -notmatch '^[a-f0-9]{64}$'){throw 'native profile invalid'}
 $profile=$binding.profile
 $token=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 $actualPrivilege='non-elevated';if($token.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){$actualPrivilege='elevated'}
 if($profile.go_executable){
  if($profile.expected_os -ne 'windows' -or $profile.expected_arch -ne 'amd64' -or $profile.expected_privilege -ne $actualPrivilege -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64'){throw 'native profile identity mismatch'}
  $toolHashes=@();$toolPaths=@($profile.go_executable,$profile.cc_executable,$profile.cxx_executable)
  $toolRoot=[IO.Path]::GetDirectoryName($toolPaths[0])
  while($toolRoot -and !(@($toolPaths|Where-Object { !$_.StartsWith($toolRoot+'\',[StringComparison]::OrdinalIgnoreCase) }).Count -eq 0)){$toolRoot=[IO.Path]::GetDirectoryName($toolRoot)}
  if(!$toolRoot -or $toolRoot.Length -le 3){throw 'native tool root invalid'}
  $rootACL=Get-Acl -LiteralPath $toolRoot
  $rootSID=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  if(!$rootACL.AreAccessRulesProtected -or $rootACL.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $rootSID){throw 'native tool root invalid'}
  foreach($rule in $rootACL.Access){if($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -ne $rootSID){throw 'native tool root invalid'}}
  foreach($path in $toolPaths){
   if($path -notmatch '^[A-Za-z]:\\' -or $path -notmatch '\.exe$' -or $path -match '[ \x00\r\n\t"''`;|&<>$%/?!*]' -or $path -match '(^|\\)\.\.?($|\\)'){throw 'native tool path invalid'}
   $file=Get-Item -LiteralPath $path
   if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'native tool boundary invalid'}
   $current=$file
   while($current){if($current.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'native tool boundary invalid'};$current=$current.Parent;if($null -eq $current -and $file -is [IO.FileInfo]){$current=$file.Directory;$file=$current}}
   $owner=(Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value
   $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
   if($owner -ne $sid -and !($actualPrivilege -eq 'elevated' -and $owner -eq 'S-1-5-32-544')){throw 'native tool owner invalid'}
   $toolHashes+=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
  }
  # Only this PowerShell process and its children receive the isolated tools.
  $env:PATH=[IO.Path]::GetDirectoryName($profile.go_executable)+';'+[IO.Path]::GetDirectoryName($profile.cc_executable)+';'+$env:PATH
  $env:CC=$profile.cc_executable;$env:CXX=$profile.cxx_executable
  $env:GOTOOLCHAIN='go1.26.10';$env:GOWORK='off';$env:GOENV='off';$env:GOFLAGS='-mod=readonly -buildvcs=false';$env:CGO_ENABLED='0'
  $env:GOOS='';$env:GOARCH='';$env:GOEXPERIMENT='';$env:CGO_CFLAGS='';$env:CGO_CPPFLAGS='';$env:CGO_CXXFLAGS='';$env:CGO_LDFLAGS='';$env:GOROOT='';$env:GOTOOLDIR=''
  if((Get-Command go.exe).Source -ne $profile.go_executable){throw 'native tool selection invalid'}
  $goVersion=& $profile.go_executable version
  if($LASTEXITCODE -ne 0 -or $goVersion -ne 'go version go1.26.10 windows/amd64'){throw 'native Go version invalid'}
 }elseif($binding.host -ne 'windows-legacy'){throw 'native profile tools missing'}
 $p05PS51='';$p05PS51Hash=''
 # P02/P03/P04 reuse the identical pinned-PS7 validation only when the profile
 # declares PS7; the dispatcher binds it to PATH inside its own children only.
 $suitePS7=(($Phase -in @('P02','P03','P04')) -and [bool]$profile.ps7_executable)
 function Check-P05PowerShell {
  if($Phase -cne 'P05' -and $Phase -cne 'P06' -and !$suitePS7){return}
  $path=$profile.ps7_executable;$expected=$profile.ps7_sha256
  if(!$path -or $path -notmatch '^[A-Za-z]:\\' -or $path -notmatch '\\pwsh\.exe$' -or $path -match '[ \x00\r\n\t"''`;|&<>$%/?!*]' -or $expected -cnotmatch '^[a-f0-9]{64}$'){throw 'P05 pinned PS7 profile invalid'}
  $item=Get-Item -LiteralPath $path -Force
  if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'P05 PS7 boundary invalid'}
  $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  foreach($owned in @($path,[IO.Path]::GetDirectoryName($path))){$acl=Get-Acl -LiteralPath $owned;if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid -or !$acl.AreAccessRulesProtected){throw 'P05 PS7 owner invalid'};foreach($rule in $acl.Access){if($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'P05 PS7 access invalid'}}}
  $ancestor=$item.Directory;while($ancestor){if($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'P05 PS7 ancestor invalid'};$ancestor=$ancestor.Parent}
  if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected){throw 'P05 PS7 digest invalid'}
  $version=& $path -NoLogo -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()';if($LASTEXITCODE -ne 0 -or $version -cne '7.6.6'){throw 'P05 PS7 version invalid'}
  $systemPS=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe';$version=& $systemPS -NoLogo -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()';if($LASTEXITCODE -ne 0 -or $version -notmatch '^5\.1\.'){throw 'P05 PS5.1 version invalid'}
  $currentPS51=(Get-FileHash -LiteralPath $systemPS -Algorithm SHA256).Hash.ToLowerInvariant();if($p05PS51Hash -and $currentPS51 -cne $p05PS51Hash){throw 'P05 PS5.1 executable changed'}
 }
 if($Phase -in @('P05','P06') -or $suitePS7){$p05PS51=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe';$p05PS51Hash=(Get-FileHash -LiteralPath $p05PS51 -Algorithm SHA256).Hash.ToLowerInvariant();Check-P05PowerShell}
 function Check-NativeTools {
  Check-P05PowerShell
  for($i=0;$i -lt $toolPaths.Count;$i++){if((Get-FileHash -LiteralPath $toolPaths[$i] -Algorithm SHA256).Hash.ToLowerInvariant() -ne $toolHashes[$i]){throw 'native tool changed'}}
 }
 $toolDigest='';if($toolHashes.Count -eq 3){$sha=[Security.Cryptography.SHA256]::Create();try{$toolDigest=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($toolHashes -join ':'))))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}}
 if($Action -eq 'prepare'){
  if(Test-Path -LiteralPath $stage){throw 'stage exists'}
  $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
  $acl=New-Object Security.AccessControl.DirectorySecurity
  $acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false)
  $rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
  $acl.AddAccessRule($rule)
  [IO.Directory]::CreateDirectory($stage,$acl)|Out-Null
  $StageIdentity=[NativeStageIdentity]::Get($stage)
  Check-Stage
  [Console]::WriteLine('PREPARED:'+$StageIdentity);exit 0
 }
 Write-P03Stage 'before-check';Check-Stage;Write-P03Stage 'after-check'
 if($Action -eq 'check'){[Console]::WriteLine('CHECKED');exit 0}
 if($Action -eq 'cleanup'){Remove-Item -LiteralPath $stage -Recurse -Force;exit 0}
 if($Action -eq 'port'){
  $listener=New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback,0)
  Write-P03Stage 'port-before-start';$listener.Start();Write-P03Stage 'port-started';$port=$listener.LocalEndpoint.Port;$listener.Stop();Write-P03Stage 'port-stopped'
  Write-P03Stage 'return';[Console]::WriteLine($port);exit 0
 }
 if($Action -eq 'controller-prepare'){
  # The elevated SFTP server can choose Administrators as a new file's owner.
  # Create only these three incoming fixtures with the required owner/DACL before
  # any private bytes arrive; SCP then opens the existing files for truncation.
  $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
  $fileACL=New-Object Security.AccessControl.FileSecurity
  $fileACL.SetOwner($sid);$fileACL.SetAccessRuleProtection($true,$false)
  $fileACL.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow')))
  $identities=@()
  foreach($name in @('controller-helper-key','controller-known-hosts','controller-line')){
   $path=Join-Path $stage $name
   $file=[IO.FileStream]::new($path,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$fileACL)
   $file.Dispose()
   $identities+=[NativeStageIdentity]::Get($path)
  }
  [Console]::WriteLine('FIXTURES:'+($identities -join ':'));exit 0
 }
 if($Action -eq 'controller-stdio-proof' -and $Phase -in @('P03','P04','P06')){[Console]::WriteLine([IO.File]::ReadAllText((Join-Path $stage 'controller-parent-stdio-proof')));exit 0}
 if($Action -eq 'controller'){
  $ControllerStage='auth'
  $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  foreach($name in @('controller-helper-key','controller-known-hosts','controller-line')){
   $path=Join-Path $stage $name
   if($Expected[$name] -notmatch '^[a-f0-9]{24}$' -or [NativeStageIdentity]::Get($path) -ne $Expected[$name]){throw 'controller fixture identity changed'}
   if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'controller fixture reparse invalid'}
   $acl=Get-Acl -LiteralPath $path
   if(!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid){throw 'controller fixture permissions invalid'}
   foreach($rule in $acl.Access){if($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -ne $sid){throw 'controller fixture permissions invalid'}}
  }
  $source=Join-Path $stage 'source'
  $manifest=Get-Content -LiteralPath (Join-Path $stage 'manifest.json') -Raw|ConvertFrom-Json
  function Verify-Source {
   foreach($file in $manifest.files){if((Get-FileHash -LiteralPath (Join-Path $source $file.path) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $file.sha256){throw 'source changed'}}
  }
  Verify-Source
  Get-ChildItem Env: | Where-Object { $_.Name -imatch '^SYT_' -or $_.Name -ieq 'GOOS' -or $_.Name -ieq 'GOARCH' } | ForEach-Object { Remove-Item ('Env:'+ $_.Name) }
  # Keep the same pinned, isolated Go environment as the run action, although
  # the helper itself is no product binary and nothing is built here.
  $env:GOTOOLCHAIN='go1.26.10';$env:GOFLAGS='-mod=readonly -buildvcs=false';$env:GOWORK='off';$env:GOENV='off';$env:GOEXPERIMENT=''
  # The helper is this host's own system OpenSSH with a private config (also
  # passed to the -J jump), the platform known_hosts lines and one identity.
  $ssh=(Get-Command ssh.exe -CommandType Application -ErrorAction SilentlyContinue|Select-Object -First 1).Source
  if(!$ssh){throw 'helper OpenSSH unavailable'}
  $line=[IO.File]::ReadAllText((Join-Path $stage 'controller-line'))
  $lineMatch=[regex]::Match($line,'^ssh -J (127\.0\.0\.1:[0-9]{1,5}) (syt-[0-9a-hjkmnp-tv-z]{10})\n$')
  if(!$lineMatch.Success){throw 'controller fixture identity changed'}
  $jump=$lineMatch.Groups[1].Value;$session=$lineMatch.Groups[2].Value
  $config=Join-Path $stage 'controller-config'
  $configText="Host *`n UserKnownHostsFile `""+(Join-Path $stage 'controller-known-hosts').Replace('\','/')+"`"`n GlobalKnownHostsFile none`n IdentityFile `""+(Join-Path $stage 'controller-helper-key').Replace('\','/')+"`"`n IdentitiesOnly yes`n IdentityAgent none`n BatchMode yes`n StrictHostKeyChecking yes`n CheckHostIP no`n UpdateHostKeys no`n PasswordAuthentication no`n KbdInteractiveAuthentication no`n ForwardAgent no`n ForwardX11 no`n ClearAllForwardings yes`n PermitLocalCommand no`n LogLevel ERROR`n ConnectTimeout 15`n"
  $configACL=New-Object Security.AccessControl.FileSecurity
  $configSID=[Security.Principal.WindowsIdentity]::GetCurrent().User
  $configACL.SetOwner($configSID);$configACL.SetAccessRuleProtection($true,$false)
  $configACL.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($configSID,'FullControl','Allow')))
  $configFile=[IO.FileStream]::new($config,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$configACL)
  try{$configBytes=[Text.Encoding]::ASCII.GetBytes($configText);$configFile.Write($configBytes,0,$configBytes.Length);$configFile.Flush($true)}finally{$configFile.Dispose()}
  $helperArgs=[string[]]@('-F',$config,'-o','IdentityAgent=none','-o','ClearAllForwardings=yes','-J',$jump,$session)
  $passed=$false
  for($trial=0;$trial -lt 5;$trial++){
   # Windows PowerShell 5.1 wraps native stderr in NativeCommandError. Keep its
   # error action local so the explicit exit-code check still owns the result.
   try{
    $ErrorActionPreference='Continue'
    & $ssh @helperArgs 'exit 0' 1> (Join-Path $stage 'controller-output.txt') 2> (Join-Path $stage 'controller-error.txt')
    $code=$LASTEXITCODE
   }finally{$ErrorActionPreference='Stop'}
   if($code -eq 0){$passed=$true;break}
   Start-Sleep -Milliseconds 200
  }
  if(!$passed){throw 'controller handshake failed'}
  if((Get-Item -LiteralPath (Join-Path $stage 'controller-output.txt')).Length -ne 0){throw 'controller output invalid'}
  if((Get-Item -LiteralPath (Join-Path $stage 'controller-error.txt')).Length -ne 0){throw 'controller error output'}
  if($Phase -in @('P03','P04','P06')){
   Add-Type -TypeDefinition @'
using System;using System.IO;using System.Diagnostics;using System.Threading.Tasks;
public static class NativeRawController {
 static byte[] Read(Stream stream){using(var data=new MemoryStream()){byte[] block=new byte[4096];int n;while((n=stream.Read(block,0,block.Length))>0){if(data.Length+n>1048576)throw new Exception("controller output bound");data.Write(block,0,n);}return data.ToArray();}}
 static string Quote(string s){return "\""+s.Replace("\"","\\\"")+"\"";}
 public static void Run(string executable,string[] args,bool pty){
  var start=new ProcessStartInfo{FileName=executable,UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=false};
  foreach(string a in args)start.Arguments+=Quote(a)+" ";
  using(var p=new Process{StartInfo=start}){bool joined=false;Task<byte[]> output=null,error=null;try{if(!p.Start())throw new Exception("controller start failed");output=Task.Run(()=>Read(p.StandardOutput.BaseStream));error=Task.Run(()=>Read(p.StandardError.BaseStream));if(!p.WaitForExit(20000))throw new Exception("controller wait failed");Task.WaitAll(output,error);joined=true;if(p.ExitCode!=19)throw new Exception("controller exit mismatch:"+p.ExitCode);string o=System.Text.Encoding.UTF8.GetString(output.Result),e=System.Text.Encoding.UTF8.GetString(error.Result);if(o!="cross-exec"||e!="cross-stderr")throw new Exception("controller raw mismatch");}finally{if(!joined&&!p.HasExited){p.Kill();p.WaitForExit(5000);}if(output!=null&&error!=null)Task.WaitAll(new Task[]{output,error},5000);}}
 }
}
'@
   Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.IO;
using System.Threading;
using System.Runtime.InteropServices;
public static class CoordinatedCancellation {
 public static uint[] Before,Detached,Restored;public static bool HandlesRestored;
 [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(uint kind);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetStdHandle(uint kind,IntPtr handle);
 [DllImport("kernel32.dll")] static extern uint GetFileType(IntPtr handle);
 [StructLayout(LayoutKind.Sequential)] struct SA {public uint Length;public IntPtr Descriptor;[MarshalAs(UnmanagedType.Bool)] public bool Inherit;}
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct Startup {public uint Size;public string Reserved,Desktop,Title;public uint X,Y,XSize,YSize,XChars,YChars,Fill,Flags;public ushort Show,ReservedSize;public IntPtr ReservedData,Input,Output,Error;}
 [StructLayout(LayoutKind.Sequential)] struct Process {public IntPtr Handle,Thread;public uint ID,ThreadID;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFile(string path,uint access,uint share,ref SA security,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcess(string application,StringBuilder command,IntPtr processSecurity,IntPtr threadSecurity,bool inherit,uint flags,IntPtr environment,string directory,ref Startup startup,out Process process);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool CreatePipe(out IntPtr read,out IntPtr write,ref SA security,uint bytes);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeInfo(IntPtr pipe,out uint flags,out uint output,out uint input,out uint instances);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetHandleInformation(IntPtr handle,uint mask,uint flags);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool WriteFile(IntPtr handle,byte[] bytes,uint count,out uint written,IntPtr overlapped);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool AttachConsole(uint process);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool FreeConsole();
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetConsoleCtrlHandler(IntPtr handler,bool ignore);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GenerateConsoleCtrlEvent(uint kind,uint group);
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr handle,out uint code);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateProcess(IntPtr handle,uint code);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 static string Quote(string value) {var b=new StringBuilder("\"");int slashes=0;foreach(char c in value){if(c=='\\'){slashes++;continue;}if(c=='\"'){b.Append('\\',slashes*2+1);b.Append(c);}else{b.Append('\\',slashes);b.Append(c);}slashes=0;}b.Append('\\',slashes*2);b.Append('"');return b.ToString();}
 public static uint Run(string executable,string[] args,string output,string error,string ready,bool summary){
  uint[] standardKinds={unchecked((uint)-10),unchecked((uint)-11),unchecked((uint)-12)};IntPtr[] parentHandles={GetStdHandle(standardKinds[0]),GetStdHandle(standardKinds[1]),GetStdHandle(standardKinds[2])};
  Before=Array.ConvertAll(parentHandles,h=>GetFileType(h));
  if(Before[1]!=3||Before[2]!=3)throw new Exception("parent redirected streams unavailable");
  // Cache managed writers before attaching: a lazy Console writer first opened
  // after detachment would observe replaced/null standard handles.
  var parentOutput=Console.Out;var parentError=Console.Error;HandlesRestored=false;
  var security=new SA {Length=(uint)Marshal.SizeOf(typeof(SA)),Inherit=true};IntPtr input=IntPtr.Zero,outfile=IntPtr.Zero,errfile=IntPtr.Zero,errorRead=IntPtr.Zero;var process=new Process();bool completed=false,attached=false;
  try {
   input=CreateFile("NUL",0x80000000,3,ref security,3,0,IntPtr.Zero);outfile=CreateFile(output,0x40000000,3,ref security,3,0,IntPtr.Zero);errfile=CreateFile(error,0x40000000,3,ref security,3,0,IntPtr.Zero);
   if(summary){CloseHandle(errfile);if(!CreatePipe(out errorRead,out errfile,ref security,4096)||!SetHandleInformation(errorRead,1,0))throw new Exception("stderr pipe unavailable");uint flags,outputSize,inputSize,instances,written;if(!GetNamedPipeInfo(errfile,out flags,out outputSize,out inputSize,out instances)||outputSize==0||outputSize>1048576)throw new Exception("stderr capacity unavailable");byte[] fill=new byte[outputSize];for(int i=0;i<fill.Length;i++)fill[i]=(byte)'f';if(!WriteFile(errfile,fill,(uint)fill.Length,out written,IntPtr.Zero)||written!=fill.Length)throw new Exception("stderr fill failed");}
   if(input==new IntPtr(-1)||outfile==new IntPtr(-1)||errfile==new IntPtr(-1))throw new Exception("protected console stream unavailable");
   var startup=new Startup {Size=(uint)Marshal.SizeOf(typeof(Startup)),Flags=0x100,Input=input,Output=outfile,Error=errfile};var command=new StringBuilder(Quote(executable));foreach(string arg in args)command.Append(" "+Quote(arg));
   // The native test creates a visible dedicated console, not a hidden product
   // mode. Retain the original process handle until exact exit/join observation.
   if(!CreateProcess(executable,command,IntPtr.Zero,IntPtr.Zero,true,0x10,IntPtr.Zero,null,ref startup,out process))throw new Exception("console CLI start failed");
   DateTime deadline=DateTime.UtcNow.AddSeconds(20);
   while(new FileInfo(output).Length<11){if(WaitForSingleObject(process.Handle,0)==0){uint code;if(!GetExitCodeProcess(process.Handle,out code))throw new Exception("console CLI exit unavailable");throw new Exception("console CLI readiness failed:"+code);}if(DateTime.UtcNow>deadline)throw new Exception("console CLI readiness timeout");Thread.Sleep(10);}
   if(summary&&WaitForSingleObject(process.Handle,200)!=258)throw new Exception("summary did not block on full stderr after known-result UTF-8 flush");
   FreeConsole();if(!AttachConsole(process.ID))throw new Exception("console attachment unavailable");attached=true;
   if(!SetConsoleCtrlHandler(IntPtr.Zero,true)||!GenerateConsoleCtrlEvent(0,0))throw new Exception("console cancellation event failed");
   if(WaitForSingleObject(process.Handle,5000)!=0)throw new Exception("console CLI cancellation did not join");
   uint exit;if(!GetExitCodeProcess(process.Handle,out exit))throw new Exception("console CLI exit unavailable");completed=true;return exit;
  } finally {
   if(attached){FreeConsole();SetConsoleCtrlHandler(IntPtr.Zero,false);}
   Detached=Array.ConvertAll(standardKinds,k=>GetFileType(GetStdHandle(k)));
   HandlesRestored=true;for(int i=0;i<standardKinds.Length;i++)HandlesRestored=SetStdHandle(standardKinds[i],parentHandles[i])&&HandlesRestored;
   Console.SetOut(parentOutput);Console.SetError(parentError);
   Restored=Array.ConvertAll(standardKinds,k=>GetFileType(GetStdHandle(k)));
   for(int i=0;i<standardKinds.Length;i++)HandlesRestored=HandlesRestored&&GetStdHandle(standardKinds[i])==parentHandles[i]&&Restored[i]==Before[i];
   if(process.Handle!=IntPtr.Zero){if(!completed){TerminateProcess(process.Handle,1);WaitForSingleObject(process.Handle,5000);}CloseHandle(process.Handle);}
   if(process.Thread!=IntPtr.Zero)CloseHandle(process.Thread);
   foreach(IntPtr handle in new IntPtr[]{input,outfile,errfile,errorRead})if(handle!=IntPtr.Zero&&handle!=new IntPtr(-1))CloseHandle(handle);
  }
 }
}
'@
   function Private-Command($path,$text){
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=New-Object Security.AccessControl.FileSecurity;$acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false)
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow')))
    $f=[IO.FileStream]::new($path,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$acl)
    try{$b=[Text.Encoding]::UTF8.GetBytes($text);$f.Write($b,0,$b.Length);$f.Flush($true)}finally{$f.Dispose()}
   }
   $ControllerStage='cancel-fixtures'
   $cancelOut=Join-Path $stage 'same-session-remote-cancel-out'
   $cancelErr=Join-Path $stage 'same-session-remote-cancel-err'
   Private-Command $cancelOut '';Private-Command $cancelErr ''
   $cancelArgs=[string[]]($helperArgs+@('printf x >> same-session-remote-effects;printf cross-ready;sleep 600'))
   $ControllerStage='cancel'
   $cancelExit=[CoordinatedCancellation]::Run($ssh,$cancelArgs,$cancelOut,$cancelErr,'',$false)
   if(![CoordinatedCancellation]::HandlesRestored){throw 'parent redirected streams restoration failed'}
   Private-Command (Join-Path $stage 'controller-parent-stdio-proof') ([ordered]@{schema_version=1;before=[CoordinatedCancellation]::Before;detached=[CoordinatedCancellation]::Detached;restored=[CoordinatedCancellation]::Restored;handles_restored=[CoordinatedCancellation]::HandlesRestored}|ConvertTo-Json -Compress)
   # A cancelled helper never reports the remote command's success or status.
   if($cancelExit -eq 0 -or $cancelExit -eq 19){[Console]::Error.WriteLine('P03_CONTROLLER_EXIT='+$cancelExit);throw 'controller cancellation result invalid'}
   $ControllerStage='cancel-result'
   if([Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($cancelOut)) -ne 'cross-ready'){throw 'controller cancellation bytes invalid'}
   $ControllerStage='exec'
   [NativeRawController]::Run($ssh,[string[]]($helperArgs+@('test "$(cat same-session-remote-effects)" = x || exit 1;printf ''cross-exec'';printf ''cross-stderr'' >&2;exit 19')),$false)
  }
  $ControllerStage='source-recheck'
  Verify-Source
  Check-NativeTools;[Console]::WriteLine('CONTROLLER-PASSED');exit 0
 }
 if($Action -ne 'run'){throw 'invalid action'}
 $artifactNames=@('source.zip','manifest.json','nativep02.exe','remote.ps1');if($Phase -in @('P05','P06')){$artifactNames+=@('modes.json')}
 $artifactStages=@('source-zip','manifest','dispatcher','script','modes');$artifactIndex=0
 foreach($name in $artifactNames){
  if($artifactIndex -lt 4){Write-P03Stage ('run-before-'+$artifactStages[$artifactIndex])}
  $path=Join-Path $stage $name
  if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'artifact boundary invalid'}
  if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Expected[$name]){throw 'artifact digest mismatch'}
  if($artifactIndex -lt 4){Write-P03Stage ('run-after-'+$artifactStages[$artifactIndex])};$artifactIndex++
 }
 Write-P03Stage 'run-before-extract'
 $source=Join-Path $stage 'source'
 New-Item -ItemType Directory -Path $source|Out-Null
 Add-Type -AssemblyName System.IO.Compression.FileSystem
 $zip=[IO.Compression.ZipFile]::OpenRead((Join-Path $stage 'source.zip'))
 try{
  foreach($entry in $zip.Entries){
   if($entry.FullName -match '(^/|\\|(^|/)\.\.(/|$))'){throw 'archive boundary invalid'}
   $path=Join-Path $source $entry.FullName
   [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))|Out-Null
   [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$path,$false)
  }
 }finally{$zip.Dispose()}
 Write-P03Stage 'run-after-extract'
 if($Phase -in @('P05','P06')){[IO.File]::Copy((Join-Path $stage 'modes.json'),(Join-Path $stage 'result.json.modes.json'),$false)}
 $runner=Join-Path $stage 'nativep02.exe'
 $helperArguments=@();if($TraceBoundaryOnly -eq $true){$helperArguments=@('-trace-boundary-only')};if($FixtureDiagnosticsOnly -eq $true){$helperArguments=@('-fixture-diagnostics-only')}
 if($FixtureDiagnosticSelector){$helperArguments=@('-fixture-diagnostic-selector',$FixtureDiagnosticSelector)}
 $nativeBindings=@('-native-profile',$binding.host,'-profile-sha256',$binding.digest,'-expected-privilege',$actualPrivilege,'-remote-script-sha256',$Expected['remote.ps1']);if($toolDigest){$nativeBindings+=@('-toolchain-sha256',$toolDigest)}
 if($Phase -in @('P05','P06')){$nativeBindings+=@('-p05-ps7-executable',$profile.ps7_executable,'-p05-ps7-sha256',$profile.ps7_sha256)}elseif($suitePS7){$nativeBindings+=@('-supplemental-ps7-executable',$profile.ps7_executable,'-supplemental-ps7-sha256',$profile.ps7_sha256)}
 if($P06PTYDiagnosticOnly -eq $true){$nativeBindings+=@('-p06-pty-diagnostic-only')}
 $nativeFailed=$false;$nativeExitAvailable=$false;$nativeExit=[long]0
 Write-P03Stage 'run-before-runner'
 # Native invocation updates the process global even inside the framed
 # ScriptBlock scope. A local reset would shadow that update.
 $global:LASTEXITCODE=$null
 try {
  & $runner -phase $Phase @helperArguments -host local @nativeBindings -source $source -manifest (Join-Path $stage 'manifest.json') -output (Join-Path $stage 'result.json') *> (Join-Path $stage 'runner-output.txt')
  $observedNativeExit=$global:LASTEXITCODE
  if($observedNativeExit -is [int]){$nativeExitAvailable=$true;$nativeExit=[long]$observedNativeExit}
  $nativeFailed=(!$nativeExitAvailable -or $nativeExit -ne 0)
 }catch{$nativeFailed=$true}
 Write-P03Stage 'run-runner-returned' 'unknown' $nativeExitAvailable $nativeExit
 Write-P03Stage 'run-report-before' 'unknown' $nativeExitAvailable $nativeExit
 $reportAvailability='absent';if(Test-Path -LiteralPath (Join-Path $stage 'result.json') -PathType Leaf){$reportAvailability='present'}
 Write-P03Stage 'run-report-observed' $reportAvailability $nativeExitAvailable $nativeExit
 if($nativeFailed){
  Write-NativePreflight (Join-Path $stage 'runner-output.txt')
  throw 'native runner failed'
 }
 if($reportAvailability -ne 'present'){throw 'native report unavailable'}
 Write-P03Stage 'run-before-recheck' $reportAvailability $nativeExitAvailable $nativeExit
 foreach($name in $artifactNames){
  if((Get-FileHash -LiteralPath (Join-Path $stage $name) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Expected[$name]){throw 'artifact changed'}
 }
 Write-P03Stage 'run-after-recheck' $reportAvailability $nativeExitAvailable $nativeExit
 Write-P03Stage 'run-before-tool-recheck' $reportAvailability $nativeExitAvailable $nativeExit
 Check-NativeTools
 Write-P03Stage 'run-after-tool-recheck' $reportAvailability $nativeExitAvailable $nativeExit
 [Console]::WriteLine('COMPLETED');exit 0
}catch{
 if($Action -eq 'controller' -and $ControllerStage -in @('auth','cancel-fixtures','cancel','cancel-result','exec','source-recheck')){
  [Console]::Error.WriteLine('P03_CONTROLLER_STAGE='+$ControllerStage)
  $exitMatch=[regex]::Match($_.Exception.Message,'(?:controller exit mismatch|console CLI readiness failed):([0-9]{1,10}|-1)')
  if($exitMatch.Success){[Console]::Error.WriteLine('P03_CONTROLLER_EXIT='+$exitMatch.Groups[1].Value)}
  foreach($label in @('parent redirected streams unavailable','parent redirected streams restoration failed','console CLI readiness failed','console CLI readiness timeout','console attachment unavailable','console cancellation event failed','console CLI cancellation did not join','controller start failed','controller wait failed','controller exit mismatch','controller raw mismatch','controller PTY mismatch','controller cancellation result invalid','controller cancellation bytes invalid','controller execution result invalid')){if($_.Exception.Message.Contains($label)){[Console]::Error.WriteLine('P03_CONTROLLER_FAILURE='+$label);break}}
 }
 $known=@('native profile invalid','native profile identity mismatch','native tool path invalid','native tool root invalid','native tool boundary invalid','native tool owner invalid','native tool selection invalid','native Go version invalid','native profile tools missing','native tool changed','helper OpenSSH unavailable','controller handshake failed','controller output invalid','controller error output','source changed','controller fixture identity changed','controller fixture reparse invalid','controller fixture permissions invalid')
 if($known -contains $_.Exception.Message){[Console]::Error.WriteLine('native staging failed: '+$_.Exception.Message)}else{[Console]::Error.WriteLine('native staging failed')}
 exit 1
}
