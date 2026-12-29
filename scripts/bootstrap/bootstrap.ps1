param([string]$Manifest, [string]$Signature, [string]$Archive, [string]$Binary,
 [string]$BaseURL, [ValidateSet('cached','ephemeral')][string]$Mode='cached', [string]$Cache='auto', [string[]]$Arguments=@(),
 [switch]$ShowProgress)
$ErrorActionPreference='Stop'
$sytStartupProgress=$ProgressPreference
try {
$ProgressPreference='SilentlyContinue'
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'release trust rejected' }
function Verify-SytManifest {param([string]$Manifest,[string]$Signature)
foreach ($path in @($Manifest,$Signature)) {
 $item=Get-Item -LiteralPath $path -Force
 if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'release trust rejected' }
}
if ((Get-Item -LiteralPath $Manifest).Length -gt 65536 -or (Get-Item -LiteralPath $Signature).Length -ne 384) { throw 'release trust rejected' }
$data=[IO.File]::ReadAllBytes($Manifest); $sig=[IO.File]::ReadAllBytes($Signature)
$cp=New-Object Security.Cryptography.CspParameters
$cp.ProviderType=24
$cp.Flags=[Security.Cryptography.CspProviderFlags]::CreateEphemeralKey
$rsa=New-Object Security.Cryptography.RSACryptoServiceProvider($cp)
$rsa.PersistKeyInCsp=$false
$sha=[Security.Cryptography.SHA256]::Create()
try {
 $parameters=New-Object Security.Cryptography.RSAParameters
 $parameters.Modulus=[Convert]::FromBase64String('@@MODULUS@@')
 $parameters.Exponent=[Convert]::FromBase64String('@@EXPONENT@@')
 $rsa.ImportParameters($parameters)
 if (-not $rsa.VerifyData($data,$sha,$sig)) { throw 'release trust rejected' }
} finally { $sha.Dispose(); $rsa.Dispose() }
foreach ($b in $data) { if (($b -lt 32 -and $b -ne 10) -or $b -gt 126) { throw 'release trust rejected' } }
$lines=[Text.Encoding]::ASCII.GetString($data).Split([char]10)
if ($lines.Length -ne 12 -or $lines[11] -cne '') { throw 'release trust rejected' }
$keys=@('schema','product','publisher','version','os','arch','asset','size','sha256','binary_size','binary_sha256')
$values=@()
for ($i=0;$i -lt 11;$i++) {
 $prefix=$keys[$i]+'='
 if (-not $lines[$i].StartsWith($prefix,[StringComparison]::Ordinal)) { throw 'release trust rejected' }
 $values+= $lines[$i].Substring($prefix.Length)
}
$fixed=@('1','share-your-terminal','@@PUBLISHER@@','@@VERSION@@','@@OS@@','@@ARCH@@','@@ASSET@@')
for ($i=0;$i -lt 7;$i++) { if ($values[$i] -cne $fixed[$i]) { throw 'release trust rejected' } }
foreach ($i in @(7,9)) { if ($values[$i] -cnotmatch '^[1-9][0-9]{0,9}$' -or [int64]$values[$i] -gt 1073741824) { throw 'release trust rejected' } }
foreach ($i in @(8,10)) { if ($values[$i] -cnotmatch '^[0-9a-f]{64}$') { throw 'release trust rejected' } }
if ('@@ASSET@@' -cnotmatch '\.(tar\.gz|tgz|zip)$' -and ($values[7] -cne $values[9] -or $values[8] -cne $values[10])) { throw 'release trust rejected' }
return ,$values
}
function Assert-SytBinary {param([string]$Path,[int64]$Size,[string]$Hash)
 $item=Get-Item -LiteralPath $Path -Force
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne $Size -or (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Hash){throw 'release trust rejected'}
}

# Integrity comes from the signed manifest and the SHA-256 check made while the
# binary is held open without write/delete sharing. Directory ownership and ACLs
# are not trust inputs: user profiles routinely carry extra ACEs (old SIDs,
# redirected drives, vendor tools) and rejecting them only locks users out.
function Assert-SytDirectory {param([string]$Path)
 $item=Get-Item -LiteralPath $Path -Force
 if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'bootstrap path rejected'}
}
function New-SytDirectory {param([string]$Path)
 if(Test-Path -LiteralPath $Path){throw 'bootstrap path exists'}
 $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
 $acl=New-Object Security.AccessControl.DirectorySecurity
 $acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false)
 $rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
 $acl.AddAccessRule($rule)
 if($PSVersionTable.PSEdition -eq 'Desktop'){[IO.Directory]::CreateDirectory($Path,$acl)|Out-Null}else{if(-not ('System.IO.FileSystemAclExtensions' -as [type])){throw 'release ACL primitive unavailable'};[IO.FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo($Path)),$acl)}
 Assert-SytDirectory $Path
}
# Only /win opts in. Keep redirected streams exact and avoid PowerShell 5.1
# serializing progress records as CLIXML under -EncodedCommand.
$sytInteractive=$ShowProgress -and -not [Console]::IsErrorRedirected -and -not [Console]::IsOutputRedirected
function Write-SytStatus {param([string]$Message)
 if($sytInteractive){[Console]::Error.WriteLine('Share Your Terminal: '+$Message)}
}
function Write-SytBar {param([int64]$Received,[int64]$Total)
 $percent=[int][Math]::Floor(100.0*$Received/$Total)
 $filled=[int][Math]::Floor($percent/5)
 $bar=('#' * $filled).PadRight(20,'-')
 [Console]::Error.Write(("`rShare Your Terminal: Downloading [{0}] {1,3}% {2:F2} / {3:F2} MB" -f $bar,$percent,($Received/1000000),($Total/1000000)))
}
function Get-SytDownload {param([string]$URL,[string]$Path,[int64]$Max,[switch]$Asset)
 $u=New-Object Uri($URL)
 if($u.Scheme -cne 'https' -or $u.UserInfo -or $u.Query -or $u.Fragment){throw 'bootstrap URL rejected'}
 # Only the asset has an exact total from the verified manifest.
 $showBar=$Asset -and $sytInteractive
 for($attempt=1;$attempt -le 3;$attempt++){
  if($attempt -gt 1){Write-SytStatus "Retrying download ($attempt/3)..."}
  $r=[Net.HttpWebRequest]::Create($u);$r.AllowAutoRedirect=$false;$r.Timeout=60000;$r.ReadWriteTimeout=60000
  $response=$null;$input=$null;$output=$null;$created=$false;$retry=$false;$failure=$null
  try {
   if($showBar){Write-SytBar 0 $Max;$refresh=[Diagnostics.Stopwatch]::StartNew()}
   $response=$r.GetResponse()
   if([int]$response.StatusCode -ne 200 -or $response.ContentLength -gt $Max){throw 'bootstrap download rejected'}
   $input=$response.GetResponseStream();$output=New-SytFile $Path;$created=$true
   $b=New-Object byte[] 8192;$n=0
   while($true){
    try{$c=$input.Read($b,0,$b.Length)}catch [IO.IOException]{$retry=$true;throw}
    if($c -eq 0){break};$n+=$c;if($n -gt $Max){throw 'bootstrap download rejected'};$output.Write($b,0,$c)
    if($showBar -and $n -lt $Max -and $refresh.ElapsedMilliseconds -ge 100){Write-SytBar $n $Max;$refresh.Restart()}
   }
   if($n -lt 1 -or ($response.ContentLength -ge 0 -and $n -ne $response.ContentLength)){$retry=$true;throw 'bootstrap download truncated'}
   $output.Flush($true)
   if($showBar){Write-SytBar $n $Max}
  }catch {
   $failure=$_
   $e=$_.Exception
   if($e.InnerException -is [Net.WebException]){$e=$e.InnerException}
   if($e -is [Net.WebException]){
    if($e.Status -in @([Net.WebExceptionStatus]::Timeout,[Net.WebExceptionStatus]::ConnectFailure,[Net.WebExceptionStatus]::ConnectionClosed,[Net.WebExceptionStatus]::ReceiveFailure,[Net.WebExceptionStatus]::SendFailure,[Net.WebExceptionStatus]::NameResolutionFailure)){$retry=$true}
    elseif($e.Status -eq [Net.WebExceptionStatus]::ProtocolError -and $e.Response -and [int]$e.Response.StatusCode -ge 500 -and [int]$e.Response.StatusCode -le 599){$retry=$true}
    if($e.Response){$e.Response.Dispose()}
   }
  }finally{
   if($output){$output.Dispose()};if($input){$input.Dispose()};if($response){$response.Dispose()};$r.Abort()
   if($showBar){[Console]::Error.WriteLine()}
  }
  if(-not $failure){return}
  if($created){Assert-SytFile $Path;[IO.File]::Delete($Path)}
  if(-not $retry -or $attempt -eq 3){throw 'bootstrap download rejected'}
  Start-Sleep -Milliseconds (100*$attempt)
 }
}

if(-not $BaseURL){
 $v=Verify-SytManifest $Manifest $Signature
 Assert-SytBinary $Archive ([int64]$v[7]) $v[8]
 Assert-SytBinary $Binary ([int64]$v[9]) $v[10]
 Write-Output 'release verified'
 return
}
if('@@OS@@' -cne 'windows' -or [Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT){throw 'bootstrap target rejected'}
$arch=if($env:PROCESSOR_ARCHITEW6432){$env:PROCESSOR_ARCHITEW6432}else{$env:PROCESSOR_ARCHITECTURE}
$arch=if($arch -eq 'AMD64'){'amd64'}elseif($arch -eq 'ARM64'){'arm64'}else{throw 'bootstrap architecture rejected'}
if($arch -cne '@@ARCH@@'){throw 'bootstrap architecture rejected'}
if($Cache -eq 'auto'){$Cache=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'share-your-terminal'}
if(-not [IO.Path]::IsPathRooted($Cache)){throw 'bootstrap path rejected'}
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class SytBootstrapLocks {
 // Console membership is independent of redirected standard handles and
 // whether the attached console has a visible window. This never allocates,
 // attaches to or detaches a console; unexpected API failures fail closed.
 [DllImport("kernel32.dll",SetLastError=true)] private static extern uint GetConsoleProcessList([Out] uint[] processes,uint count);
 public static bool HasConsole() {
  uint[] processes=new uint[1];
  if(GetConsoleProcessList(processes,1)!=0)return true;
  int error=Marshal.GetLastWin32Error();
  if(error==6)return false; // ERROR_INVALID_HANDLE: no attached console.
  throw new System.ComponentModel.Win32Exception(error);
 }
 // ProcessStartInfo without redirects omits STARTF_USESTDHANDLES on both
 // supported .NET runtimes. With no console, that does not preserve caller
 // pipes. Pass native duplicates explicitly; the handle list excludes every
 // unrelated parent handle. No stream copying or console allocation occurs.
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] private struct StartupInfo {
  public uint Size; public string Reserved,Desktop,Title; public uint X,Y,XSize,YSize,XChars,YChars,Fill,Flags;
  public ushort Show,ReservedSize; public IntPtr ReservedData,Input,Output,Error;
 }
 [StructLayout(LayoutKind.Sequential)] private struct StartupInfoEx {public StartupInfo Info;public IntPtr Attributes;}
 [StructLayout(LayoutKind.Sequential)] private struct ProcessInfo {public IntPtr Process,Thread;public uint PID,TID;}
 [DllImport("kernel32.dll",SetLastError=true)] private static extern IntPtr GetStdHandle(int kind);
 [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
 [DllImport("kernel32.dll",SetLastError=true)] private static extern bool DuplicateHandle(IntPtr from,IntPtr handle,IntPtr to,out IntPtr duplicate,uint access,bool inherit,uint options);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,uint flags,ref UIntPtr size);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,UIntPtr attribute,IntPtr value,UIntPtr size,IntPtr previous,IntPtr returned);
 [DllImport("kernel32.dll")] private static extern void DeleteProcThreadAttributeList(IntPtr list);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] private static extern bool CreateProcess(string application,System.Text.StringBuilder command,IntPtr processSecurity,IntPtr threadSecurity,bool inherit,uint flags,IntPtr environment,string directory,ref StartupInfoEx startup,out ProcessInfo info);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern bool CloseHandle(IntPtr handle);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern bool GetExitCodeProcess(IntPtr handle,out uint code);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern bool TerminateProcess(IntPtr handle,uint code);
 private static Exception NativeError(){return new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());}
 public sealed class HeadlessProcess : IDisposable {
  private IntPtr handle;
  internal HeadlessProcess(IntPtr process){handle=process;}
  private IntPtr Handle {get{if(handle==IntPtr.Zero)throw new ObjectDisposedException("owned native process");return handle;}}
  public bool WaitForExit(int milliseconds){if(milliseconds<0)throw new ArgumentOutOfRangeException("milliseconds");uint result=WaitForSingleObject(Handle,(uint)milliseconds);if(result==0)return true;if(result==258)return false;throw NativeError();}
  public bool HasExited {get{return WaitForExit(0);}}
  public int ExitCode {get{if(!HasExited)throw new InvalidOperationException("owned native process still running");uint code;if(!GetExitCodeProcess(Handle,out code))throw NativeError();return unchecked((int)code);}}
  public void Kill(){if(!HasExited&&!TerminateProcess(Handle,1)){Exception error=NativeError();if(!HasExited)throw error;}}
  public void Dispose(){IntPtr owned=System.Threading.Interlocked.Exchange(ref handle,IntPtr.Zero);if(owned!=IntPtr.Zero&&!CloseHandle(owned))throw NativeError();}
 }
 public static HeadlessProcess StartHeadless(string binary,string arguments) {
  ProcessInfo child=new ProcessInfo();
  try {
   StartupInfoEx startup=new StartupInfoEx();startup.Info.Flags=0x100; // STARTF_USESTDHANDLES.
   IntPtr[] duplicates=new IntPtr[3];IntPtr attributes=IntPtr.Zero,values=IntPtr.Zero;bool initialized=false;
   try {
    IntPtr[] inherited=new IntPtr[3];int count=0;
    for(int i=0;i<3;i++){
     IntPtr original=GetStdHandle(-10-i),mapped=original;
     if(original!=IntPtr.Zero&&original!=new IntPtr(-1)){
      if(!DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),out mapped,0,true,2))throw NativeError();
      duplicates[i]=mapped;inherited[count++]=mapped;
     }
     if(i==0)startup.Info.Input=mapped;else if(i==1)startup.Info.Output=mapped;else startup.Info.Error=mapped;
    }
    // A caller already proved to lack a console must not give this Go child
    // an interactive console. Detach only this newly created child; existing
    // foreground callers use the ordinary inherited-console branch below.
    uint flags=0x00000008; // DETACHED_PROCESS, with explicit native standard handles.
    startup.Info.Size=(uint)Marshal.SizeOf(typeof(StartupInfo));
    if(count!=0){
     UIntPtr size=UIntPtr.Zero;
     if(InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size)||Marshal.GetLastWin32Error()!=122||size.ToUInt64()==0||size.ToUInt64()>65536)throw NativeError();
     attributes=Marshal.AllocHGlobal((int)size.ToUInt64());
     if(!InitializeProcThreadAttributeList(attributes,1,0,ref size))throw NativeError();initialized=true;
     values=Marshal.AllocHGlobal(count*IntPtr.Size);for(int i=0;i<count;i++)Marshal.WriteIntPtr(values,i*IntPtr.Size,inherited[i]);
     if(!UpdateProcThreadAttribute(attributes,0,new UIntPtr(0x00020002),values,new UIntPtr((uint)(count*IntPtr.Size)),IntPtr.Zero,IntPtr.Zero))throw NativeError();
     startup.Attributes=attributes;startup.Info.Size=(uint)Marshal.SizeOf(typeof(StartupInfoEx));flags|=0x00080000;
    }
    string command=Arguments(new string[]{binary});if(arguments.Length!=0)command+=" "+arguments;
    if(!CreateProcess(binary,new System.Text.StringBuilder(command),IntPtr.Zero,IntPtr.Zero,count!=0,flags,IntPtr.Zero,null,ref startup,out child))throw NativeError();
   }finally{
    int closeError=0;
    foreach(IntPtr duplicate in duplicates){if(duplicate!=IntPtr.Zero&&!CloseHandle(duplicate)&&closeError==0)closeError=Marshal.GetLastWin32Error();}
    if(initialized)DeleteProcThreadAttributeList(attributes);if(attributes!=IntPtr.Zero)Marshal.FreeHGlobal(attributes);if(values!=IntPtr.Zero)Marshal.FreeHGlobal(values);
    if(closeError!=0)throw new System.ComponentModel.Win32Exception(closeError);
   }
   if(!CloseHandle(child.Thread))throw NativeError();child.Thread=IntPtr.Zero;
   HeadlessProcess result=new HeadlessProcess(child.Process);child.Process=IntPtr.Zero;return result;
  }catch{
   try{if(child.Process!=IntPtr.Zero&&WaitForSingleObject(child.Process,0)!=0){if(!TerminateProcess(child.Process,1)&&WaitForSingleObject(child.Process,0)!=0)throw NativeError();if(WaitForSingleObject(child.Process,5000)!=0)throw new InvalidOperationException("owned native startup cleanup incomplete");}}
   finally{int closeError=0;if(child.Process!=IntPtr.Zero&&!CloseHandle(child.Process))closeError=Marshal.GetLastWin32Error();if(child.Thread!=IntPtr.Zero&&!CloseHandle(child.Thread)&&closeError==0)closeError=Marshal.GetLastWin32Error();if(closeError!=0)throw new System.ComponentModel.Win32Exception(closeError);}
   throw;
  }
 }
 // Always quote: preserve empty strings, quotes and trailing backslashes under
 // CommandLineToArgvW/Go argv rules without a shell or PowerShell conversion.
 public static string Arguments(string[] args) {
  var result=new System.Text.StringBuilder();
  foreach(string arg in args){
   if(result.Length!=0)result.Append(' ');result.Append('"');int slashes=0;
   foreach(char c in arg){
    if(c=='\\'){slashes++;continue;}
    if(c=='"'){result.Append('\\',slashes*2+1);result.Append(c);slashes=0;continue;}
    result.Append('\\',slashes);slashes=0;result.Append(c);
   }
   result.Append('\\',slashes*2);result.Append('"');
  }
  return result.ToString();
 }

 [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes {public uint Length; public IntPtr Descriptor; public int Inherit;}
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string text,uint revision,out IntPtr descriptor,out uint length);
 [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
 public static System.IO.FileStream CreatePrivate(string path,bool existing) {
  string sid;using(System.Security.Principal.WindowsIdentity identity=System.Security.Principal.WindowsIdentity.GetCurrent()){sid=identity.User.Value;}
  IntPtr descriptor=IntPtr.Zero,attributes=IntPtr.Zero;uint length;
  if(!ConvertStringSecurityDescriptorToSecurityDescriptor("O:"+sid+"D:P(A;;FA;;;"+sid+")",1,out descriptor,out length))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
  try {
   SecurityAttributes sa=new SecurityAttributes();sa.Length=(uint)Marshal.SizeOf(typeof(SecurityAttributes));sa.Descriptor=descriptor;
   attributes=Marshal.AllocHGlobal((int)sa.Length);Marshal.StructureToPtr(sa,attributes,false);
   Microsoft.Win32.SafeHandles.SafeFileHandle h=CreateFile(path,0xC0000000,3,attributes,existing?4u:1u,0x00200080,IntPtr.Zero);
   if(h.IsInvalid){h.Dispose();throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());}
   try{return new System.IO.FileStream(h,System.IO.FileAccess.ReadWrite);}catch{h.Dispose();throw;}
  }finally{if(attributes!=IntPtr.Zero)Marshal.FreeHGlobal(attributes);LocalFree(descriptor);}
 }

 [StructLayout(LayoutKind.Sequential)] public struct Overlapped {public UIntPtr Internal,InternalHigh; public uint Offset,OffsetHigh;public IntPtr Event;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool LockFileEx(IntPtr h,uint flags,uint reserved,uint low,uint high,ref Overlapped o);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool UnlockFileEx(IntPtr h,uint reserved,uint low,uint high,ref Overlapped o);
}
'@
function Assert-SytFile {param([string]$Path)
 $i=Get-Item -LiteralPath $Path -Force
 if($i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'bootstrap file rejected'}
}
function New-SytFile {param([string]$Path,[bool]$Existing=$false)
 return [SytBootstrapLocks]::CreatePrivate($Path,$Existing)
}
function Copy-SytFile {param([string]$From,[string]$To)
 $i=[IO.File]::OpenRead($From);$o=$null
 try{$o=New-SytFile $To;$i.CopyTo($o);$o.Flush($true)}finally{if($o){$o.Dispose()};$i.Dispose()}
}
function Write-SytMetadata {param([string]$Path,[string]$Text)
 $o=New-SytFile $Path
 try{$b=[Text.Encoding]::ASCII.GetBytes($Text);$o.Write($b,0,$b.Length);$o.Flush($true)}finally{$o.Dispose()}
}
function Open-SytLock {param([string]$Path,[bool]$Exclusive)
 if(Test-Path -LiteralPath $Path){Assert-SytFile $Path}
 $f=New-SytFile $Path $true
 try{
 Assert-SytFile $Path
 $o=New-Object SytBootstrapLocks+Overlapped
 $flags=if($Exclusive){3}else{1}
 $waiting=$false
  while(-not [SytBootstrapLocks]::LockFileEx($f.SafeFileHandle.DangerousGetHandle(),$flags,0,1,0,[ref]$o)){
   if([Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 33){throw 'bootstrap lock failed'}
   if(-not $waiting){Write-SytStatus 'Waiting for the cache lock...';$waiting=$true}
   Start-Sleep -Milliseconds 100
  }
 }catch{$f.Dispose();throw}

 return $f
}
$run=Join-Path ([IO.Path]::GetTempPath()) ('syt-'+[Guid]::NewGuid().ToString('N'))
New-SytDirectory $run
$download=$null;$lease=$null;$stage=$null;$activeBinary=$null;$result=1
$child=$null;$childStarted=$false
# The cache only saves a download. Any problem with it (unexpected entry,
# permissions changed by other software, a stale lock file) degrades to a
# one-off run in the private temporary directory instead of failing.
function Enter-SytCache {
 try{
  if(-not (Test-Path -LiteralPath $Cache)){New-SytDirectory $Cache}
  Assert-SytDirectory $Cache
  return Open-SytLock (Join-Path $Cache '.download.lock') $true
 }catch{return $null}
}
function Remove-SytVersion {param([string]$Path)
 try{
  $i=Get-Item -LiteralPath $Path -Force
  if(-not $i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)){return $false}
  Remove-Item -LiteralPath $Path -Recurse -Force
  return -not (Test-Path -LiteralPath $Path)
 }catch{return $false}
}
try {
 $download=Enter-SytCache
 if(-not $download){$Cache=$null;$Mode='ephemeral'}
 $Manifest=Join-Path $run 'manifest';$Signature=Join-Path $run 'signature'
 Write-SytStatus 'Fetching release manifest...'
 Get-SytDownload ($BaseURL.TrimEnd('/')+'/manifest') $Manifest 65536
 Write-SytStatus 'Fetching and verifying signature...'
 Get-SytDownload ($BaseURL.TrimEnd('/')+'/signature') $Signature 384
 $v=Verify-SytManifest $Manifest $Signature
 $key='@@PUBLISHER@@-@@VERSION@@-@@OS@@-@@ARCH@@-'+$v[10]
 $version=if($Cache){Join-Path $Cache $key}else{$null}
 $Binary=if($version){Join-Path $version '@@CLIENT@@.exe'}else{$null}
 $reuse=$false
 if($Mode -eq 'cached' -and (Test-Path -LiteralPath $version)){
  Write-SytStatus 'Checking cached client...'
  try{Assert-SytDirectory $version;Assert-SytBinary $Binary ([int64]$v[9]) $v[10];$reuse=$true}
  catch{if(-not (Remove-SytVersion $version)){$Mode='ephemeral'}}
 }
 if($reuse){
  Write-SytStatus 'Using verified cache.'
 }else{
  if($Mode -eq 'ephemeral'){Write-SytStatus 'Running without a persistent cache.'}
  $Archive=Join-Path $run 'asset'
  Get-SytDownload ($BaseURL.TrimEnd('/')+'/@@ASSET@@') $Archive ([int64]$v[7]) -Asset
  Write-SytStatus 'Verifying and preparing client...'
  Assert-SytBinary $Archive ([int64]$v[7]) $v[8]
  $Binary=Join-Path $run '@@CLIENT@@.exe'
  if('@@ASSET@@' -match '\.zip$'){
   Add-Type -AssemblyName System.IO.Compression.FileSystem
   $zip=[IO.Compression.ZipFile]::OpenRead($Archive)
   try {if($zip.Entries.Count -ne 1 -or $zip.Entries[0].FullName -cne '@@CLIENT@@.exe' -or $zip.Entries[0].Length -ne [int64]$v[9] -or (($zip.Entries[0].ExternalAttributes -shr 16) -band 61440) -notin @(0,32768)){throw 'bootstrap archive rejected'}
    $i=$zip.Entries[0].Open();$o=New-SytFile $Binary
    try {$b=New-Object byte[] 8192;$n=0;while(($c=$i.Read($b,0,$b.Length)) -gt 0){$n+=$c;if($n -gt [int64]$v[9]){throw 'bootstrap extraction rejected'};$o.Write($b,0,$c)};$o.Flush($true)}finally{$i.Dispose();$o.Dispose()}
   }finally{$zip.Dispose()}
  }elseif('@@ASSET@@' -match '\.(tar\.gz|tgz)$'){throw 'bootstrap unsupported Windows archive'}else{Copy-SytFile $Archive $Binary}
  Assert-SytBinary $Binary ([int64]$v[9]) $v[10]
  if($Mode -eq 'cached'){
   $stage=Join-Path $Cache ('.stage-'+[Guid]::NewGuid().ToString('N'));New-SytDirectory $stage
   Copy-SytFile $Binary (Join-Path $stage '@@CLIENT@@.exe')
   Copy-SytFile $Manifest (Join-Path $stage 'manifest')
   Copy-SytFile $Signature (Join-Path $stage 'signature')
   Write-SytMetadata (Join-Path $stage 'owner') "syt-cache-v1`n"
   [IO.Directory]::Move($stage,$version);$stage=$null;$Binary=Join-Path $version '@@CLIENT@@.exe'
  }
 }
 if($Mode -eq 'cached'){$lease=Open-SytLock (Join-Path $version '.active.lock') $false}else{$lease=Open-SytLock (Join-Path $run '.active.lock') $false}
 Assert-SytFile $Binary
 $activeBinary=[IO.File]::Open($Binary,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 Assert-SytBinary $Binary ([int64]$v[9]) $v[10]
 if($download){$download.Dispose();$download=$null}
 if($Cache -and $Arguments.Count -gt 0 -and $Arguments[0] -ceq 'host'){
  $found=$false
  for($i=1;$i -lt $Arguments.Count;$i++){
   if($Arguments[$i] -ceq '--cache-dir'){$i++;if($i -ge $Arguments.Count -or $Arguments[$i] -cne $Cache){throw 'bootstrap cache option rejected'};$found=$true}
   elseif($Arguments[$i].StartsWith('--cache-dir=',[StringComparison]::Ordinal)){if($Arguments[$i].Substring(12) -cne $Cache){throw 'bootstrap cache option rejected'};$found=$true}
  }
  if(-not $found){$Arguments+=('--cache-dir='+$Cache)}
 }
 # Inherit native stdin/stdout/stderr and the foreground console. PS5.1's
 # native-command pipeline can serialize stderr; no PowerShell streams or
 # error preferences participate in this invocation.
 $hasConsole=[SytBootstrapLocks]::HasConsole()
 $nativeArguments=[SytBootstrapLocks]::Arguments($Arguments)
 # Hand native execution the caller's original progress preference. No native
 # output passes through PowerShell streams or progress suppression.
 $ProgressPreference=$sytStartupProgress
 Write-SytStatus 'Starting client...'
 if($hasConsole){
  $start=New-Object Diagnostics.ProcessStartInfo
  $start.FileName=$Binary
  $start.UseShellExecute=$false
  $start.Arguments=$nativeArguments
  $child=New-Object Diagnostics.Process
  $child.StartInfo=$start
  if(-not $child.Start()){throw 'bootstrap process start failed'}
 }else{
  $child=[SytBootstrapLocks]::StartHeadless($Binary,$nativeArguments)
 }
 $childStarted=$true
 # Bounded polling gives PowerShell a cancellation boundary while the child
 # retains normal console Ctrl+C handling. There is no session time limit.
 while(-not $child.WaitForExit(100)){}
 $result=$child.ExitCode
}finally{
 $sytCleanupProgress=$ProgressPreference
 try {
 $ProgressPreference='SilentlyContinue'
 # Join the owned native child before releasing its binary and active lease,
 # including when the PowerShell pipeline is canceled during the wait.
 try{if($child){
  try{if($childStarted -and -not $child.HasExited){$child.Kill();if(-not $child.WaitForExit(5000)){throw 'bootstrap process cleanup incomplete'}}}finally{$child.Dispose()}
 }}finally{
 if($activeBinary){$activeBinary.Dispose()};if($lease){$lease.Dispose()};if($download){$download.Dispose()}
 if($stage){Assert-SytDirectory $stage;Remove-Item -LiteralPath $stage -Recurse -Force}
 Assert-SytDirectory $run
 try{Remove-Item -LiteralPath $run -Recurse -Force}catch{Write-Error 'bootstrap cleanup incomplete';$result=1}
 }
 }finally{$ProgressPreference=$sytCleanupProgress}
}
exit $result

}finally{$ProgressPreference=$sytStartupProgress}
