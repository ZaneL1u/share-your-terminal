param([Parameter(Mandatory=$true)][string]$Script, [Parameter(Mandatory=$true)][string]$Digest, [string[]]$Arguments=@(), [hashtable]$Parameters=@{})
$ErrorActionPreference = 'Stop'
$sytLauncherProgress=$ProgressPreference
try {
$ProgressPreference='SilentlyContinue'
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'release trust rejected' }
$item = Get-Item -LiteralPath $Script -Force
if ($Digest -cnotmatch '^[0-9a-f]{64}$' -or $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 65536) { throw 'release trust rejected' }
if ((Get-FileHash -LiteralPath $Script -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Digest) { throw 'release trust rejected' }
$ProgressPreference=$sytLauncherProgress
$global:LASTEXITCODE=$null
& $Script @Parameters @Arguments
$result=$global:LASTEXITCODE
if ($result -isnot [int]) { throw 'trusted bootstrap result unavailable' }
exit $result

}finally{$ProgressPreference=$sytLauncherProgress}
