package release

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/url"
	"strings"
)

// ClientName selects the fixed executable name for a signed release asset.
// Keep existing publishers' archive entries and verified cache paths intact.
func ClientName(asset string) string {
	if asset == Product || strings.HasPrefix(asset, Product+"-") || strings.HasPrefix(asset, Product+".") {
		return Product
	}
	return "syt"
}

// RenderBootstrap binds a reviewed script template to one explicit publisher/target.
// template must come from trusted local source, never a download or a relay.
func RenderBootstrap(template []byte, p PublisherPolicy, w Expectation) ([]byte, error) {
	if p.Validate() != nil || !ValidVersion(w.Version) || !SafeToken(w.Asset) || (w.OS != "windows" && w.OS != "darwin" && w.OS != "linux") || (w.Arch != "amd64" && w.Arch != "arm64") || len(template) > MaxManifestBytes {
		return nil, invalid
	}
	mod, exp, e := p.PublicParameters()
	if e != nil {
		return nil, e
	}
	der, e := x509.MarshalPKIXPublicKey(p.PublicKey)
	if e != nil {
		return nil, invalid
	}
	pub := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	s := strings.NewReplacer("@@CLIENT@@", ClientName(w.Asset), "@@PUBLIC_PEM@@", pub, "@@MODULUS@@", mod, "@@EXPONENT@@", exp, "@@PUBLISHER@@", p.Publisher, "@@VERSION@@", w.Version, "@@OS@@", w.OS, "@@ARCH@@", w.Arch, "@@ASSET@@", w.Asset).Replace(string(template))
	if strings.Contains(s, "@@") || len(s) > MaxManifestBytes {
		return nil, invalid
	}
	return []byte(s), nil
}
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

// windowsDirectoryFunctions is trusted source for PS5.1 and Windows PS7.
// Framework and FileSystemAclExtensions APIs apply the DACL at creation,
// before any downloaded byte is written. It does not isolate hostile peers
// running as the same user. Owner and DACL are checked again before execution.
func windowsDirectoryFunctions() string {
	return "function Get-SytDirectorySecurity { param([string]$Path); if($PSVersionTable.PSEdition -eq 'Desktop'){return [IO.Directory]::GetAccessControl($Path)}; if($PSVersionTable.PSEdition -ne 'Core' -or -not ('System.IO.FileSystemAclExtensions' -as [type])){throw 'release ACL primitive unavailable'}; return [IO.FileSystemAclExtensions]::GetAccessControl((New-Object IO.DirectoryInfo($Path))) }; function Assert-SytExecutionDirectory { param([string]$Path); $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User; $item=Get-Item -LiteralPath $Path -Force; if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'release directory rejected'}; $acl=Get-SytDirectorySecurity $Path; if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid.Value -or -not $acl.AreAccessRulesProtected){throw 'release directory rejected'}; $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]); if($rules.Count -ne 1){throw 'release directory rejected'}; $rule=$rules[0]; if($rule.IsInherited -or $rule.IdentityReference.Value -cne $sid.Value -or $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl -or $rule.InheritanceFlags -ne ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit) -or $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None){throw 'release directory rejected'} }; function New-SytExecutionDirectory { param([string]$Path); if(Test-Path -LiteralPath $Path){throw 'release directory already exists'}; $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User; $acl=New-Object Security.AccessControl.DirectorySecurity; $acl.SetOwner($sid); $acl.SetAccessRuleProtection($true,$false); $rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow); $acl.AddAccessRule($rule); if($PSVersionTable.PSEdition -eq 'Desktop'){[IO.Directory]::CreateDirectory($Path,$acl)|Out-Null}else{if($PSVersionTable.PSEdition -ne 'Core' -or -not ('System.IO.FileSystemAclExtensions' -as [type])){throw 'release ACL primitive unavailable'}; [IO.FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo($Path)),$acl)}; Assert-SytExecutionDirectory $Path }; "
}

// TrustedLauncher produces one line from independent policy and reviewed local
// script bytes. It has no production default and never fetches its own hash.
// Downloads reject all redirects and are limited to 64 KiB; missing native tools
// fail closed. The command's provenance must be authenticated outside the relay.
func TrustedLauncher(script []byte, source string, p PublisherPolicy, os string) (string, error) {
	if p.Validate() != nil || len(script) == 0 || len(script) > MaxManifestBytes {
		return "", invalid
	}
	sum := sha256.Sum256(script)
	if hex.EncodeToString(sum[:]) != p.ScriptSHA256 {
		return "", invalid
	}
	u, e := url.Parse(source)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(source, "\r\n'\\") || len(source) > 2048 {
		return "", invalid
	}
	if os == "windows" {
		// HttpWebRequest is present in PS5.1; read bounded data, never evaluate response text.
		ps := "$ErrorActionPreference='Stop'; $sytLauncherProgress=$ProgressPreference; try{$ProgressPreference='SilentlyContinue'; if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){throw 'release trust rejected'}; " + windowsDirectoryFunctions() + "$d=Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N')); $owned=$false; try{New-SytExecutionDirectory $d; $owned=$true; $f=Join-Path $d 'bootstrap.ps1'; $r=[Net.HttpWebRequest]::Create('" + source + "'); $r.AllowAutoRedirect=$false; $r.Timeout=60000; $r.ReadWriteTimeout=60000; $s=$r.GetResponse(); try{if([int]$s.StatusCode -ne 200 -or $s.ContentLength -gt 65536){throw 'release trust rejected'}; $i=$s.GetResponseStream(); $o=[IO.File]::Open($f,[IO.FileMode]::CreateNew); try{$b=New-Object byte[] 4096; $n=0; while(($c=$i.Read($b,0,$b.Length)) -gt 0){$n+=$c; if($n -gt 65536){throw 'release trust rejected'}; $o.Write($b,0,$c)}}finally{$o.Dispose();$i.Dispose()}}finally{$s.Dispose()}; if((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne '" + p.ScriptSHA256 + "'){throw 'release trust rejected'}; Assert-SytExecutionDirectory $d; $item=Get-Item -LiteralPath $f -Force; if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'release script rejected'}; $ProgressPreference=$sytLauncherProgress; $global:LASTEXITCODE=$null; & $f @args; $result=$global:LASTEXITCODE; if($result -isnot [int]){throw 'trusted bootstrap result unavailable'}}finally{$sytLauncherCleanupProgress=$ProgressPreference;try{$ProgressPreference='SilentlyContinue';if($owned){Assert-SytExecutionDirectory $d; Remove-Item -LiteralPath $d -Recurse -Force}}finally{$ProgressPreference=$sytLauncherCleanupProgress}}; exit $result}finally{$ProgressPreference=$sytLauncherProgress}"
		return "& { " + ps + " }", nil
	}
	if os != "darwin" && os != "linux" {
		return "", invalid
	}
	hash := "sha256sum"
	if os == "darwin" {
		hash = "/usr/bin/shasum -a 256"
	}
	sh := "set -eu; umask 077; d=$(mktemp -d); trap 'rm -rf \"$d\"' EXIT HUP INT TERM; status=$(curl --fail --silent --show-error --proto '=https' --max-redirs 0 --max-time 60 --max-filesize 65536 --write-out '%{http_code}' --output \"$d/bootstrap\" " + quote(source) + "); [ \"$status\" = 200 ]; [ \"$(wc -c < \"$d/bootstrap\")\" -le 65536 ]; h=$(" + hash + " \"$d/bootstrap\"); [ \"${h%% *}\" = " + quote(p.ScriptSHA256) + " ]; /bin/sh \"$d/bootstrap\" \"$@\""
	return "/bin/sh -c " + quote(sh) + " sh", nil
}
