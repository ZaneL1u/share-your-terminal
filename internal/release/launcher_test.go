package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestTrustedLauncher(t *testing.T) {
	p, _ := testPolicy(t)
	s := []byte("exit 0\n")
	h := sha256.Sum256(s)
	p.ScriptSHA256 = hex.EncodeToString(h[:])
	for _, os := range []string{"darwin", "linux", "windows"} {
		line, e := TrustedLauncher(s, "https://release.example/1.2.3/bootstrap", p, os)
		if e != nil || strings.Contains(line, "\n") || !strings.Contains(line, p.ScriptSHA256) {
			t.Fatal(os, e)
		}
		if os == "windows" && !strings.Contains(line, "AllowAutoRedirect=$false") {
			t.Fatal("redirect")
		}
	}
	for _, u := range []string{"http://release.example/x", "https://user:password@release.example/x", "https://release.example/x?hash=1", "https://release.example/x#f", "https://release.example/'"} {
		if _, e := TrustedLauncher(s, u, p, "darwin"); e == nil {
			t.Fatal("unsafe source", u)
		}
	}
	if _, e := TrustedLauncher([]byte("bad"), "https://release.example/x", p, "darwin"); e == nil {
		t.Fatal("pin mismatch")
	}
}
func TestRenderBootstrap(t *testing.T) {
	p, _ := testPolicy(t)
	s, e := RenderBootstrap([]byte("@@PUBLISHER@@ @@VERSION@@ @@OS@@ @@ARCH@@ @@ASSET@@ @@MODULUS@@ @@EXPONENT@@"), p, Expectation{"1.2.3-test", "windows", "amd64", "syt.exe"})
	if e != nil || strings.Contains(string(s), "@@") {
		t.Fatal(e)
	}
	if _, e = RenderBootstrap([]byte("@@UNKNOWN@@"), p, Expectation{"1.2.3-test", "windows", "amd64", "syt.exe"}); e == nil {
		t.Fatal("unknown template marker")
	}
}

func TestWindowsDirectoryProtectionSource(t *testing.T) {
	p, _ := testPolicy(t)
	script := []byte("exit 0\n")
	hash := sha256.Sum256(script)
	p.ScriptSHA256 = hex.EncodeToString(hash[:])
	line, e := TrustedLauncher(script, "https://release.example/bootstrap", p, "windows")
	if e != nil {
		t.Fatal(e)
	}
	for _, term := range []string{"SetOwner($sid)", "SetAccessRuleProtection($true,$false)", "CreateDirectory($Path,$acl)", "FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo($Path)),$acl)", "FileSystemAclExtensions]::GetAccessControl((New-Object IO.DirectoryInfo($Path)))", "$PSVersionTable.PSEdition -eq 'Desktop'", "release ACL primitive unavailable", "AreAccessRulesProtected", "GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid.Value", "ReparsePoint", "$rules.Count -ne 1", "$rule.IsInherited", "$rule.IdentityReference.Value -cne $sid.Value", "try{New-SytExecutionDirectory $d; $owned=$true", "if($owned){Assert-SytExecutionDirectory $d; Remove-Item"} {
		if !strings.Contains(line, term) {
			t.Fatal("missing protected directory boundary", term)
		}
	}
	if strings.Contains(line, "CreateDirectory($d)|") || strings.Contains(line, "Set-Acl") {
		t.Fatal("inherited creation or delayed ACL protection")
	}
	if strings.Index(line, "try{New-SytExecutionDirectory $d;") >= strings.Index(line, "$r=[Net.HttpWebRequest]") {
		t.Fatal("network access before protected creation")
	}
	if strings.LastIndex(line, "Assert-SytExecutionDirectory $d; $item=") >= strings.Index(line, "& $f @args") {
		t.Fatal("directory check after execution")
	}
	// This native subcase exists only on the OS where it actually executes. Source
	// assertions above do not represent Windows DACL verification on other hosts.
	if runtime.GOOS == "windows" {
		shells := []string{"powershell.exe"}
		if _, e := exec.LookPath("pwsh.exe"); e == nil {
			shells = append(shells, "pwsh.exe")
		} else {
			t.Log("PS7 native directory proof unavailable; T006 must test PS5.1 and PS7 separately")
		}
		for _, shell := range shells {
			t.Run("native-protected-create-and-negative-DACL-"+shell, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "execution")
				path := filepath.Join(t.TempDir(), "directory-test.ps1")
				ps := "$ErrorActionPreference='Stop'; " + windowsDirectoryFunctions() + "$d='" + strings.ReplaceAll(dir, "'", "''") + "'; New-SytExecutionDirectory $d; try { Assert-SytExecutionDirectory $d; $refused=$false; try { New-SytExecutionDirectory $d } catch { $refused=$true }; if(-not $refused){throw 'existing directory accepted'}; $unsafe=Get-SytDirectorySecurity $d; $everyone=New-Object Security.Principal.SecurityIdentifier('S-1-1-0'); $allow=New-Object Security.AccessControl.FileSystemAccessRule($everyone,[Security.AccessControl.FileSystemRights]::Read,[Security.AccessControl.AccessControlType]::Allow); $unsafe.AddAccessRule($allow); if($PSVersionTable.PSEdition -eq 'Desktop'){[IO.Directory]::SetAccessControl($d,$unsafe)}else{[IO.FileSystemAclExtensions]::SetAccessControl((New-Object IO.DirectoryInfo($d)),$unsafe)}; $refused=$false; try { Assert-SytExecutionDirectory $d } catch { $refused=$true }; if(-not $refused){throw 'permissive DACL accepted'}; $restored=Get-SytDirectorySecurity $d; $restored.PurgeAccessRules($everyone); if($PSVersionTable.PSEdition -eq 'Desktop'){[IO.Directory]::SetAccessControl($d,$restored)}else{[IO.FileSystemAclExtensions]::SetAccessControl((New-Object IO.DirectoryInfo($d)),$restored)}; Assert-SytExecutionDirectory $d } finally {Remove-Item -LiteralPath $d -Recurse -Force}"
				if e := os.WriteFile(path, []byte(ps), 0600); e != nil {
					t.Fatal(e)
				}
				out, e := exec.Command(shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", path).CombinedOutput()
				if e != nil {
					t.Fatalf("native directory test: %v %s", e, out)
				}
			})
		}
	}
}

func TestWindowsLauncherCompletedResultBoundary(t *testing.T) {
	p, _ := testPolicy(t)
	script := []byte("exit 19\n")
	hash := sha256.Sum256(script)
	p.ScriptSHA256 = hex.EncodeToString(hash[:])
	line, e := TrustedLauncher(script, "https://release.example/bootstrap", p, "windows")
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(line, "if(-not $?)") {
		t.Fatal("legitimate nonzero conflated with trust failure")
	}
	before := strings.Index(line, "$global:LASTEXITCODE=$null; & $f @args;")
	capture := strings.Index(line, "$result=$global:LASTEXITCODE; if($result -isnot [int])")
	cleanup := strings.LastIndex(line, "Remove-Item -LiteralPath $d -Recurse -Force")
	exit := strings.LastIndex(line, "exit $result")
	handoff := strings.Index(line, "$ProgressPreference=$sytLauncherProgress; $global:LASTEXITCODE")
	cleanupEntry := strings.Index(line, "$sytLauncherCleanupProgress=$ProgressPreference;try{$ProgressPreference='SilentlyContinue'")
	cleanupRestore := strings.Index(line, "finally{$ProgressPreference=$sytLauncherCleanupProgress}")
	if handoff < 0 || handoff >= before || cleanupEntry <= capture || cleanupEntry >= cleanup || cleanupRestore <= cleanup || cleanupRestore >= exit {
		t.Fatal("caller handoff and cleanup preference scopes are not separated")
	}
	if before < 0 || capture <= before || cleanup <= capture || exit <= cleanup {
		t.Fatal("status must be explicit, captured before cleanup and exited after cleanup")
	}
}

func TestGeneratedLauncherCompletedResult(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	} // Windows actual generated entry is mandatory in the source-bound P05 native root.
	p, _ := testPolicy(t)
	dir := t.TempDir()
	tools := filepath.Join(dir, "tools")
	if e := os.Mkdir(tools, 0700); e != nil {
		t.Fatal(e)
	}
	payloadPath := filepath.Join(dir, "payload")
	curl := []byte("#!/bin/sh\nset -eu\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = --output ]; then shift; output=$1; fi; shift; done\ncp \"$SYT_TEST_PAYLOAD\" \"$output\"\nprintf 200\n")
	if e := os.WriteFile(filepath.Join(tools, "curl"), curl, 0700); e != nil {
		t.Fatal(e)
	}
	for _, code := range []int{0, 3, 19} {
		payload := []byte("printf OUT;printf ERR >&2;exit " + strconv.Itoa(code) + "\n")
		if e := os.WriteFile(payloadPath, payload, 0600); e != nil {
			t.Fatal(e)
		}
		hash := sha256.Sum256(payload)
		p.ScriptSHA256 = hex.EncodeToString(hash[:])
		line, e := TrustedLauncher(payload, "https://release.example/bootstrap", p, runtime.GOOS)
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command("/bin/sh", "-c", line)
		cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"), "SYT_TEST_PAYLOAD="+payloadPath)
		var out, stderr bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		actual := 0
		if e := cmd.Run(); e != nil {
			exit, ok := e.(*exec.ExitError)
			if !ok {
				t.Fatal(e)
			}
			actual = exit.ExitCode()
		}
		if actual != code || out.String() != "OUT" || stderr.String() != "ERR" {
			t.Fatal("generated launcher lost completed status or independent output")
		}
	}
}
