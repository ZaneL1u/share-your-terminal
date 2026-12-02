//go:build windows

package native_test

import (
	"context"
	"encoding/json"
	"os/exec"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/tests/native/p08proof"
)

func p08NativeSecurity(t *testing.T) p08proof.Security {
	t.Helper()
	const script = p08proof.WindowsProbe
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", p05Encoded(script))
	cmd.Env = p05Environment()
	out, e := cmd.Output()
	if e != nil || len(out) > 4096 {
		t.Fatal("actual Windows security environment probe unavailable", e)
	}
	var s p08proof.Security
	if json.Unmarshal(out, &s) != nil || s.Realtime != "on" || !s.Elevated || s.OSVersion == "" || s.DefenderEngine == "" || s.DefenderDefinitions == "" {
		t.Fatal("Windows default ON/effective-token environment invalid")
	}
	s.Raw = string(out)
	s.ProbeSource = script
	s.ProbeSHA256 = p05Hash([]byte(script))
	s.Observed = time.Now().UTC().Format(time.RFC3339Nano)
	return s
}

func p08DeniedDirectory(t *testing.T, path string) {
	t.Helper()
	script := `$ErrorActionPreference='Stop';$d=` + p05Quote(path) + `;[IO.Directory]::CreateDirectory($d)|Out-Null;$acl=Get-Acl -LiteralPath $d;$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;$r=New-Object Security.AccessControl.FileSystemAccessRule($sid,'WriteData,AppendData','Deny');$acl.AddAccessRule($r);Set-Acl -LiteralPath $d -AclObject $acl`
	cmd := exec.CommandContext(t.Context(), "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", p05Encoded(p08proof.QuietProbe(script)))
	if b, e := cmd.CombinedOutput(); e != nil || len(b) != 0 {
		t.Fatal("native temporary directory deny ACL failed")
	}
	t.Cleanup(func() {
		script := `$ErrorActionPreference='Stop';$d=` + p05Quote(path) + `;$acl=Get-Acl -LiteralPath $d;$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;$acl.Access|Where-Object{$_.AccessControlType -eq 'Deny'}|ForEach-Object{$acl.RemoveAccessRuleSpecific($_)};Set-Acl -LiteralPath $d -AclObject $acl`
		cmd := exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", p05Encoded(p08proof.QuietProbe(script)))
		if cmd.Run() != nil {
			t.Error("native temporary ACL cleanup failed")
		}
	})
}
