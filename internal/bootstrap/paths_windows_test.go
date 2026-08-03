package bootstrap

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"golang.org/x/sys/windows"
)

// No tests run in parallel: owner fixtures use an existing elevated token's
// restore privilege on a temporary impersonation token, never machine policy.
func windowsTestSID(t *testing.T) string {
	t.Helper()
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		t.Fatal(e)
	}
	return u.User.Sid.String()
}

func windowsTokenPrivileges(t *testing.T, token windows.Token) []byte {
	t.Helper()
	var n uint32
	_ = windows.GetTokenInformation(token, windows.TokenPrivileges, nil, 0, &n)
	if n == 0 {
		t.Fatal("token privilege setup length")
	}
	b := make([]byte, n)
	if e := windows.GetTokenInformation(token, windows.TokenPrivileges, &b[0], n, &n); e != nil {
		t.Fatal(e)
	}
	return b[:n]
}

func windowsFixtureOwner(t *testing.T, path, owner string) {
	t.Helper()
	processBefore := windowsTokenPrivileges(t, windows.GetCurrentProcessToken())
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if e := windows.ImpersonateSelf(windows.SecurityImpersonation); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := windows.RevertToSelf(); e != nil {
			t.Error("restore impersonation:", e)
		}
		if !bytes.Equal(processBefore, windowsTokenPrivileges(t, windows.GetCurrentProcessToken())) {
			t.Error("process token privileges changed")
		}
	}()
	var token windows.Token
	if e := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY|windows.TOKEN_ADJUST_PRIVILEGES, true, &token); e != nil {
		t.Fatal(e)
	}
	defer token.Close()
	name, _ := windows.UTF16PtrFromString("SeRestorePrivilege")
	var luid windows.LUID
	if e := windows.LookupPrivilegeValue(nil, name, &luid); e != nil {
		t.Fatal(e)
	}
	original := windowsTokenPrivileges(t, token)
	privileges := (*windows.Tokenprivileges)(unsafe.Pointer(&original[0]))
	found := false
	for _, p := range privileges.AllPrivileges() {
		if p.Luid == luid {
			found = true
		}
	}
	if !found {
		t.Fatal("owner fixture requires existing SeRestorePrivilege; only elevated-token evidence")
	}
	state := windows.Tokenprivileges{PrivilegeCount: 1}
	state.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	var previous windows.Tokenprivileges
	var n uint32
	if e := windows.AdjustTokenPrivileges(token, false, &state, uint32(unsafe.Sizeof(previous)), &previous, &n); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := windows.AdjustTokenPrivileges(token, false, &previous, 0, nil, nil); e != nil {
			t.Error("restore privilege:", e)
		}
		if !bytes.Equal(original, windowsTokenPrivileges(t, token)) {
			t.Error("thread token privilege restoration failed")
		}
	}()
	sid, e := windows.StringToSid(owner)
	if e != nil {
		t.Fatal(e)
	}
	if e = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, sid, nil, nil, nil); e != nil {
		t.Fatal("owner fixture setup:", e)
	}
}

// Each fixture checks the actual descriptor and file identity after applying
// the ACL. A setup error is a failure, never a rejection assertion or a skip.
func windowsACLFixture(t *testing.T, owner, extra string, protected bool) (string, os.FileInfo) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "acl-fixture")
	if e := controller.PrivateDirectory(path); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	before, e := f.Stat()
	ce := f.Close()
	if e != nil || ce != nil {
		t.Fatal("fixture identity setup", e, ce)
	}
	user := windowsTestSID(t)
	flags := ""
	if protected {
		flags = "P"
	}
	sd, e := windows.SecurityDescriptorFromString("O:" + user + "D:" + flags + "(A;;FA;;;" + user + ")" + extra)
	if e != nil {
		t.Fatal("fixture descriptor:", e)
	}
	acl, _, e := sd.DACL()
	if e != nil {
		t.Fatal(e)
	}
	if strings.HasPrefix(extra, "(XA;") {
		windowsRequireCallbackACE(t, acl)
	}
	security := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if protected {
		security = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if e = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, security, nil, nil, acl, nil); e != nil {
		t.Fatal("fixture ACL setup:", e)
	}
	if owner != user {
		// Register restoration before changing the owner, including setup failure.
		t.Cleanup(func() { windowsFixtureOwner(t, path, user) })
		windowsFixtureOwner(t, path, owner)
	}
	actual, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		t.Fatal(e)
	}
	actualOwner, _, e := actual.Owner()
	if e != nil || actualOwner.String() != owner {
		t.Fatal("fixture owner was not applied")
	}
	control, _, e := actual.Control()
	if e != nil || (control&windows.SE_DACL_PROTECTED != 0) != protected {
		t.Fatal("fixture DACL protection was not applied")
	}
	actualACL, _, e := actual.DACL()
	if e != nil || actualACL == nil {
		t.Fatal("fixture actual DACL")
	}
	if strings.HasPrefix(extra, "(XA;") {
		windowsRequireCallbackACE(t, actualACL)
	}
	// Protected descriptors cannot gain inherited ACEs; compare each actual ACE.
	if protected {
		if actualACL.AceCount != acl.AceCount {
			t.Fatal("fixture ACE count mismatch")
		}
		for i := uint32(0); i < uint32(acl.AceCount); i++ {
			var want, got *windows.ACCESS_ALLOWED_ACE
			if windows.GetAce(acl, i, &want) != nil || windows.GetAce(actualACL, i, &got) != nil {
				t.Fatal("fixture ACE read")
			}
			wb := unsafe.Slice((*byte)(unsafe.Pointer(want)), int(want.Header.AceSize))
			gb := unsafe.Slice((*byte)(unsafe.Pointer(got)), int(got.Header.AceSize))
			if !bytes.Equal(wb, gb) {
				t.Fatal("fixture ACE differs from requested mask/type/flags/SID")
			}
		}
	}
	now, e := os.Lstat(path)
	if e != nil || !os.SameFile(before, now) {
		t.Fatal("fixture identity changed")
	}
	return path, now
}

// ACCESS_ALLOWED_CALLBACK_ACE_TYPE is 0x9 in WinNT.h. Unlike an OA ACE
// without an object GUID, a conditional XA ACE cannot normalize to type 0.
// Require the actual effective callback type and payload before testing policy.
func windowsRequireCallbackACE(t *testing.T, acl *windows.ACL) {
	t.Helper()
	found := 0
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if e := windows.GetAce(acl, i, &ace); e != nil {
			t.Fatal("callback fixture ACE read:", e)
		}
		if ace.Header.AceType != 0x9 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Header.AceFlags != 0 || ace.Mask != 0x1 || !sid.IsWellKnown(windows.WinWorldSid) || int(ace.Header.AceSize) <= 8+sid.Len() {
			t.Fatal("conditional callback fixture type/mask/effective flags/SID/payload mismatch")
		}
		found++
	}
	if found != 1 {
		t.Fatal("conditional callback fixture must contain exactly one actual effective type-0x9 ACE")
	}
}

type windowsPSEngine struct{ name, path, version, edition string }

func windowsPSEngines(t *testing.T) []windowsPSEngine {
	t.Helper()
	if os.Getenv("SYT_T007_NATIVE") != "1" {
		t.Skip("T007 native ACL/PowerShell matrix requires explicit SYT_T007_NATIVE=1; baseline skip is not native evidence")
	}
	ps7 := os.Getenv("SYT_T007_PS7")
	if !filepath.IsAbs(ps7) {
		t.Fatal("SYT_T007_PS7 must name the coordinator-verified profile-bound PS7 executable")
	}
	for _, pair := range [][2]string{{ps7, "SYT_T007_PS7_SHA256"}, {os.Getenv("SYT_T007_BOOTSTRAP"), "SYT_T007_BOOTSTRAP_SHA256"}} {
		data, e := os.ReadFile(pair[0])
		if e != nil {
			t.Fatal("verified input:", e)
		}
		digest := sha256.Sum256(data)
		if len(os.Getenv(pair[1])) != 64 || hex.EncodeToString(digest[:]) != os.Getenv(pair[1]) {
			t.Fatal("verified input digest mismatch:", pair[1])
		}
	}
	v := os.Getenv("SYT_T007_PS7_VERSION")
	if !strings.HasPrefix(v, "7.") {
		t.Fatal("SYT_T007_PS7_VERSION requires exact verified version")
	}
	return []windowsPSEngine{{"PS51", filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "5.1", "Desktop"}, {"PS7", ps7, v, "Core"}}
}

func windowsPSAssert(t *testing.T, engine windowsPSEngine, path string, accept bool) {
	t.Helper()
	// Parse and invoke the actual source function ASTs. Do not execute its release
	// entrypoint and do not duplicate the policy in a test implementation.
	script := `$ErrorActionPreference='Stop'
 $ProgressPreference='SilentlyContinue'
 if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){throw 'language mode'}
 if($PSVersionTable.PSEdition -cne $env:SYT_T007_EDITION){throw 'edition mismatch'}
 $v=$PSVersionTable.PSVersion.ToString()
 if($env:SYT_T007_EDITION -ceq 'Desktop'){if($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'version mismatch'}}elseif($v -cne $env:SYT_T007_VERSION){throw 'version mismatch'}
 $tokens=$null;$errors=$null
 $ast=[Management.Automation.Language.Parser]::ParseFile($env:SYT_T007_BOOTSTRAP,[ref]$tokens,[ref]$errors)
 if($errors.Count){throw 'source parse failed'}
 $names=@('Assert-SytDirectory','New-SytDirectory','Assert-SytFile')
 foreach($name in $names){
  $defs=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
  if($defs.Count -ne 1){throw 'zero or duplicate actual functions'}
  . ([ScriptBlock]::Create($defs[0].Extent.Text))
 }
 if($env:SYT_T007_CREATE -ceq 'true'){New-SytDirectory $env:SYT_T007_PATH}
 $rejected=$false
 try{if($env:SYT_T007_KIND -ceq 'file'){Assert-SytFile $env:SYT_T007_PATH}else{Assert-SytDirectory $env:SYT_T007_PATH}}catch{
  if($_.Exception.Message -notlike 'bootstrap *rejected'){throw}
  $rejected=$true
 }
 if($rejected -eq ($env:SYT_T007_ACCEPT -ceq 'true')){throw 'boundary result mismatch'}
 Write-Output ('syt-acl-ok '+$PSVersionTable.PSEdition+' '+$v)
 `
	units := utf16.Encode([]rune(script))
	raw := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[i*2:], u)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, engine.path, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(raw))
	kind, create := "directory", false
	if st, e := os.Lstat(path); e == nil && !st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
		kind = "file"
	} else if os.IsNotExist(e) && accept {
		create = true
	}
	cmd.Env = append(os.Environ(), "SYT_T007_KIND="+kind, "SYT_T007_CREATE="+fmt.Sprint(create), "SYT_T007_PATH="+path, "SYT_T007_ACCEPT="+fmt.Sprint(accept), "SYT_T007_EDITION="+engine.edition, "SYT_T007_VERSION="+engine.version)
	// PS5.1 writes module-loading CLIXML progress to stderr even on success.
	// Keep actual stdout assertions independent; nonzero status still fails and
	// diagnostics include stderr without treating progress as the success marker.
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, e := cmd.Output()
	marker := strings.TrimSuffix(strings.TrimSuffix(string(out), "\n"), "\r")
	fields := strings.Split(marker, " ")
	validMarker := len(fields) == 3 && fields[0] == "syt-acl-ok" && fields[1] == engine.edition
	if validMarker {
		if engine.edition == "Core" {
			validMarker = fields[2] == engine.version
		} else {
			validMarker, _ = regexp.MatchString(`^5\.1\.[0-9]+\.[0-9]+$`, fields[2])
		}
	}
	if e != nil || !validMarker {
		t.Fatalf("actual %s boundary invocation failed: %v stdout=%s stderr=%s", engine.name, e, out, stderr.Bytes())
	}
	t.Logf("actual %s function outcome: %s", engine.name, marker)
}

// Parent and cache directory ACLs are not trust inputs (2026-12-06 user
// decision): real profiles carry extra ACEs, old SIDs and redirected drives.
// The ancestor walk and the bootstrap script accept every such directory; only
// entries syt itself owns inside the cache keep the strict Go private check.
func TestWindowsDirectoryACLsDoNotBlock(t *testing.T) {
	engines := windowsPSEngines(t)
	user := windowsTestSID(t)
	const installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	cases := []struct {
		name, owner, extra string
		protected, private bool
	}{
		{"add-subdirectory-only", user, "(A;;0x4;;;WD)", true, false},
		{"read-only", user, "(A;;FR;;;WD)", true, false},
		{"everyone-write-data", user, "(A;;0x2;;;WD)", true, false},
		{"everyone-full-control", user, "(A;;FA;;;WD)", true, false},
		{"authenticated-users-modify", user, "(A;OICI;0x1301bf;;;AU)", true, false},
		{"stale-account-full-control", user, "(A;;FA;;;S-1-5-21-111111111-222222222-333333333-4444)", true, false},
		{"unknown-owner", "S-1-5-21-111111111-222222222-333333333-4444", "", true, false},
		{"callback-ace", user, "(XA;;0x1;;;WD;(Member_of {SID(S-1-1-0)}))", true, false},
		{"trustedinstaller-owner", installer, "", true, false},
		{"private-current-protected", user, "", true, true},
		{"unprotected", user, "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, info := windowsACLFixture(t, tc.owner, tc.extra, tc.protected)
			t.Run("Go", func(t *testing.T) {
				if e := checkAncestors(path); e != nil {
					t.Fatalf("ancestor walk rejected a plain directory: %v", e)
				}
				if e := checkPath(path, info); (e == nil) != tc.private {
					t.Fatalf("owned cache entry accepted=%t: %v", tc.private, e)
				}
			})
			for _, engine := range engines {
				t.Run(engine.name, func(t *testing.T) { windowsPSAssert(t, engine, path, true) })
			}
		})
	}
}

// A junction anywhere above the cache (moved AppData) is followed; the cache
// entries themselves must still not be reparse points.
func TestWindowsReparseBoundaries(t *testing.T) {
	engines := windowsPSEngines(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "junction")
	if e := controller.PrivateDirectory(target); e != nil {
		t.Fatal(e)
	}
	out, e := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target).CombinedOutput()
	if e != nil {
		t.Fatalf("junction setup failed: %v %s", e, out)
	}
	t.Cleanup(func() {
		if e := os.Remove(link); e != nil {
			t.Error("junction cleanup:", e)
		}
	})
	p, e := windows.UTF16PtrFromString(link)
	if e != nil {
		t.Fatal(e)
	}
	attrs, e := windows.GetFileAttributes(p)
	if e != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		t.Fatal("junction fixture is not a real reparse point")
	}
	st, e := os.Lstat(link)
	if e != nil {
		t.Fatal(e)
	}
	if checkPath(link, st) == nil {
		t.Fatal("reparse cache entry accepted")
	}
	if e = checkAncestors(filepath.Join(link)); e != nil {
		t.Fatal("redirected ancestor rejected:", e)
	}
	for _, engine := range engines {
		t.Run(engine.name, func(t *testing.T) { windowsPSAssert(t, engine, link, false) })
	}
}

func TestWindowsSystemAncestorsColdAcquire(t *testing.T) {
	cache, e := os.UserCacheDir()
	if e != nil {
		t.Fatal(e)
	}
	if e = checkAncestors(cache); e != nil {
		t.Fatal("standard system ancestor chain:", e)
	}
	// A cold owned root beneath the standard per-user cache, never modify ancestors.
	parent, e := os.MkdirTemp(cache, "syt-acl-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := os.RemoveAll(parent); e != nil {
			t.Error("owned cache fixture cleanup:", e)
		}
	})
	root := filepath.Join(parent, "cold")
	data := []byte("synthetic verified Windows asset")
	m := manifestForBytes("syt.exe", data, data)
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	policy := release.PublisherPolicy{Publisher: m.Publisher, Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	want := release.Expectation{Version: m.Version, OS: m.OS, Arch: m.Arch, Asset: m.Asset}
	raw, e := m.Encode()
	if e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum256(raw)
	sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	source := func(_ context.Context, f *os.File) error { calls++; _, e := f.Write(data); return e }
	a, e := Acquire(t.Context(), root, "cached", raw, sig, policy, want, source, 0)
	if e != nil {
		t.Fatal("actual cold Acquire:", e)
	}
	defer a.Close()
	if e = a.Check(m); e != nil {
		t.Fatal(e)
	}
	if calls != 1 {
		t.Fatal("cold asset download count")
	}
	if e = Clean(t.Context(), root); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(a.Path); e != nil {
		t.Fatal("active version removed")
	}
	b, e := Acquire(t.Context(), root, "cached", raw, sig, policy, want, source, 0)
	if e != nil {
		t.Fatal(e)
	}
	if e = b.Close(); e != nil {
		t.Fatal(e)
	}
	if calls != 1 {
		t.Fatal("verified cache downloaded twice")
	}
	if e = a.Close(); e != nil {
		t.Fatal(e)
	}
	if e = Clean(t.Context(), root); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(a.Path); !os.IsNotExist(e) {
		t.Fatal("inactive version cleanup did not complete")
	}
}

func TestWindowsPowerShellPrivateCreation(t *testing.T) {
	for _, engine := range windowsPSEngines(t) {
		t.Run(engine.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "actual-script-private")
			windowsPSAssert(t, engine, path, true)
			st, e := os.Lstat(path)
			if e != nil || checkPath(path, st) != nil || controller.CheckDirectory(path) != nil {
				t.Fatal("actual script did not create a private current-SID directory")
			}
		})
	}
}

func TestWindowsPrivateFileACLBoundaries(t *testing.T) {
	engines := windowsPSEngines(t)
	user := windowsTestSID(t)
	for _, tc := range []struct {
		name, owner, extra string
		accept             bool
	}{
		{"current-owner", user, "", true},
		{"add-subdirectory-mask", user, "(A;;0x4;;;WD)", false},
		{"trustedinstaller-ace", user, "(A;;FR;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)", false},
		{"unknown-owner", "S-1-5-21-111111111-222222222-333333333-4444", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private")
			if e := controller.PrivateDirectory(dir); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(dir, "asset")
			if e := controller.WritePrivate(path, []byte("synthetic public bytes")); e != nil {
				t.Fatal(e)
			}
			f, e := os.Open(path)
			if e != nil {
				t.Fatal(e)
			}
			before, e := f.Stat()
			ce := f.Close()
			if e != nil || ce != nil {
				t.Fatal("file fixture identity", e, ce)
			}
			sd, e := windows.SecurityDescriptorFromString("O:" + user + "D:P(A;;FA;;;" + user + ")" + tc.extra)
			if e != nil {
				t.Fatal(e)
			}
			acl, _, e := sd.DACL()
			if e != nil {
				t.Fatal(e)
			}
			if e = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); e != nil {
				t.Fatal("file ACL setup:", e)
			}
			if tc.owner != user {
				t.Cleanup(func() { windowsFixtureOwner(t, path, user) })
				windowsFixtureOwner(t, path, tc.owner)
			}
			actual, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
			if e != nil {
				t.Fatal(e)
			}
			control, _, e := actual.Control()
			if e != nil || control&windows.SE_DACL_PROTECTED == 0 {
				t.Fatal("actual private file DACL is not protected")
			}
			owner, _, e := actual.Owner()
			if e != nil || owner.String() != tc.owner {
				t.Fatal("actual file owner setup")
			}
			actualACL, _, e := actual.DACL()
			if e != nil || actualACL == nil || actualACL.AceCount != acl.AceCount {
				t.Fatal("actual file ACE count setup")
			}
			for i := uint32(0); i < uint32(acl.AceCount); i++ {
				var want, got *windows.ACCESS_ALLOWED_ACE
				if windows.GetAce(acl, i, &want) != nil || windows.GetAce(actualACL, i, &got) != nil {
					t.Fatal("file ACE read")
				}
				if !bytes.Equal(unsafe.Slice((*byte)(unsafe.Pointer(want)), int(want.Header.AceSize)), unsafe.Slice((*byte)(unsafe.Pointer(got)), int(got.Header.AceSize))) {
					t.Fatal("file ACE setup mismatch")
				}
			}
			st, e := os.Lstat(path)
			if e != nil || !os.SameFile(before, st) {
				t.Fatal("file fixture identity changed")
			}
			t.Run("Go", func(t *testing.T) {
				if e := checkPath(path, st); (e == nil) != tc.accept {
					t.Fatalf("private file accepted=%t: %v", tc.accept, e)
				}
			})
			// The bootstrap script no longer inspects file ACLs: the digest
			// check of the opened binary is the trust boundary.
			for _, engine := range engines {
				t.Run(engine.name, func(t *testing.T) { windowsPSAssert(t, engine, path, true) })
			}
		})
	}
}
