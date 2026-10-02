package main

import (
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"golang.org/x/sys/windows"
	"path/filepath"
	"testing"
	"unsafe"
)

// No Windows Chmod assertion or privilege-dependent skip can establish privacy.
func TestP07PrivateEvidenceWindowsEffectiveACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := controller.PrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "proof.json")
	if err := p07Write(path, []byte("{}")); err != nil {
		t.Fatal(err)
	}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;GR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	actual, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	applied, _, err := actual.DACL()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for n := uint32(0); n < uint32(applied.AceCount); n++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(applied, n, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE && sid.IsWellKnown(windows.WinWorldSid) && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 && ace.Mask&(windows.GENERIC_READ|windows.FILE_GENERIC_READ) != 0 {
			found = true
		}
	}
	if !found {
		t.Fatal("fixture lacks actual effective Everyone read ACE")
	}

	if _, err := p07PrivateRead(path); err == nil {
		t.Fatal("effective Everyone read accepted")
	}
}
