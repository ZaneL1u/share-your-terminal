package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"golang.org/x/sys/windows"
	"os"
	"testing"
	"time"
	"unsafe"
)

func TestP02WindowsIssuerSecurity(t *testing.T) {
	a := testAuthority(t, 2)
	var suffix [12]byte
	rand.Read(suffix[:])
	name := `\\.\pipe\syt-native-` + hex.EncodeToString(suffix[:])
	issuer, e := StartIssuer(context.Background(), name, a)
	if e != nil {
		t.Fatal(e)
	}
	defer issuer.Close()
	p, _ := windows.UTF16PtrFromString(name)
	h, e := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if e != nil {
		t.Fatal(e)
	}
	sd, e := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		windows.CloseHandle(h)
		t.Fatal(e)
	}
	control, _, e := sd.Control()
	if e != nil || control&windows.SE_DACL_PROTECTED == 0 {
		windows.CloseHandle(h)
		t.Fatal("pipe DACL not protected")
	}
	owner, _, _ := sd.Owner()
	user, _ := windows.GetCurrentProcessToken().GetTokenUser()
	if !owner.Equals(user.User.Sid) {
		windows.CloseHandle(h)
		t.Fatal("pipe owner is not current user")
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount != 1 {
		windows.CloseHandle(h)
		t.Fatal("unexpected pipe ACEs")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if windows.GetAce(acl, 0, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(user.User.Sid) {
		windows.CloseHandle(h)
		t.Fatal("pipe not current-user only")
	}
	windows.CloseHandle(h)
	if !sameProcessUser(uint32(os.Getpid())) || sameProcessUser(^uint32(0)) {
		t.Fatal("peer process token verification")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	issuer.Close()
	select {
	case <-issuer.done:
	case <-ctx.Done():
		t.Fatal("issuer join")
	}
	for _, bad := range []string{`\\remote\pipe\syt-x`, `\\.\pipe\arbitrary`, `\\.\pipe\syt-a\b`} {
		if pipeName(bad) {
			t.Fatal("nonlocal pipe accepted")
		}
	}
}
