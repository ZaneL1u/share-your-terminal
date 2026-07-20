package main

import (
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"golang.org/x/sys/windows"
	"unsafe"
)

func numericUser() string                          { return "65532:65532" }
func controllerPrivateDirectory(path string) error { return controller.PrivateDirectory(path) }
func privilegeDescription() string {
	token := windows.GetCurrentProcessToken()
	var kind uint32
	var needed uint32
	if windows.GetTokenInformation(token, windows.TokenElevationType, (*byte)(unsafe.Pointer(&kind)), 4, &needed) != nil {
		return "token-unavailable"
	}
	sid, e := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if e != nil {
		return "token-unavailable"
	}
	admin, e := windows.Token(0).IsMember(sid)
	if e != nil {
		return "token-unavailable"
	}
	return fmt.Sprintf("TokenElevation=%t;TokenElevationType=%d;effective_admin=%t;ordinary_user_unverified", token.IsElevated(), kind, admin)
}
