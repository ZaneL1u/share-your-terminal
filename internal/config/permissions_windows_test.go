//go:build windows

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"golang.org/x/sys/windows"
)

func setTestDACL(t *testing.T, path, extra string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")" + extra)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

// Inspect the actual descriptor returned by Windows. The inherited tests create
// children after changing the parent ACL; they never manufacture an ID flag.
func requireEffectiveACE(t *testing.T, path string, sid *windows.SID, inherited bool) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		t.Fatal("missing DACL", err)
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err = windows.GetAce(acl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		actualSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if actualSID.Equals(sid) && ace.Mask != 0 && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 && (ace.Header.AceFlags&windows.INHERITED_ACE != 0) == inherited {
			t.Logf("effective allow ACE: sid=%s mask=%#x flags=%#x inherited=%t descriptor=%s", sid.String(), ace.Mask, ace.Header.AceFlags, inherited, sd.String())
			return
		}
	}
	t.Fatalf("required effective allow ACE absent (inherited=%t): %s", inherited, sd.String())
}

func TestWindowsPrivateFixtureInheritance(t *testing.T) {
	_, _, path, _ := fixture(t, Overrides{})
	temp, err := (OSStore{}).CreateTemp(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if err = temp.Close(); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct{ name, path string }{{"config", path}, {"lock", path + ".lock"}, {"temporary", temp.Name()}} {
		t.Run(entry.name, func(t *testing.T) {
			requireEffectiveACE(t, entry.path, user.User.Sid, true)
			if _, err := secureDescriptor(entry.path); err != nil {
				t.Fatal("private inherited permissions rejected", err)
			}
		})
	}
}

func TestWindowsUnsafePermissions(t *testing.T) {
	for _, kind := range []string{"directory", "file"} {
		for _, inherited := range []bool{false, true} {
			name := "broad-allow"
			if inherited {
				name = "inherited-non-whitelisted-allow"
			}
			t.Run(kind+"/"+name, func(t *testing.T) {
				dir := privateDirectory(t)
				sidText := "S-1-1-0" // Everyone: a broad explicit allow.
				if inherited {
					sidText = "S-1-5-32-545"
				} // Builtin Users is not whitelisted.
				sid, err := windows.StringToSid(sidText)
				if err != nil {
					t.Fatal(err)
				}
				if inherited {
					flags := "OIIO"
					if kind == "directory" {
						flags = "CIIO"
					}
					setTestDACL(t, dir, "(A;"+flags+";FR;;;"+sidText+")")
					// The parent's extra ACE is inherit-only and cannot itself cause rejection.
					if err = checkDirectory(dir); err != nil {
						t.Fatal("inherit-only parent rejected", err)
					}
					if kind == "directory" {
						dir = filepath.Join(dir, "child")
						if err = os.Mkdir(dir, 0700); err != nil {
							t.Fatal(err)
						}
					}
				}
				path := filepath.Join(dir, "config.toml")
				data, err := Encode(Defaults())
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				target := path
				if kind == "directory" {
					target = dir
				}
				if !inherited {
					setTestDACL(t, target, "(A;;FR;;;"+sidText+")")
				}
				requireEffectiveACE(t, target, sid, inherited)
				if kind == "directory" {
					if err = checkDirectory(dir); err == nil {
						t.Fatal("unsafe directory accepted")
					}
				} else {
					if err = checkDirectory(dir); err != nil {
						t.Fatal("file rejection masked by directory", err)
					}
					if _, _, err = (OSStore{}).Read(path); !errors.Is(err, pe.New(pe.ConfigIO)) {
						t.Fatal("unsafe file accepted", err)
					}
				}
				if kind == "file" {
					// Keep the sidecar private so Open must reach the bad config.
					if err = os.WriteFile(path+".lock", nil, 0600); err != nil {
						t.Fatal(err)
					}
					setTestDACL(t, path+".lock", "")
				}
				if _, err = Open(context.Background(), path, Overrides{}, nil); !errors.Is(err, pe.New(pe.ConfigIO)) {
					t.Fatal("Open accepted unsafe permissions", err)
				}
			})
		}
	}
}

func makeUnsafeFile(t *testing.T, path string) {
	t.Helper()
	setTestDACL(t, path, "(A;;FR;;;WD)")
	sid, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	requireEffectiveACE(t, path, sid, false)
}
