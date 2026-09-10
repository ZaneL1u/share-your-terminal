package transfer

import (
	"bytes"
	"context"
	"errors"
	"github.com/pkg/sftp"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWindowsNativePath(t *testing.T) {
	for _, p := range []string{"C:/Users/space 文件", "/C:/Users/space 文件", "C:/start/C:/Users/space 文件"} {
		if nativePath(p) != `C:\Users\space 文件` {
			t.Fatal("drive path conversion")
		}
	}
}

func TestRejectAmbientDriveAndDevices(t *testing.T) {
	for _, p := range []string{"C:relative", "C:", "//./pipe/name", "//?/GLOBALROOT/device/name"} {
		if validateWirePath(p) == nil {
			t.Fatal("ambient/device path accepted")
		}
	}
}

func TestP04WindowsShareDeleteIdentity(t *testing.T) {
	for _, nativeSharing := range []bool{false, true} {
		label := "stdlib"
		if nativeSharing {
			label = "delete-sharing"
		}
		t.Run(label, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "open")
			moved := filepath.Join(root, "moved")
			if os.WriteFile(path, []byte("original"), 0600) != nil {
				t.Fatal("sharing fixture creation failed")
			}
			var f *os.File
			if nativeSharing {
				var e error
				f, e = openTransferFile(path, os.O_RDWR, 0600)
				if e != nil {
					t.Fatal("production original-handle reopen failed")
				}
				flags, flagsErr := transferHandleFlags(windows.Handle(f.Fd()))
				if flagsErr != nil || flags&windows.HANDLE_FLAG_INHERIT != 0 {
					t.Fatal("reopened descriptor inherited")
				}

			} else {
				var e error
				f, e = os.OpenFile(path, os.O_RDWR, 0600)
				if e != nil {
					t.Fatal("stdlib fixture open failed")
				}
			}
			defer f.Close()
			before, e := f.Stat()
			if e != nil {
				t.Fatal("sharing original identity unavailable")
			}
			rename := os.Rename(path, moved)
			stage := "stdlib-rename"
			if nativeSharing {
				stage = "native-share-delete"
			}
			code := uint32(0)
			class := "none"
			if rename != nil {
				class = "other"
				var native syscall.Errno
				if errors.As(rename, &native) {
					class, code = "win32", uint32(native)
				}
			}
			t.Logf("P04_TRANSFER stage=%s class=%s code=%d", stage, class, code)
			if !nativeSharing {
				if code != uint32(windows.ERROR_SHARING_VIOLATION) {
					t.Fatal("stdlib native rejection differed")
				}
				got, e := os.ReadFile(path)
				if e != nil || !bytes.Equal(got, []byte("original")) {
					t.Fatal("stdlib rejected rename changed original")
				}
				return
			}
			if rename != nil {
				t.Fatal("delete-sharing rename failed")
			}
			replacement := []byte("new-path-object")
			if os.WriteFile(path, replacement, 0644) != nil {
				t.Fatal("sharing replacement creation failed")
			}
			after, e := f.Stat()
			ok := e == nil && after.Size() == 8 && os.SameFile(before, after)
			t.Logf("P04_TRANSFER stage=descriptor-stat class=state code=%d", transferStateCode(ok))
			if !ok {
				t.Fatal("original descriptor stat redirected")
			}
			if f.Truncate(4) != nil {
				t.Fatal("original descriptor truncate failed")
			}
			info, e := os.Stat(moved)
			ok = e == nil && info.Size() == 4
			t.Logf("P04_TRANSFER stage=descriptor-truncate class=state code=%d", transferStateCode(ok))
			if !ok {
				t.Fatal("original descriptor truncate redirected")
			}
			got, e := os.ReadFile(path)
			ok = e == nil && bytes.Equal(got, replacement)
			t.Logf("P04_TRANSFER stage=replacement-intact class=state code=%d", transferStateCode(ok))
			if !ok {
				t.Fatal("replacement affected by original descriptor")
			}
		})
	}
}
func transferStateCode(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestP04WindowsOpenFlagsModes(t *testing.T) {
	t.Run("create-excl-truncate-existing-identity", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "file")
		f, e := openTransferFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			t.Fatal("exclusive create failed")
		}
		if _, e = f.Write([]byte("original")); e != nil {
			f.Close()
			t.Fatal("created write failed")
		}
		before, e := f.Stat()
		f.Close()
		if e != nil {
			t.Fatal("created stat failed")
		}
		if v, e := openTransferFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600); e == nil {
			v.Close()
			t.Fatal("exclusive existing accepted")
		}
		existing, existingErr := os.Stat(path)
		contents, readErr := os.ReadFile(path)
		if existingErr != nil || readErr != nil || !os.SameFile(before, existing) || !bytes.Equal(contents, []byte("original")) {
			t.Fatal("exclusive existing changed original")
		}

		f, e = openTransferFile(path, os.O_RDWR|os.O_TRUNC, 0444)
		if e != nil {
			t.Fatal("truncate existing writable file failed")
		}
		after, e := f.Stat()
		f.Close()
		if e != nil || after.Size() != 0 || !os.SameFile(before, after) || after.Mode().Perm() != before.Mode().Perm() {
			t.Fatal("truncate replaced original identity")
		}
		if e = os.WriteFile(path, []byte("keep"), 0600); e != nil {
			t.Fatal("existing reset failed")
		}
		if e = os.Chmod(path, 0444); e != nil {
			t.Fatal("readonly fixture failed")
		}
		defer os.Chmod(path, 0600)
		if v, e := openTransferFile(path, os.O_RDWR|os.O_TRUNC, 0600); e == nil {
			v.Close()
			t.Fatal("existing readonly truncation accepted")
		}
		got, e := os.ReadFile(path)
		if e != nil || string(got) != "keep" {
			t.Fatal("existing readonly changed")
		}
	})
	t.Run("new-readonly-creation-mode", func(t *testing.T) {
		baseline := filepath.Join(t.TempDir(), "stdlib-readonly")
		defer os.Chmod(baseline, 0600)
		old, oldErr := os.OpenFile(baseline, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0444)
		if oldErr != nil {
			t.Fatal("stdlib readonly creation failed")
		}
		if _, oldErr = old.Write([]byte("created")); oldErr != nil {
			old.Close()
			t.Fatal("stdlib readonly write failed")
		}
		old.Close()
		t.Log("P04_TRANSFER stage=readonly-stdlib class=none code=0")
		path := filepath.Join(t.TempDir(), "readonly")
		defer os.Chmod(path, 0600)
		f, e := openTransferFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0444)
		if e != nil {
			var native syscall.Errno
			if errors.As(e, &native) {
				t.Logf("P04_TRANSFER stage=readonly-reopen class=win32 code=%d", uint32(native))
			}
			t.Fatal("new readonly write handle failed")
		}
		if _, e = f.Write([]byte("created")); e != nil {
			f.Close()
			t.Fatal("new readonly creation write failed")
		}
		f.Close()
		name, _ := windows.UTF16PtrFromString(path)
		attrs, e := windows.GetFileAttributes(name)
		if e != nil || attrs&windows.FILE_ATTRIBUTE_READONLY == 0 {
			t.Fatal("creation readonly mode changed")
		}
	})
	t.Run("nonregular-budget-cleanup", func(t *testing.T) {
		root := t.TempDir()
		budget, _ := NewBudget(1)
		h := &handler{ctx: context.Background(), o: Options{Budget: budget}}
		for _, path := range []string{root, "NUL"} {
			if f, e := h.open(&sftp.Request{Filepath: filepath.ToSlash(path), Flags: 1}); e == nil {
				f.Close()
				t.Fatal("nonregular opened")
			}
			if h.handles != 0 {
				t.Fatal("nonregular budget retained")
			}
		}
		path := filepath.Join(root, "file")
		if os.WriteFile(path, []byte("regular"), 0600) != nil {
			t.Fatal("regular fixture create failed")
		}
		f, e := h.open(&sftp.Request{Filepath: filepath.ToSlash(path), Flags: 1})
		if e != nil {
			t.Fatal("budget not released")
		}
		f.Close()
		if h.handles != 0 {
			t.Fatal("regular budget retained")
		}
	})
}
