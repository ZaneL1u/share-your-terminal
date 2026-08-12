package controller

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestP02WindowsPrivateSharingRetry(t *testing.T) {
	for _, kind := range []string{"file-stat", "directory-remove"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private")
			if err := PrivateDirectory(dir); err != nil {
				t.Fatal(err)
			}
			path := dir
			var root *os.Root
			access := uint32(windows.GENERIC_READ)
			share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE)
			flags := uint32(windows.FILE_FLAG_BACKUP_SEMANTICS)
			if kind == "file-stat" {
				path = filepath.Join(dir, "trace")
				if err := WritePrivate(path, []byte("synthetic")); err != nil {
					t.Fatal(err)
				}
				var err error
				root, err = os.OpenRoot(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer root.Close()
				access = windows.GENERIC_WRITE
				share = 0
				flags = 0
			}
			name, _ := windows.UTF16PtrFromString(path)
			handle, err := windows.CreateFile(name, access, share, nil, windows.OPEN_EXISTING, flags, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if handle != 0 {
					windows.CloseHandle(handle)
				}
			}()
			attempts := 0
			err = retryPrivateSharing(func() error {
				attempts++
				var err error
				if root != nil {
					_, err = root.Lstat("trace")
				} else {
					err = os.Remove(path)
				}
				if attempts == 1 {
					if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
						t.Fatalf("fixture did not hold a sharing conflict: %v", err)
					}
					if closeErr := windows.CloseHandle(handle); closeErr != nil {
						t.Fatal(closeErr)
					}
					handle = 0
				}
				return err
			})
			if err != nil || attempts != 2 {
				t.Fatalf("sharing conflict did not retry exactly once: attempts=%d error=%v", attempts, err)
			}
			if root != nil {
				b, err := ReadPrivate(path, 64)
				if err != nil || string(b) != "synthetic" {
					t.Fatal("read retry changed content or protections")
				}
			} else if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("owned directory retained")
			}
		})
	}
}

func TestP02WindowsPrivateSharingDeadlineAndErrors(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := PrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	name, _ := windows.UTF16PtrFromString(dir)
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	now := time.Now()
	attempts := 0
	err = retryPrivateSharingUntil(func() error { attempts++; return os.Remove(dir) }, now.Add(3*time.Millisecond), func() time.Time { return now }, func(d time.Duration) { now = now.Add(d) })
	if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || attempts != 4 {
		t.Fatal("persistent conflict did not stop at total deadline", attempts, err)
	}
	if _, err = os.Stat(dir); err != nil {
		t.Fatal("blocked directory removed")
	}
	attempts = 0
	err = retryPrivateSharing(func() error { attempts++; return windows.ERROR_ACCESS_DENIED })
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) || attempts != 1 {
		t.Fatal("non-sharing failure retried or changed")
	}
}

func TestP02WindowsPrivateRemovalRefusesReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private")
	if err := PrivateDirectory(path); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	original, err := f.Stat()
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(path, path+"-original"); err != nil {
		t.Fatal(err)
	}
	if err = PrivateDirectory(path); err != nil {
		t.Fatal(err)
	}
	if removePrivateDirectory(path, original) == nil {
		t.Fatal("replacement removed")
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatal("replacement not preserved")
	}
}
