package controller

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"
)

func TestP02WindowsProtectedFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if e := PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	sd, e := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		t.Fatal(e)
	}
	control, _, e := sd.Control()
	if e != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("directory DACL unprotected")
	}
	owner, _, e := sd.Owner()
	user, _ := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil || !owner.Equals(user.User.Sid) {
		t.Fatal("not owned by current user")
	}
	path := filepath.Join(dir, "material")
	if e := WritePrivate(path, []byte("synthetic")); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadPrivate(path, 64); e != nil {
		t.Fatal(e)
	}
	unsafe, e := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;GR;;;WD)")
	if e != nil {
		t.Fatal(e)
	}
	acl, _, _ := unsafe.DACL()
	if e = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); e != nil {
		t.Fatal(e)
	}
	actual, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		t.Fatal(e)
	}
	actualACL, _, _ := actual.DACL()
	if actualACL.AceCount != 2 {
		t.Fatal("negative ACL not applied")
	}
	if _, e := ReadPrivate(path, 64); e == nil {
		t.Fatal("Everyone readable secret accepted")
	}
	if e := RemovePrivate(path); e == nil {
		t.Fatal("unsafe cleanup accepted")
	}
	_ = os.Remove(path)
}

func TestP02WindowsHandleProtection(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "original")
	if e := PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "new-file")
	// This fixture deliberately permits delete-sharing so a pathname replacement
	// is possible. Production os.Root.OpenFile share protections are unchanged.
	name, e := windows.UTF16PtrFromString(path)
	if e != nil {
		t.Fatal(e)
	}
	h, e := windows.CreateFile(name, windows.GENERIC_WRITE|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if e != nil {
		t.Fatal(e)
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	moved := filepath.Join(dir, "moved-file")
	if e = os.Rename(path, moved); e != nil {
		t.Fatal(e)
	}
	if e = WritePrivate(path, []byte("replacement")); e != nil {
		t.Fatal(e)
	}
	before, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		t.Fatal(e)
	}
	if e = protectFile(f); e != nil {
		t.Fatal(e)
	}
	info, e := f.Stat()
	if e != nil || checkOpenFile(f, info) != nil {
		t.Fatal("original handle protection failed", e)
	}
	after, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil || before.String() != after.String() {
		t.Fatal("replacement ACL mutated")
	}
	raw, e := ReadPrivate(path, 64)
	if e != nil || string(raw) != "replacement" {
		t.Fatal("replacement changed")
	}
}

func TestP02WindowsInheritedReadRejected(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "inherited")
	if e := PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		t.Fatal(e)
	}
	sd, e := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")(A;OICI;GR;;;WD)")
	if e != nil {
		t.Fatal(e)
	}
	acl, _, _ := sd.DACL()
	if e = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "file")
	if e = os.WriteFile(path, []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, user.User.Sid, nil, nil, nil); e != nil {
		t.Fatal(e)
	}
	actual, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		t.Fatal(e)
	}
	inherited, _, _ := actual.DACL()
	found := false
	for n := uint32(0); n < uint32(inherited.AceCount); n++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(inherited, n, &ace) != nil {
			t.Fatal("read ACE")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE && sid.IsWellKnown(windows.WinWorldSid) && ace.Mask != 0 && ace.Header.AceFlags&windows.INHERITED_ACE != 0 && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 {
			found = true
		}
	}
	if !found {
		t.Fatal("fixture did not inherit effective Everyone allow")
	}
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	if checkOpenFile(f, info) == nil {
		t.Fatal("inherited file access accepted")
	}
	if _, e = ReadPrivate(path, 64); e == nil {
		t.Fatal("unsafe inherited import accepted")
	}
}

func TestP02WindowsRunningThreadIsNotSuspendedStartup(t *testing.T) {
	// Test only this process's current thread. Resume on a running thread is a
	// no-op with previous count0, and must not signal suspended-child startup.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	thread, e := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, windows.GetCurrentThreadId())
	if e != nil {
		t.Fatal(e)
	}
	defer windows.CloseHandle(thread)
	resumed, e := resumeSuspendedThread(thread)
	if e != nil || resumed {
		t.Fatal("running thread falsely completed suspended startup", e)
	}
}

func TestP02WindowsUnverifiedJobDrainFails(t *testing.T) {
	if stopJob(windows.InvalidHandle) == nil {
		t.Fatal("failed termination/query/close reported successful drain")
	}
}

func TestPrivateEvidenceBoundsAndProductLimits(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := PrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 128<<10)
	path := filepath.Join(dir, "source.json")
	if err := WritePrivateEvidence(path, data); err != nil {
		t.Fatal(err)
	}
	if raw, err := ReadPrivateEvidence(path); err != nil || len(raw) != len(data) {
		t.Fatal("evidence bound", err)
	}
	if err := WritePrivateEvidence(filepath.Join(dir, "oversized.json"), append(data, 0)); err == nil {
		t.Fatal("128 KiB write ceiling lost")
	}
	if err := WritePrivate(filepath.Join(dir, "oversized-private"), make([]byte, MaxPrivateBytes+1)); err == nil {
		t.Fatal("private write ceiling raised")
	}
	if _, err := ReadPrivate(path, MaxPrivateBytes); err == nil {
		t.Fatal("private read ceiling raised")
	}
	if _, err := ReadPrivate(path, MaxPrivateBytes+1); err == nil {
		t.Fatal("private requested ceiling raised")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.Write([]byte{0}); err != nil || n != 1 {
		t.Fatal("oversized fixture")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateEvidence(path); err == nil {
		t.Fatal("128 KiB read ceiling lost")
	}
}

func TestPrivateEvidencePinnedIdentityAndFailureCleanup(t *testing.T) {
	for _, replacement := range []string{"unchanged", "file"} {
		t.Run(replacement, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "evidence")
			if err := PrivateDirectory(dir); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "proof.json")
			if err := WritePrivateEvidence(path, []byte("original")); err != nil {
				t.Fatal(err)
			}
			root, name, identity, err := privateRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			f, err := openPrivateRead(root, name)
			if err != nil {
				t.Fatal(err)
			}
			original, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			current, err := root.Lstat(name)
			if err != nil || !os.SameFile(original, current) {
				t.Fatal("unpinned fixture")
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			// The real read/write final boundary is invoked after a deterministic local
			// replacement. No concurrent timing or permission-dependent symlink is used.
			if replacement == "file" {
				if err := os.Rename(path, filepath.Join(dir, "moved.json")); err != nil {
					t.Fatal(err)
				}
				if err := WritePrivateEvidence(path, []byte("replacement")); err != nil {
					t.Fatal(err)
				}

			}
			current, statErr := root.Lstat(name)
			if err := privateFileUnchanged(path, identity, original, current, statErr); (err == nil) != (replacement == "unchanged") {
				t.Fatal("final identity boundary")
			}
			// This is the same cleanup called after short write/sync/close/validation
			// failure. It may remove only the originally created object in the pinned root.
			removeCreatedPrivate(root, name, original)
			if replacement == "unchanged" {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("created file not removed")
				}
			} else {
				raw, err := ReadPrivateEvidence(path)
				if err != nil || string(raw) != "replacement" {
					t.Fatal("failure cleanup removed replacement", err)
				}
			}
		})
	}
}

func TestPrivateEvidenceWindowsPermissionRevalidation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := PrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "proof.json")
	if err := WritePrivateEvidence(path, []byte("proof")); err != nil {
		t.Fatal(err)
	}
	root, name, parent, err := privateRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	f, err := openPrivateRead(root, name)
	if err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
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

	if _, err := ReadPrivateEvidence(path); err == nil {
		t.Fatal("effective Everyone evidence read accepted")
	}
	current, statErr := root.Lstat(name)
	if privateFileUnchanged(path, parent, info, current, statErr) == nil {
		t.Fatal("post-read DACL change accepted")
	}
	// Apply the same actual ACL to the parent and require both operations to fail.
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateEvidence(path); err == nil {
		t.Fatal("unsafe parent accepted")
	}
	if err := WritePrivateEvidence(filepath.Join(dir, "other.json"), nil); err == nil {
		t.Fatal("unsafe parent write accepted")
	}
}

// Windows prevents parent renames while os.Root pins the directory. Prove that
// prevention first, then release the test-owned handle to exercise stale-parent
// detection separately; the latter is not a concurrent production replacement.
func TestPrivateEvidenceWindowsDirectoryPinAndStaleParent(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "evidence")
	moved := filepath.Join(parent, "moved")
	if err := PrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "proof.json")
	if err := WritePrivateEvidence(path, []byte("original")); err != nil {
		t.Fatal(err)
	}
	root, name, identity, err := privateRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	f, err := openPrivateRead(root, name)
	if err != nil {
		t.Fatal(err)
	}
	original, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	before, err := root.Lstat(name)
	if err != nil || !os.SameFile(original, before) {
		t.Fatal("unpinned file fixture")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, moved); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatal("active directory pin did not reject rename with sharing violation", err)
	}
	currentParent, err := os.Stat(dir)
	if err != nil || !os.SameFile(identity, currentParent) {
		t.Fatal("blocked rename changed parent identity", err)
	}
	current, err := root.Lstat(name)
	if err != nil || !os.SameFile(original, current) {
		t.Fatal("blocked rename changed file identity", err)
	}
	if _, err := os.Lstat(moved); !os.IsNotExist(err) {
		t.Fatal("blocked rename created destination", err)
	}
	if raw, err := ReadPrivateEvidence(path); err != nil || string(raw) != "original" {
		t.Fatal("blocked rename changed contents", err)
	}
	if err := privateFileUnchanged(path, identity, original, current, nil); err != nil {
		t.Fatal("blocked rename invalidated protected original", err)
	}
	// Explicitly end the test's active pin before performing a legal replacement.
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal("rename after controlled root release", err)
	}
	if err := PrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateEvidence(path, []byte("replacement")); err != nil {
		t.Fatal(err)
	}
	movedRoot, err := os.OpenRoot(moved)
	if err != nil {
		t.Fatal(err)
	}
	defer movedRoot.Close()
	current, err = movedRoot.Lstat(name)
	if err != nil || !os.SameFile(original, current) {
		t.Fatal("moved original identity changed", err)
	}
	replacementParent, err := os.Stat(dir)
	if err != nil || os.SameFile(identity, replacementParent) {
		t.Fatal("fixture did not replace parent identity", err)
	}
	// The file is still the original, but its old parent identity is stale at path.
	if err := privateFileUnchanged(path, identity, original, current, nil); !errors.Is(err, ErrPrivate) {
		t.Fatal("stale parent accepted", err)
	}
	if raw, err := ReadPrivateEvidence(filepath.Join(moved, name)); err != nil || string(raw) != "original" {
		t.Fatal("moved original changed", err)
	}
	removeCreatedPrivate(movedRoot, name, original)
	if _, err := movedRoot.Lstat(name); !os.IsNotExist(err) {
		t.Fatal("original identity not cleaned", err)
	}
	if raw, err := ReadPrivateEvidence(path); err != nil || string(raw) != "replacement" {
		t.Fatal("cleanup removed replacement", err)
	}
}
