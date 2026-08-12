//go:build !windows

package controller

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestP02UnixPrivatePermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if e := PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "file")
	if e := WritePrivate(path, []byte("synthetic")); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadPrivate(path, 64); e == nil {
		t.Fatal("world readable accepted")
	}
	if e := os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if e := WritePrivate(filepath.Join(dir, "other"), []byte("secret")); e == nil {
		t.Fatal("permissive directory write")
	}
	if _, e := ReadPrivate(path, 64); e == nil {
		t.Fatal("permissive directory read")
	}
}

func TestP02PrivateRejectsFIFO(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if e := PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "fifo")
	if e := syscall.Mkfifo(path, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadPrivate(path, 64); e == nil {
		t.Fatal("FIFO import accepted")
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
	for _, replacement := range []string{"unchanged", "file", "directory"} {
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
			} else if replacement == "directory" {
				if err := os.Rename(dir, filepath.Join(parent, "moved")); err != nil {
					t.Fatal(err)
				}
				if err := PrivateDirectory(dir); err != nil {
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

func TestPrivateEvidenceUnixPermissionRevalidation(t *testing.T) {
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
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateEvidence(path); err == nil {
		t.Fatal("public evidence accepted")
	}
	current, statErr := root.Lstat(name)
	if privateFileUnchanged(path, parent, info, current, statErr) == nil {
		t.Fatal("post-read permission change accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateEvidence(path); err == nil {
		t.Fatal("public directory read accepted")
	}
	if err := WritePrivateEvidence(filepath.Join(dir, "other.json"), nil); err == nil {
		t.Fatal("public directory write accepted")
	}
	current, statErr = root.Lstat(name)
	if privateFileUnchanged(path, parent, info, current, statErr) == nil {
		t.Fatal("post-read directory permissions accepted")
	}
}
