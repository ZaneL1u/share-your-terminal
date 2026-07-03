package config

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"time"
)

// OSStore performs real local filesystem operations. Use a local filesystem with
// atomic replacement and durability support, not a network-mounted config file.
// File and lock names are never included in returned diagnostics.
type OSStore struct{}

// Read bounds input and checks ownership and protected permissions before parsing.
func (OSStore) Read(path string) ([]byte, Permissions, error) {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > MaxDocumentBytes {
		return nil, Permissions{}, storageError()
	}
	perm, e := readPermissions(path, info)
	if e != nil {
		return nil, Permissions{}, storageError()
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, Permissions{}, storageError()
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(info, actual) {
		return nil, Permissions{}, storageError()
	}
	b, e := io.ReadAll(io.LimitReader(f, MaxDocumentBytes+1))
	if e != nil || len(b) > MaxDocumentBytes {
		return nil, Permissions{}, storageError()
	}
	return b, perm, nil
}

// CreateTemp exclusively creates one private same-directory staging file.
func (OSStore) CreateTemp(dir string) (Temporary, error) {
	f, e := os.CreateTemp(dir, ".syt-config-*")
	if e != nil {
		return nil, storageError()
	}
	return f, nil
}

// Preserve applies exactly the accepted original permission metadata.
func (OSStore) Preserve(path string, p Permissions) error { return preservePermissions(path, p) }

// Replace is the disk visibility commit point.
func (OSStore) Replace(from, to string) error { return atomicReplace(from, to) }

// SyncDir completes the platform-specific durability barrier.
func (OSStore) SyncDir(path string) error { return syncDirectory(path) }

// Remove cleans up only a staging file created by this transaction, never scans.
func (OSStore) Remove(path string) error { return os.Remove(path) }

// Lock serializes cooperating writers via a stable sidecar inode, never the inode
// replaced by updates. The lock file intentionally persists; crashes release its
// OS lock. Directory ownership is checked before creation.
func (OSStore) Lock(ctx context.Context, path string) (func(), error) {
	if e := checkDirectory(filepath.Dir(path)); e != nil {
		return nil, storageError()
	}
	lockPath := path + ".lock"
	if info, e := os.Lstat(lockPath); e == nil {
		if !info.Mode().IsRegular() {
			return nil, storageError()
		}
	} else if !os.IsNotExist(e) {
		return nil, storageError()
	}
	f, e := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0600)
	if e != nil {
		return nil, storageError()
	}
	info, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, storageError()
	}
	if _, e = readPermissions(lockPath, info); e != nil {
		f.Close()
		return nil, storageError()
	}
	for {
		if e = ctx.Err(); e != nil {
			f.Close()
			return nil, e
		}
		acquired, err := tryLock(f)
		if err != nil {
			f.Close()
			return nil, storageError()
		}
		if acquired {
			return func() { unlockFile(f); _ = f.Close() }, nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			f.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// CreateExclusive opens a new protected first file under the checked directory.
// Read validates effective ownership/ACL before any configuration bytes are written.
func (OSStore) CreateExclusive(path string) (Temporary, error) {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return nil, storageError()
	}
	info, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, storageError()
	}
	if _, e = readPermissions(path, info); e != nil {
		f.Close()
		return nil, storageError()
	}
	return f, nil
}
