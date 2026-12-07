package controller

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// PrivateDirectory creates a new, owned directory with protection before secrets
// are written. Existing directories are refused, not silently repaired.
func PrivateDirectory(path string) error {
	if e := createPrivateDirectory(path); e != nil {
		return ErrPrivate
	}
	if e := CheckDirectory(path); e != nil {
		_ = os.Remove(path)
		return ErrPrivate
	}
	return nil
}

// CheckDirectory rejects symlinks/reparse points and permissive ownership/ACLs.
func CheckDirectory(path string) error {
	info, e := os.Lstat(path)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrPrivate
	}
	return checkPermissions(path, info, true)
}
func privateRoot(path string) (*os.Root, string, os.FileInfo, error) {
	path, e := filepath.Abs(path)
	if e != nil {
		return nil, "", nil, ErrPrivate
	}
	dir := filepath.Dir(path)
	if CheckDirectory(dir) != nil {
		return nil, "", nil, ErrPrivate
	}
	before, e := os.Stat(dir)
	if e != nil {
		return nil, "", nil, ErrPrivate
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		return nil, "", nil, ErrPrivate
	}
	after, e := r.Stat(".")
	if e != nil || !os.SameFile(before, after) {
		r.Close()
		return nil, "", nil, ErrPrivate
	}
	return r, filepath.Base(path), before, nil
}
func sameDirectory(path string, before os.FileInfo) bool {
	after, e := os.Lstat(filepath.Dir(path))
	return e == nil && after.Mode()&os.ModeSymlink == 0 && os.SameFile(before, after) && CheckDirectory(filepath.Dir(path)) == nil
}

// WritePrivate refuses replacement and verifies the new file's effective
// permissions before its first secret byte. The caller owns successful files.
func WritePrivate(path string, data []byte) error { _, e := writePrivate(path, data); return e }

// ProtectNewFile gives a file the caller has just created the same owner and
// access as WritePrivate: on Windows the current user becomes the owner with a
// protected owner-only DACL (an elevated token would otherwise make the
// Administrators group the owner); on Unix the 0600 create mode already does.
// Callers own the handle and must create it with O_EXCL.
func ProtectNewFile(f *os.File) error {
	if protectFile(f) != nil {
		return ErrPrivate
	}
	return nil
}
func writePrivate(path string, data []byte) (os.FileInfo, error) {
	return writePrivateBounded(path, data, MaxPrivateBytes)
}
func writePrivateBounded(path string, data []byte, limit int) (os.FileInfo, error) {
	if len(data) > limit {
		return nil, ErrPrivate
	}
	r, name, dir, e := privateRoot(path)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	f, e := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return nil, ErrPrivate
	}
	ok := false
	var info os.FileInfo
	defer func() {
		f.Close()
		if !ok {
			removeCreatedPrivate(r, name, info)
		}
	}()
	info, e = f.Stat()
	if e != nil || protectFile(f) != nil || checkOpenFile(f, info) != nil || !sameDirectory(path, dir) {
		return nil, ErrPrivate
	}
	current, e := r.Lstat(name)
	if e != nil || !os.SameFile(info, current) {
		return nil, ErrPrivate
	}
	if n, e := f.Write(data); e != nil || n != len(data) {
		return nil, ErrPrivate
	}
	if f.Sync() != nil {
		return nil, ErrPrivate
	}
	if f.Close() != nil {
		return nil, ErrPrivate
	}
	current, e = r.Lstat(name)
	if privateFileUnchanged(path, dir, info, current, e) != nil {
		return nil, ErrPrivate
	}
	ok = true
	return info, nil
}

// ReadPrivate pins parent and file identity and refuses permissive local imports.
func ReadPrivate(path string, max int) ([]byte, error) {
	return readPrivateBounded(path, max, MaxPrivateBytes)
}
func readPrivateBounded(path string, max, limit int) ([]byte, error) {
	if max <= 0 || max > limit {
		return nil, ErrPrivate
	}
	r, name, dir, e := privateRoot(path)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	before, e := privateReadStat(r, name)
	if e != nil || !before.Mode().IsRegular() || before.Size() > int64(max) || checkPermissions(path, before, false) != nil {
		return nil, ErrPrivate
	}
	f, e := openPrivateRead(r, name)
	if e != nil {
		return nil, ErrPrivate
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !os.SameFile(info, before) || checkOpenFile(f, info) != nil {
		return nil, ErrPrivate
	}
	raw, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	after, statErr := privateReadStat(r, name)
	if e != nil || len(raw) > max || privateFileUnchanged(path, dir, info, after, statErr) != nil {
		return nil, ErrPrivate
	}
	if f.Close() != nil {
		return nil, ErrPrivate
	}
	return raw, nil
}

// privateFileUnchanged is the shared final read/write identity and permission
// boundary. The pinned parent is compared with the current absolute pathname.
func privateFileUnchanged(path string, dir, info, current os.FileInfo, err error) error {
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(info, current) || !sameDirectory(path, dir) || checkPermissions(path, current, false) != nil {
		return ErrPrivate
	}
	return nil
}

// removeCreatedPrivate uses the pinned parent and original identity even on failure.
// A replaced pathname belongs to another object and must survive cleanup.
func removeCreatedPrivate(root *os.Root, name string, info os.FileInfo) {
	if info == nil {
		return
	}
	current, err := root.Lstat(name)
	if err == nil && os.SameFile(info, current) {
		_ = root.Remove(name)
	}
}

const privateEvidenceLimit = 128 << 10

func privateEvidencePath(path string) bool {
	name := filepath.Base(path)
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.Contains(name, "..") && regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$`).MatchString(name)
}

// WritePrivateEvidence exclusively creates at most 128 KiB of local acceptance
// evidence using the same owner/ACL, pinned identity and cleanup rules as other
// private files. This does not raise the MaxPrivateBytes product limit.
func WritePrivateEvidence(path string, data []byte) error {
	if !privateEvidencePath(path) {
		return ErrPrivate
	}
	_, err := writePrivateBounded(path, data, privateEvidenceLimit)
	return err
}

// ReadPrivateEvidence checks protected local evidence before and after a bounded
// read. It refuses pathname, parent, permissions and file identity replacement.
func ReadPrivateEvidence(path string) ([]byte, error) {
	if !privateEvidencePath(path) {
		return nil, ErrPrivate
	}
	return readPrivateBounded(path, privateEvidenceLimit, privateEvidenceLimit)
}

// RemovePrivate removes only the protected regular file requested by its owner.
func RemovePrivate(path string) error {
	r, name, dir, e := privateRoot(path)
	if e != nil {
		return e
	}
	defer r.Close()
	info, e := r.Lstat(name)
	if e != nil || !info.Mode().IsRegular() || checkPermissions(path, info, false) != nil || !sameDirectory(path, dir) {
		return ErrPrivate
	}
	if r.Remove(name) != nil {
		return ErrPrivate
	}
	return nil
}

// OpenPrivateInput pins a protected regular file without reading it into memory.
// The caller closes it; the current-account adversary boundary remains unchanged.
func OpenPrivateInput(path string) (*os.File, error) {
	r, name, dir, e := privateRoot(path)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	before, e := privateReadStat(r, name)
	if e != nil || !before.Mode().IsRegular() || checkPermissions(path, before, false) != nil {
		return nil, ErrPrivate
	}
	f, e := openPrivateRead(r, name)
	if e != nil {
		return nil, ErrPrivate
	}
	info, e := f.Stat()
	after, se := privateReadStat(r, name)
	if e != nil || se != nil || !os.SameFile(info, before) || !os.SameFile(info, after) || checkOpenFile(f, info) != nil || !sameDirectory(path, dir) {
		f.Close()
		return nil, ErrPrivate
	}
	return f, nil
}
