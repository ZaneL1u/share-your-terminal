//go:build darwin || linux

package config

import (
	"golang.org/x/sys/unix"
	"os"
)

func checkDirectory(path string) error {
	info, e := os.Lstat(path)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return storageError()
	}
	var st unix.Stat_t
	if e := unix.Lstat(path, &st); e != nil || st.Uid != uint32(os.Geteuid()) {
		return storageError()
	}
	return nil
}
func readPermissions(path string, info os.FileInfo) (Permissions, error) {
	if info.Mode().Perm()&0077 != 0 || info.Mode().Perm()&0400 == 0 {
		return Permissions{}, storageError()
	}
	var st unix.Stat_t
	if e := unix.Lstat(path, &st); e != nil || st.Uid != uint32(os.Geteuid()) {
		return Permissions{}, storageError()
	}
	return Permissions{Mode: info.Mode().Perm()}, nil
}
func preservePermissions(path string, p Permissions) error { return os.Chmod(path, p.Mode) }
func atomicReplace(from, to string) error                  { return os.Rename(from, to) }
func syncDirectory(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func tryLock(f *os.File) (bool, error) {
	e := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if e == unix.EWOULDBLOCK || e == unix.EAGAIN {
		return false, nil
	}
	return e == nil, e
}
func unlockFile(f *os.File) { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }
