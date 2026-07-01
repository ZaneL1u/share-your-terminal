//go:build !windows

package controller

import (
	"os"
	"syscall"
)

func createPrivateDirectory(path string) error { return os.Mkdir(path, 0700) }
func protectFile(*os.File) error               { return nil }
func checkPermissions(_ string, info os.FileInfo, dir bool) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	want := os.FileMode(0600)
	if dir {
		want = 0700
	}
	if !ok || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm() != want || info.Mode()&os.ModeSymlink != 0 {
		return ErrPrivate
	}
	return nil
}

func checkOpenFile(f *os.File, info os.FileInfo) error { return checkPermissions("", info, false) }

func openPrivateRead(r *os.Root, name string) (*os.File, error) {
	return r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

func privateReadStat(r *os.Root, name string) (os.FileInfo, error) { return r.Lstat(name) }
func removePrivateDirectory(path string, _ os.FileInfo) error      { return os.Remove(path) }
