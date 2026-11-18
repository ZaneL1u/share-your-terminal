//go:build !windows

package integration

import (
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"os"
	"path/filepath"
	"testing"
)

func frozenUnsafe(t *testing.T, file string, directory bool) {
	t.Helper()
	if directory {
		file = filepath.Dir(file)
		mustFrozen(t, os.Chmod(file, 0755))
		info, e := os.Stat(file)
		mustFrozen(t, e)
		if info.Mode().Perm() != 0755 {
			t.Fatal("unsafe directory fixture not applied")
		}
	} else {
		mustFrozen(t, os.Chmod(file, 0644))
		info, e := os.Stat(file)
		mustFrozen(t, e)
		if info.Mode().Perm() != 0644 {
			t.Fatal("unsafe file fixture not applied")
		}
	}
}
func frozenLeafLink(t *testing.T, root string) {
	t.Helper()
	file := filepath.Join(root, "go.mod")
	target := filepath.Join(filepath.Dir(root), "original")
	mustFrozen(t, os.Rename(file, target))
	mustFrozen(t, os.Symlink(target, file))
}
func frozenAncestorLink(t *testing.T, root string, c *checkresult.FrozenContext) {
	t.Helper()
	target := filepath.Join(filepath.Dir(root), "outside")
	mustFrozen(t, os.Mkdir(target, 0700))
	mustFrozen(t, os.Rename(filepath.Join(root, "go.mod"), filepath.Join(target, "go.mod")))
	mustFrozen(t, os.Symlink(target, filepath.Join(root, "dir")))
	c.Files[0].Path = "dir/go.mod"
}
func frozenReplaceParent(t *testing.T, root string) {
	t.Helper()
	mustFrozen(t, os.Rename(root, root+"-old"))
	mustFrozen(t, os.Mkdir(root, 0700))
	mustFrozen(t, os.WriteFile(filepath.Join(root, "go.mod"), []byte("module frozen\n"), 0600))
}
