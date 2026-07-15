package bootstrap

import (
	"os"
	"path/filepath"
)

// checkAncestors only requires the chain to be real directories (following
// links, so redirected profiles work). Owners and permissions of parents are
// not trust inputs: release integrity comes from the signed manifest and the
// digest of the opened binary, and profiles routinely carry extra ACL entries
// or group-writable homes that must not lock users out.
func checkAncestors(path string) error {
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		st, e := os.Stat(p)
		if e != nil || !st.IsDir() {
			return ErrPath
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	return nil
}
