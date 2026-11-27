//go:build !windows

package native_test

import (
	"os"
	"testing"
)

func nativeOccupiedAssertion(t *testing.T, path string) {
	t.Helper()
	st, e := os.Stat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0700 {
		t.Fatal("native executable permissions")
	}
}

func queueNativeNonKeyEvent() error { return nil }
