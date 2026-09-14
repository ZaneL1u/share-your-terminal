//go:build !windows

package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// TestProductionGenerationUmaskChildren isolates process-global umask. Only the
// owned public malformed negative fixture gets explicit unsafe permissions.
func TestProductionGenerationUmaskChildren(t *testing.T) {
	for _, mask := range []string{"022", "077"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestProductionGenerationUmaskChild$", "-test.count=1")
		cmd.Env = append(os.Environ(), "SYT_RELEASE_TEST_UMASK="+mask)
		out, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("umask %s child failed: %v %s", mask, e, out)
		}
	}
}
func TestProductionGenerationUmaskChild(t *testing.T) {
	raw := os.Getenv("SYT_RELEASE_TEST_UMASK")
	if raw == "" {
		return
	}
	if raw != "022" && raw != "077" {
		t.Fatal("invalid test mask")
	}
	mask, e := strconv.ParseInt(strings.TrimPrefix(raw, "0"), 8, 32)
	if e != nil {
		t.Fatal(e)
	}
	old := syscall.Umask(int(mask))
	defer syscall.Umask(old)
	TestProductionGenerationGuard(t)
}
