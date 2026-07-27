package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCacheCleanAbsentExactStreams(t *testing.T) {
	root := filepath.Join(t.TempDir(), "absent")
	t.Setenv("SYT_CACHE_DIR", root)
	var out, errout bytes.Buffer
	if code := runContext(context.Background(), []string{"cache", "clean"}, &out, &errout); code != 0 || out.Len() != 0 || errout.Len() != 0 {
		t.Fatalf("%d %q %q", code, out.String(), errout.String())
	}
	if _, e := os.Lstat(root); !os.IsNotExist(e) {
		t.Fatal("absent cache was created")
	}
}
