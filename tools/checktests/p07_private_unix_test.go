//go:build !windows

package main

import (
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"os"
	"path/filepath"
	"testing"
)

func TestP07PrivateEvidenceUnixPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := controller.PrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "proof.json")
	if err := p07Write(path, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := p07PrivateRead(path); err == nil {
		t.Fatal("public evidence accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := p07PrivateRead(path); err == nil {
		t.Fatal("public parent accepted")
	}
	if err := p07Write(filepath.Join(dir, "other.json"), nil); err == nil {
		t.Fatal("public parent write accepted")
	}
}
