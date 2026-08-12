package controller

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEphemeralProtectionAndOwnership(t *testing.T) {
	e, err := NewEphemeral([]byte("synthetic-command"))
	if err != nil {
		t.Fatal(err)
	}
	if CheckDirectory(filepath.Dir(e.Path())) != nil {
		t.Fatal("directory unprotected")
	}
	b, err := ReadPrivate(e.Path(), 128)
	if err != nil || string(b) != "synthetic-command" {
		t.Fatal("file unprotected")
	}
	if runtime.GOOS != "windows" {
		if os.Rename(e.Path(), e.Path()+"-original") != nil {
			t.Fatal("rename")
		}
		if WritePrivate(e.Path(), []byte("replacement")) != nil {
			t.Fatal("replacement")
		}
		if e.Remove() == nil {
			t.Fatal("removed replacement")
		}
		if _, err = os.Stat(e.Path()); err != nil {
			t.Fatal("replacement removed")
		}
		_ = os.Remove(e.Path())
		_ = os.Rename(e.Path()+"-original", e.Path()) // refused removal closes capability; manual test cleanup below
		_ = os.Remove(e.Path())
		_ = os.Remove(filepath.Dir(e.Path()))
		return
	}
	if e.Remove() != nil {
		t.Fatal("owned cleanup")
	}
	if _, err = os.Stat(e.Path()); !os.IsNotExist(err) {
		t.Fatal("residue")
	}
}
