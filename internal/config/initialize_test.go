package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type initialFault struct {
	OSStore
	stage string
}
type initialFile struct {
	Temporary
	stage string
}

func (f initialFault) CreateExclusive(path string) (Temporary, error) {
	v, e := f.OSStore.CreateExclusive(path)
	if e != nil {
		return nil, e
	}
	return initialFile{v, f.stage}, nil
}
func (f initialFault) SyncDir(path string) error {
	if f.stage == "directory-sync" {
		return errors.New("synthetic")
	}
	return f.OSStore.SyncDir(path)
}
func (f initialFile) Sync() error {
	if f.stage == "file-sync" {
		return errors.New("synthetic")
	}
	return f.Temporary.Sync()
}
func (f initialFile) Close() error {
	e := f.Temporary.Close()
	if f.stage == "close" {
		return errors.New("synthetic")
	}
	return e
}
func TestInitialFileExclusiveDurability(t *testing.T) {
	for _, stage := range []string{"file-sync", "close", "directory-sync", "success"} {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(privateDirectory(t), "config.toml")
			s, e := InitializeWithStore(context.Background(), path, Defaults(), Overrides{}, initialFault{stage: stage})
			if stage == "success" {
				if e != nil || s == nil {
					t.Fatal(e)
				}
			} else if e == nil || s != nil {
				t.Fatal("failed init published")
			}
			before, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = Initialize(context.Background(), path, Defaults(), Overrides{}); e == nil {
				t.Fatal("existing overwritten")
			}
			after, _ := os.ReadFile(path)
			if string(before) != string(after) {
				t.Fatal("existing changed")
			}
		})
	}
}
func TestAuthEpochCompatibilityOverflow(t *testing.T) {
	d := Defaults()
	raw, e := Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Load(raw, Overrides{}); e != nil {
		t.Fatal(e)
	}
	d.Admin.AuthEpoch = 1 << 63
	if _, e = Encode(d); e == nil {
		t.Fatal("epoch overflow")
	}
}
