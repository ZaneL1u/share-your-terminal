//go:build windows

package config

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"golang.org/x/sys/windows"
)

// TestP07OccupiedAtomicWrite exercises Windows sharing against the real OSStore.
// The old snapshot is loaded before opening the handle that denies delete sharing.
func TestP07OccupiedAtomicWrite(t *testing.T) {
	ctx := context.Background()
	dir := privateDirectory(t)
	path := filepath.Join(dir, "config.toml")
	doc := Defaults()
	doc.Admin.PasswordHash = syntheticHash('A')
	doc.Admin.AuthEpoch = 7
	doc.Admin.BootstrapPending = false
	original, err := Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	service, err := Open(ctx, path, Overrides{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := service.Snapshot()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = windows.CloseHandle(handle)
		}
	}()
	candidate := old.DiskValues()
	candidate.Admin.PasswordHash = syntheticHash('E')
	candidate.Admin.AuthEpoch++
	encoded, err := Encode(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Load(encoded, Overrides{}); err != nil {
		t.Fatal("invalid replacement fixture", err)
	}
	change, err := service.Update(ctx, old.Revision(), old.Digest(), candidate)
	if !errors.Is(err, pe.New(pe.ConfigIO)) || change.Published || change.AccountChanged || service.Degraded() {
		t.Fatal("occupied replacement published or degraded")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(original, after) {
		t.Fatal("occupied replacement changed old disk bytes", err)
	}
	current := service.Snapshot()
	if current.Revision() != old.Revision() || current.Digest() != old.Digest() || !reflect.DeepEqual(current.DiskValues(), old.DiskValues()) || !reflect.DeepEqual(current.Values(), old.Values()) {
		t.Fatal("occupied replacement changed snapshot or account epoch")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "config.toml" && entry.Name() != "config.toml.lock" {
			t.Fatal("temporary configuration file leaked")
		}
	}
	if err = windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}
	closed = true
	// A successful retry proves handle and sidecar lock cleanup as well as rollback.
	change, err = service.Update(ctx, old.Revision(), old.Digest(), candidate)
	if err != nil || !change.Published || !change.AccountChanged || service.Snapshot().DiskValues().Admin.AuthEpoch != 8 {
		t.Fatal("released handle did not permit account update", err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal("configuration handle leaked", err)
	}
}
