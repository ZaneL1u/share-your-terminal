package bootstrap

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

func removeOwned(path string, identity os.FileInfo) error {
	now, e := os.Lstat(path)
	if e != nil || identity == nil || !os.SameFile(now, identity) || controller.CheckDirectory(path) != nil || checkAncestors(path) != nil {
		return ErrPath
	}
	entries, e := os.ReadDir(path)
	if e != nil || len(entries) > 8 {
		return ErrCleanup
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "owner", "share-your-terminal", "share-your-terminal.exe", "syt", "syt.exe", "manifest", "signature", ".active.lock":
		default:
			return ErrCleanup
		}
		p := filepath.Join(path, entry.Name())
		st, e := os.Lstat(p)
		if e != nil || !st.Mode().IsRegular() || checkPath(p, st) != nil {
			return ErrCleanup
		}
	}
	binary := func(name string) bool {
		base := strings.TrimSuffix(name, ".exe")
		return base == "share-your-terminal" || base == "syt"
	}
	sort.SliceStable(entries, func(i, j int) bool {
		return binary(entries[i].Name()) && !binary(entries[j].Name())
	})
	for _, entry := range entries {
		if os.Remove(filepath.Join(path, entry.Name())) != nil {
			return ErrCleanup
		}
	}
	now, e = os.Lstat(path)
	if e != nil || !os.SameFile(now, identity) || os.Remove(path) != nil {
		return ErrCleanup
	}
	return nil
}

// Clean removes owned unleased versions and orphan staging/run directories.
// Unknown files, replacements, unsafe paths and sharing failures are retained.
// Lock files at the root remain stable; no PID, business expiry or history exists.
func Clean(ctx context.Context, override string) error {
	root, e := ResolveCache(override)
	if e != nil {
		return e
	}
	if _, e = os.Lstat(root); os.IsNotExist(e) {
		return nil
	}
	if controller.CheckDirectory(root) != nil || checkAncestors(root) != nil {
		return ErrPath
	}
	download, e := openLock(filepath.Join(root, ".download.lock"))
	if e != nil {
		return e
	}
	defer download.Close()
	if e = download.acquire(ctx, true, true); e != nil {
		return e
	}
	entries, e := os.ReadDir(root)
	if e != nil || len(entries) > 4096 {
		return ErrCleanup
	}
	failed := false
	for _, entry := range entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if entry.Name() == ".download.lock" {
			continue
		}
		path := filepath.Join(root, entry.Name())
		st, e := os.Lstat(path)
		if e != nil || !st.IsDir() || controller.CheckDirectory(path) != nil {
			failed = true
			continue
		}
		owner, e := controller.ReadPrivate(filepath.Join(path, "owner"), 64)
		if e != nil || string(owner) != marker {
			failed = true
			continue
		}
		orphan := strings.HasPrefix(entry.Name(), ".stage-") || strings.HasPrefix(entry.Name(), ".run-")
		if !orphan {
			raw, e := controller.ReadPrivate(filepath.Join(path, "manifest"), release.MaxManifestBytes)
			m, me := release.ParseManifest(raw)
			if e != nil || me != nil || Key(m) != entry.Name() {
				failed = true
				continue
			}
		}
		lease, e := openLock(filepath.Join(path, ".active.lock"))
		if e != nil {
			failed = true
			continue
		}
		e = lease.acquire(ctx, true, false)
		if e == ErrBusy {
			lease.Close()
			continue
		}
		if e != nil {
			lease.Close()
			failed = true
			continue
		}
		// Windows open lock handles can block directory deletion. Close only after
		// obtaining exclusive lease, while the global download lock rejects launches.
		if lease.Close() != nil || removeOwned(path, st) != nil {
			failed = true
		}
	}
	if failed {
		return ErrCleanup
	}
	return nil
}
