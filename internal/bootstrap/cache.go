package bootstrap

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

const marker = "syt-cache-v1\n"

// Key identifies immutable public executable bytes, never a session.
func Key(m release.Manifest) string {
	return m.Publisher + "-" + m.Version + "-" + m.OS + "-" + m.Arch + "-" + m.BinarySHA256
}

// ResolveCache returns a per-user cache root. An override must be absolute.
func ResolveCache(override string) (string, error) {
	if override == "" || override == "auto" {
		p, e := os.UserCacheDir()
		if e != nil {
			return "", ErrPath
		}
		override = filepath.Join(p, "share-your-terminal")
	}
	if !filepath.IsAbs(override) || len(override) > 4096 {
		return "", ErrPath
	}
	return filepath.Clean(override), nil
}
func ensureRoot(path string) error {
	parent := filepath.Dir(path)
	if _, e := os.Lstat(parent); os.IsNotExist(e) {
		if e = ensureRoot(parent); e != nil {
			return e
		}
	}
	if checkAncestors(parent) != nil {
		return ErrPath
	}
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		if controller.PrivateDirectory(path) != nil {
			return ErrPath
		}
	}
	if checkAncestors(path) != nil || controller.CheckDirectory(path) != nil {
		return ErrPath
	}
	return nil
}
func randomName(prefix string) (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", ErrPath
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

// Lock holds the stable lock file and pins its root and inode. Never unlink locks.
type Lock struct {
	file      *os.File
	path      string
	root      os.FileInfo
	info      os.FileInfo
	ancestors map[string]os.FileInfo
	once      sync.Once
	err       error
}

func openLock(path string) (*Lock, error) {
	dir := filepath.Dir(path)
	if controller.CheckDirectory(dir) != nil {
		return nil, ErrPath
	}
	before, e := os.Lstat(dir)
	if e != nil {
		return nil, ErrPath
	}
	f, e := openStableLock(path)
	if e != nil {
		return nil, ErrPath
	}
	info, e := f.Stat()
	l := &Lock{file: f, path: path, root: before, info: info}
	if e == nil {
		e = l.pinAncestors()
	}
	if e != nil || l.check() != nil {
		f.Close()
		return nil, ErrPath
	}
	return l, nil
}
func (l *Lock) pinAncestors() error {
	l.ancestors = map[string]os.FileInfo{}
	for p := filepath.Dir(l.path); ; p = filepath.Dir(p) {
		st, e := os.Stat(p)
		if e != nil || !st.IsDir() {
			return ErrPath
		}
		l.ancestors[p] = st
		if filepath.Dir(p) == p {
			break
		}
	}
	return nil
}
func (l *Lock) check() error {
	for p, st := range l.ancestors {
		now, e := os.Stat(p)
		if e != nil || !os.SameFile(st, now) {
			return ErrPath
		}
	}
	p, e := os.Lstat(l.path)
	d, de := os.Lstat(filepath.Dir(l.path))
	f, fe := l.file.Stat()
	if e != nil || de != nil || fe != nil || !p.Mode().IsRegular() || !os.SameFile(p, l.info) || !os.SameFile(f, l.info) || !os.SameFile(d, l.root) || controller.CheckDirectory(filepath.Dir(l.path)) != nil || checkAncestors(filepath.Dir(l.path)) != nil || checkPath(l.path, p) != nil {
		return ErrPath
	}
	return nil
}
func (l *Lock) acquire(ctx context.Context, exclusive bool, wait bool) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if l.check() != nil {
			return ErrPath
		}
		ok, e := tryLock(l.file, exclusive)
		if e != nil {
			return ErrPath
		}
		if ok {
			return l.check()
		}
		if !wait {
			return ErrBusy
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// Close releases a kernel lock and its handle exactly once.
func (l *Lock) Close() error {
	if l == nil {
		return nil
	}
	l.once.Do(func() {
		if unlock(l.file) != nil {
			l.err = ErrPath
		}
		if l.file.Close() != nil {
			l.err = ErrPath
		}
	})
	return l.err
}

// Asset holds an immutable executable and shared active-version lease until Wait.
type Asset struct {
	Path      string
	lease     *Lock
	binary    *os.File
	info, dir os.FileInfo
	ephemeral bool
	once      sync.Once
	err       error
}

// Check reauthenticates content and exact file/directory identity before execution.
func (a *Asset) Check(m release.Manifest) error {
	if a == nil || a.lease.check() != nil || checkAncestors(filepath.Dir(a.Path)) != nil {
		return ErrPath
	}
	d, e := os.Lstat(filepath.Dir(a.Path))
	p, pe := os.Lstat(a.Path)
	f, fe := a.binary.Stat()
	if e != nil || pe != nil || fe != nil || !os.SameFile(d, a.dir) || !os.SameFile(p, a.info) || !os.SameFile(f, a.info) || !p.Mode().IsRegular() || checkPath(a.Path, p) != nil {
		return ErrPath
	}
	if _, e = a.binary.Seek(0, 0); e != nil || m.VerifyBinary(a.binary) != nil {
		return ErrTrust
	}
	return nil
}

// Close releases the binary and active lease. It is called only after child Wait.
func (a *Asset) Close() error {
	if a == nil {
		return nil
	}
	a.once.Do(func() {
		var publication *Lock
		if a.ephemeral {
			var e error
			publication, e = openLock(filepath.Join(filepath.Dir(filepath.Dir(a.Path)), ".download.lock"))
			if e == nil {
				e = publication.acquire(context.Background(), true, false)
			}
			if publication != nil {
				defer publication.Close()
			}
			if e != nil {
				a.err = ErrCleanup
			}
		}
		if a.binary.Close() != nil {
			a.err = ErrCleanup
		}
		if a.lease.Close() != nil {
			a.err = ErrCleanup
		}
		if a.ephemeral && a.err == nil && removeOwned(filepath.Dir(a.Path), a.dir) != nil {
			a.err = ErrCleanup
		}
	})
	return a.err
}

// Source writes already authenticated final binary bytes into an owned file.
// It is called under the exclusive download lock only on a genuine cache miss.
type Source func(context.Context, *os.File) error

// Acquire authenticates the raw manifest before parsing, locks downloading,
// verifies cache contents, and returns a shared lease. An inherited POSIX lock
// may be adopted from the trusted system launcher and released only after lease.
func Acquire(ctx context.Context, root, mode string, raw, sig []byte, policy release.PublisherPolicy, want release.Expectation, source Source, inherited uintptr) (asset *Asset, err error) {
	m, e := release.VerifyManifest(raw, sig, policy, want)
	if e != nil {
		return nil, ErrTrust
	}
	if mode != "cached" && mode != "ephemeral" {
		return nil, ErrTrust
	}
	root, e = ResolveCache(root)
	if e != nil || ensureRoot(root) != nil {
		return nil, ErrPath
	}
	var download *Lock
	if inherited != 0 {
		f := os.NewFile(inherited, "bootstrap download lease")
		info, e := f.Stat()
		d, de := os.Lstat(root)
		download = &Lock{file: f, path: filepath.Join(root, ".download.lock"), root: d, info: info}
		if e == nil {
			e = download.pinAncestors()
		}
		if e != nil || de != nil || download.check() != nil {
			f.Close()
			return nil, ErrPath
		}
	} else {
		download, e = openLock(filepath.Join(root, ".download.lock"))
		if e != nil {
			return nil, e
		}
	}
	defer download.Close()
	if e = download.acquire(ctx, true, true); e != nil {
		return nil, e
	}
	name := Key(m)
	if mode == "ephemeral" {
		name, e = randomName(".run-")
		if e != nil {
			return nil, e
		}
	}
	dir := filepath.Join(root, name)
	binaryName := release.ClientName(m.Asset)
	if m.OS == "windows" {
		binaryName += ".exe"
	}
	path := filepath.Join(dir, binaryName)
	if _, e = os.Lstat(dir); os.IsNotExist(e) {
		if source == nil {
			return nil, ErrTrust
		}
		stageName, e := randomName(".stage-")
		if e != nil {
			return nil, e
		}
		stage := filepath.Join(root, stageName)
		if controller.PrivateDirectory(stage) != nil {
			return nil, ErrPath
		}
		st, _ := os.Lstat(stage)
		defer func() {
			if _, e := os.Lstat(stage); e == nil {
				_ = removeOwned(stage, st)
			}
		}()
		// Ownership marker is public metadata and never a secret or history.
		if controller.WritePrivate(filepath.Join(stage, "owner"), []byte(marker)) != nil {
			return nil, ErrPath
		}
		out, e := createPrivateOutput(filepath.Join(stage, binaryName))
		if e != nil {
			return nil, ErrPath
		}
		e = source(ctx, out)
		if e == nil {
			_, e = out.Seek(0, 0)
		}
		if e == nil {
			e = m.VerifyBinary(out)
		}
		if e == nil {
			e = executable(out)
		}
		if e == nil {
			e = out.Sync()
		}
		ce := out.Close()
		if e != nil || ce != nil {
			return nil, ErrTrust
		}
		if controller.WritePrivate(filepath.Join(stage, "manifest"), raw) != nil || controller.WritePrivate(filepath.Join(stage, "signature"), sig) != nil {
			return nil, ErrPath
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if os.Rename(stage, dir) != nil || syncDirectory(root) != nil {
			return nil, ErrPath
		}
	} else if e != nil {
		return nil, ErrPath
	}
	if controller.CheckDirectory(dir) != nil {
		return nil, ErrPath
	}
	d, e := os.Lstat(dir)
	if e != nil {
		return nil, ErrPath
	}
	owner, e := controller.ReadPrivate(filepath.Join(dir, "owner"), 64)
	if e != nil || string(owner) != marker {
		return nil, ErrPath
	}
	// Cached public signature and manifest are reverified against current policy.
	saved, e := controller.ReadPrivate(filepath.Join(dir, "manifest"), release.MaxManifestBytes)
	if e != nil {
		return nil, ErrPath
	}
	signature, e := controller.ReadPrivate(filepath.Join(dir, "signature"), 384)
	if e != nil {
		return nil, ErrPath
	}
	if _, e = release.VerifyManifest(saved, signature, policy, want); e != nil || string(saved) != string(raw) {
		return nil, ErrTrust
	}
	lease, e := openLock(filepath.Join(dir, ".active.lock"))
	if e != nil {
		return nil, e
	}
	if e = lease.acquire(ctx, false, true); e != nil {
		lease.Close()
		return nil, e
	}
	before, e := os.Lstat(path)
	if e != nil || !before.Mode().IsRegular() || checkPath(path, before) != nil {
		lease.Close()
		return nil, ErrPath
	}
	f, e := os.Open(path)
	if e != nil {
		lease.Close()
		return nil, ErrPath
	}
	a := &Asset{Path: path, lease: lease, binary: f, info: before, dir: d, ephemeral: mode == "ephemeral"}
	if e = a.Check(m); e != nil {
		f.Close()
		lease.Close()
		return nil, e
	}
	return a, nil
}

// CopySource copies a protected verified candidate while preserving its identity.
func CopySource(path string, m release.Manifest) Source {
	return func(ctx context.Context, out *os.File) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		before, e := os.Lstat(path)
		if e != nil || !before.Mode().IsRegular() || checkAncestors(filepath.Dir(path)) != nil || checkPath(path, before) != nil {
			return ErrPath
		}
		f, e := os.Open(path)
		if e != nil {
			return ErrPath
		}
		defer f.Close()
		actual, e := f.Stat()
		if e != nil || !os.SameFile(before, actual) {
			return ErrPath
		}
		if m.VerifyBinary(f) != nil {
			return ErrTrust
		}
		if _, e = f.Seek(0, 0); e != nil {
			return ErrTrust
		}
		if _, e = io.Copy(out, io.LimitReader(f, m.BinarySize+1)); e != nil {
			return ErrTrust
		}
		after, e := os.Lstat(path)
		if e != nil || !os.SameFile(before, after) || ctx.Err() != nil {
			return ErrPath
		}
		return nil
	}
}
