package config

import (
	"context"
	"crypto/sha256"
	"io"
	"io/fs"
	"math"
	"path/filepath"
	"sync"
)

// Permissions is opaque OS permission metadata. Security contains a Windows SDDL
// descriptor, never file contents; Mode is used on POSIX systems.
type Permissions struct {
	Mode     fs.FileMode
	Security string
}

// Temporary is an exclusively created file in the configuration directory.
type Temporary interface {
	io.Writer
	Sync() error
	Close() error
	Name() string
}

// FileStore is the concrete durability and lock boundary used by Service.
// Read must reject nonregular files, unsafe ownership/permissions and >1 MiB.
// Lock must coordinate cooperating processes and honor cancellation while waiting.
// Replace must be atomic: a returned error means no visible replacement occurred.
type FileStore interface {
	Read(string) ([]byte, Permissions, error)
	Lock(context.Context, string) (func(), error)
	CreateTemp(string) (Temporary, error)
	Preserve(string, Permissions) error
	Replace(string, string) error
	SyncDir(string) error
	Remove(string) error
}

// Change describes publication, not just disk visibility. AccountChanged is true
// only when a durable snapshot is published, allowing P07 to invalidate logins.
type Change struct {
	Snapshot       Snapshot
	Published      bool
	AccountChanged bool
}

// Service is the sole configuration writer. Operations serialize with a
// cancelable gate and OS lock; Snapshot and Degraded are safe during I/O.
// It never persists effective overrides. Callers pass edits to DiskValues.
type Service struct {
	path        string
	store       FileStore
	overrides   Overrides
	gate        chan struct{}
	mu          sync.RWMutex
	current     Snapshot
	pending     *Snapshot
	pendingPerm Permissions
}

// Open loads an existing valid protected file without fallback or file creation.
func Open(ctx context.Context, path string, o Overrides, store FileStore) (*Service, error) {
	if store == nil {
		store = OSStore{}
	}
	abs, e := filepath.Abs(path)
	if e != nil {
		return nil, storageError()
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	unlock, e := store.Lock(ctx, abs)
	if e != nil {
		return nil, safeIO(ctx)
	}
	defer unlock()
	b, _, e := store.Read(abs)
	if e != nil {
		return nil, storageError()
	}
	s, e := Load(b, o)
	if e != nil {
		return nil, e
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	return &Service{path: abs, store: store, overrides: copyOverrides(o), gate: make(chan struct{}, 1), current: s}, nil
}
func copyOverrides(o Overrides) Overrides {
	c := Overrides{Environment: map[string]string{}, CLI: map[string]string{}, Switches: map[string]bool{}}
	for k, v := range o.Environment {
		c.Environment[k] = v
	}
	for k, v := range o.CLI {
		c.CLI[k] = v
	}
	for k, v := range o.Switches {
		c.Switches[k] = v
	}
	return c
}

// Snapshot returns an immutable value; accessors return deep copies.
func (s *Service) Snapshot() Snapshot { s.mu.RLock(); defer s.mu.RUnlock(); return s.current }

// Degraded reports that disk visibility changed but durability remains unknown.
func (s *Service) Degraded() bool { s.mu.RLock(); defer s.mu.RUnlock(); return s.pending != nil }
func (s *Service) enter(ctx context.Context) (func(), error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	select {
	case s.gate <- struct{}{}:
		if e := ctx.Err(); e != nil {
			<-s.gate
			return nil, e
		}
		return func() { <-s.gate }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func safeIO(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	return storageError()
}
func (s *Service) publish(next Snapshot) Change {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := s.current.disk.Admin != next.disk.Admin
	s.current = next
	s.pending = nil
	return Change{Snapshot: next, Published: true, AccountChanged: changed}
}

// Update applies a complete disk-document edit with revision+byte-digest CAS.
// The candidate revision must equal expectedRevision; only this writer increments
// it. Cancellation is honored before replace. After the visibility commit point,
// durability completion takes precedence over cancellation and is never rolled back.
func (s *Service) Update(ctx context.Context, expectedRevision uint64, digest [32]byte, candidate Document) (Change, error) {
	leave, e := s.enter(ctx)
	if e != nil {
		return Change{}, e
	}
	defer leave()
	if s.Degraded() {
		return Change{}, uncertain()
	}
	old := s.Snapshot()
	if old.Revision() != expectedRevision || old.Digest() != digest || candidate.Revision != expectedRevision {
		return Change{}, conflict()
	}
	if expectedRevision == math.MaxUint64 {
		return Change{}, invalid()
	}
	candidate = clone(candidate)
	candidate.Revision++
	b, e := Encode(candidate)
	if e != nil {
		return Change{}, e
	}
	next, e := Load(b, s.overrides)
	if e != nil {
		return Change{}, e
	}
	unlock, e := s.store.Lock(ctx, s.path)
	if e != nil {
		return Change{}, safeIO(ctx)
	}
	defer unlock()
	original, perm, e := s.store.Read(s.path)
	if e != nil {
		return Change{}, storageError()
	}
	disk, e := Load(original, Overrides{})
	if e != nil {
		return Change{}, e
	}
	if disk.Revision() != expectedRevision || sha256.Sum256(original) != digest {
		return Change{}, conflict()
	}
	return s.commit(ctx, original, perm, b, next)
}

// Recover unfreezes a degraded writer only if exact pending bytes, safe original
// permissions and plaintext-free parsing survive reread and durability sync.
// Cancellation before publication leaves the writer degraded, including after sync.
func (s *Service) Recover(ctx context.Context, guards ...func(Document) error) (Change, error) {
	leave, e := s.enter(ctx)
	if e != nil {
		return Change{}, e
	}
	defer leave()
	s.mu.RLock()
	pending, perm := s.pending, s.pendingPerm
	s.mu.RUnlock()
	if pending == nil {
		return Change{}, conflict()
	}
	unlock, e := s.store.Lock(ctx, s.path)
	if e != nil {
		return Change{}, safeIO(ctx)
	}
	defer unlock()
	b, actual, e := s.store.Read(s.path)
	if e != nil {
		return Change{}, storageError()
	}
	if sha256.Sum256(b) != pending.Digest() || actual != perm {
		return Change{}, conflict()
	}
	next, e := Load(b, s.overrides)
	if e != nil {
		return Change{}, e
	}
	for _, guard := range guards {
		if e = guard(next.DiskValues()); e != nil {
			return Change{}, e
		}
	}
	if e = ctx.Err(); e != nil {
		return Change{}, e
	}
	if e = s.store.SyncDir(filepath.Dir(s.path)); e != nil {
		return Change{}, uncertain()
	}
	if e = ctx.Err(); e != nil {
		return Change{}, e
	}
	return s.publish(next), nil
}

// Reload explicitly loads an externally atomically edited file after checking the
// caller's currently published revision and digest. It cannot bypass recovery.
func (s *Service) Reload(ctx context.Context, revision uint64, digest [32]byte, guards ...func(Document) error) (Change, error) {
	leave, e := s.enter(ctx)
	if e != nil {
		return Change{}, e
	}
	defer leave()
	if s.Degraded() {
		return Change{}, uncertain()
	}
	old := s.Snapshot()
	if old.Revision() != revision || old.Digest() != digest {
		return Change{}, conflict()
	}
	unlock, e := s.store.Lock(ctx, s.path)
	if e != nil {
		return Change{}, safeIO(ctx)
	}
	defer unlock()
	b, _, e := s.store.Read(s.path)
	if e != nil {
		return Change{}, storageError()
	}
	next, e := Load(b, s.overrides)
	if e != nil {
		return Change{}, e
	}
	if next.Digest() != digest && next.Revision() <= revision {
		return Change{}, conflict()
	}
	for _, guard := range guards {
		if e = guard(next.DiskValues()); e != nil {
			return Change{}, e
		}
	}
	if e = ctx.Err(); e != nil {
		return Change{}, e
	}
	return s.publish(next), nil
}

// commit is the single visibility/durability writer, called with gate and OS lock held.
func (s *Service) commit(ctx context.Context, original []byte, perm Permissions, b []byte, next Snapshot) (Change, error) {
	temp, e := s.store.CreateTemp(filepath.Dir(s.path))
	if e != nil {
		return Change{}, storageError()
	}
	closed := false
	defer func() {
		if !closed {
			_ = temp.Close()
		}
		_ = s.store.Remove(temp.Name())
	}()
	if e = s.store.Preserve(temp.Name(), perm); e != nil {
		return Change{}, storageError()
	}
	n, e := temp.Write(b)
	if e != nil || n != len(b) {
		return Change{}, storageError()
	}
	if e = temp.Sync(); e != nil {
		return Change{}, storageError()
	}
	e = temp.Close()
	closed = true
	if e != nil {
		return Change{}, storageError()
	}
	// Last CAS narrows, but cannot eliminate, a non-cooperating editor's race.
	latest, latestPerm, e := s.store.Read(s.path)
	if e != nil {
		return Change{}, storageError()
	}
	if sha256.Sum256(latest) != sha256.Sum256(original) || latestPerm != perm {
		return Change{}, conflict()
	}
	if e = ctx.Err(); e != nil {
		return Change{}, e
	}
	if e = s.store.Replace(temp.Name(), s.path); e != nil {
		return Change{}, storageError()
	}
	if e = s.store.SyncDir(filepath.Dir(s.path)); e != nil {
		s.mu.Lock()
		s.pending = &next
		s.pendingPerm = perm
		s.mu.Unlock()
		return Change{}, uncertain()
	}
	return s.publish(next), nil
}
