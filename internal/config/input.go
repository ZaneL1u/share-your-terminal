package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"math"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// PasswordHasher is the separately bounded local password conversion boundary.
// It must honor cancellation and return a validated encoded hash, never plaintext.
type PasswordHasher func(context.Context, string) (string, error)

// parseInput recognizes exactly one temporary field in otherwise strict schema 1.
// Normal Load and Encode continue to reject/unrepresent plaintext.
func parseInput(raw []byte, o Overrides) (Snapshot, string, error) {
	if len(raw) == 0 || len(raw) > MaxDocumentBytes {
		return Snapshot{}, "", invalid()
	}
	var fields map[string]any
	if toml.NewDecoder(bytes.NewReader(raw)).Decode(&fields) != nil {
		return Snapshot{}, "", invalid()
	}
	password := ""
	if admin, ok := fields["admin"].(map[string]any); ok {
		if v, exists := admin["password_plaintext"]; exists {
			var good bool
			password, good = v.(string)
			if !good || len(password) < 12 || len(password) > 1024 || !safeText(password, 1024) || strings.HasPrefix(password, "$argon2id$") {
				return Snapshot{}, "", invalid()
			}
			delete(admin, "password_plaintext")
		}
	}
	sanitized, e := toml.Marshal(fields)
	if e != nil {
		return Snapshot{}, "", invalid()
	}
	snap, e := Load(sanitized, o)
	if e != nil {
		return Snapshot{}, "", e
	}
	snap.digest = sha256.Sum256(raw)
	return snap, password, nil
}

// OpenInput is deliberate startup-only local input conversion. It returns no
// service until plaintext-free bytes are durable. There is no fallback account.
func OpenInput(ctx context.Context, path string, o Overrides, store FileStore, hash PasswordHasher) (*Service, error) {
	if store == nil {
		store = OSStore{}
	}
	abs, e := filepath.Abs(path)
	if e != nil {
		return nil, storageError()
	}
	unlock, e := store.Lock(ctx, abs)
	if e != nil {
		return nil, safeIO(ctx)
	}
	defer unlock()
	raw, perm, e := store.Read(abs)
	if e != nil {
		return nil, storageError()
	}
	snap, password, e := parseInput(raw, o)
	if e != nil {
		return nil, e
	}
	s := &Service{path: abs, store: store, overrides: copyOverrides(o), gate: make(chan struct{}, 1), current: snap}
	if password == "" {
		return s, nil
	}
	candidate, e := convert(ctx, snap.DiskValues(), password, hash)
	if e != nil {
		return nil, e
	}
	b, e := Encode(candidate)
	if e != nil {
		return nil, e
	}
	next, e := Load(b, o)
	if e != nil {
		return nil, e
	}
	if _, e = s.commit(ctx, raw, perm, b, next); e != nil {
		return nil, e
	}
	return s, nil
}
func convert(ctx context.Context, d Document, password string, hash PasswordHasher) (Document, error) {
	if hash == nil || d.Revision >= math.MaxInt64 || d.Admin.AuthEpoch >= math.MaxInt64 {
		return Document{}, invalid()
	}
	encoded, e := hash(ctx, password)
	if e != nil {
		return Document{}, e
	}
	d.Admin.PasswordHash = encoded
	d.Admin.AuthEpoch++
	d.Admin.BootstrapPending = false
	d.Revision++
	if d.Validate() != nil {
		return Document{}, invalid()
	}
	return d, nil
}

// ReloadInput is an explicitly authorized protected-file change check. It uses
// the current revision/digest CAS, never publishes plaintext, and freezes while
// degraded. Call through Account.ReloadInput to share login publication locking.
func (s *Service) ReloadInput(ctx context.Context, revision uint64, digest [32]byte, hash PasswordHasher, guards ...func(Document) error) (Change, error) {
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
	raw, perm, e := s.store.Read(s.path)
	if e != nil {
		return Change{}, storageError()
	}
	next, password, e := parseInput(raw, s.overrides)
	if e != nil {
		return Change{}, e
	}
	if next.Digest() != digest && next.Revision() <= revision {
		return Change{}, conflict()
	}
	if password == "" {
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
	candidate, e := convert(ctx, next.DiskValues(), password, hash)
	if e != nil {
		return Change{}, e
	}
	for _, guard := range guards {
		if e = guard(candidate); e != nil {
			return Change{}, e
		}
	}
	b, e := Encode(candidate)
	if e != nil {
		return Change{}, e
	}
	next, e = Load(b, s.overrides)
	if e != nil {
		return Change{}, e
	}
	return s.commit(ctx, raw, perm, b, next)
}
