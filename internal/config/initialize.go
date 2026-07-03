package config

import (
	"context"
	"path/filepath"
)

// InitialStore extends the sole writer's filesystem boundary for exclusive first-file creation.
type InitialStore interface {
	FileStore
	CreateExclusive(string) (Temporary, error)
}

// Initialize exclusively creates the first configuration in an existing private
// deployment directory. An existing file, including an invalid one, is never
// overwritten or treated as a request for defaults. Later writes use Update.
func Initialize(ctx context.Context, path string, document Document, overrides Overrides) (*Service, error) {
	return InitializeWithStore(ctx, path, document, overrides, OSStore{})
}

// InitializeWithStore supports bounded fault injection at the actual first-file
// durability boundary. It never returns a Service before publication is durable.
func InitializeWithStore(ctx context.Context, path string, document Document, overrides Overrides, store InitialStore) (*Service, error) {
	path, e := filepath.Abs(path)
	if e != nil {
		return nil, storageError()
	}
	b, e := Encode(document)
	if e != nil {
		return nil, e
	}
	if store == nil {
		store = OSStore{}
	}
	unlock, e := store.Lock(ctx, path)
	if e != nil {
		return nil, safeIO(ctx)
	}
	defer unlock()
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	f, e := store.CreateExclusive(path)
	if e != nil {
		return nil, storageError()
	}
	// Keep a failed first-file attempt: retry must explicitly repair/remove it.
	// This prevents a failed durability barrier from silently bootstrapping again.
	defer f.Close()
	if n, e := f.Write(b); e != nil || n != len(b) {
		return nil, storageError()
	}
	if e = f.Sync(); e != nil {
		return nil, storageError()
	}
	if e = f.Close(); e != nil {
		return nil, storageError()
	}
	if e = store.SyncDir(filepath.Dir(path)); e != nil {
		return nil, uncertain()
	}
	actual, _, e := store.Read(path)
	if e != nil {
		return nil, storageError()
	}
	s, e := Load(actual, overrides)
	if e != nil {
		return nil, e
	}
	return &Service{path: path, store: store, overrides: copyOverrides(overrides), gate: make(chan struct{}, 1), current: s}, nil
}
