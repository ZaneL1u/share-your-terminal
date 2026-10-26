package admin

import (
	"context"
	"math"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
)

func (a *Account) updatePassword(ctx context.Context, expected config.Admin, revision uint64, password string) (config.Change, error) {
	if a.config.Degraded() {
		return config.Change{}, pe.New(pe.ConfigDurabilityUnknown)
	}
	hash, e := a.hasher.Hash(ctx, password)
	if e != nil {
		return config.Change{}, e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.config.Snapshot()
	d := s.DiskValues()
	if d.Admin != expected {
		return config.Change{}, ErrAccount
	}
	if s.Revision() != revision {
		return config.Change{}, pe.New(pe.ConfigConflict)
	}
	if d.Admin.AuthEpoch >= math.MaxInt64 {
		return config.Change{}, pe.New(pe.InvalidConfig)
	}
	d.Admin.PasswordHash = hash
	d.Admin.AuthEpoch++
	d.Admin.BootstrapPending = false
	change, e := a.config.Update(ctx, s.Revision(), s.Digest(), d)
	if e == nil && change.Published && change.AccountChanged {
		a.secret = ""
		a.consumed = true
	}
	return change, e
}

// Reload serializes explicit external account refresh with login publication.
// Cross-process local resets are visible only after this P01 CAS reload; no
// watcher, polling history or unsafe fallback is installed. Later configuration
// assembly must use this boundary for changes that can affect the account.
func (a *Account) Reload(ctx context.Context, revision uint64, digest [32]byte) (config.Change, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change, e := a.config.Reload(ctx, revision, digest, a.validateAccountPublication)
	a.accountPublished(change, e)
	return change, e
}

// Recover shares the account boundary with login publication. Failed or uncertain
// durability never revokes the active account. Only the durable published result
// may invalidate credentials; HTTP rechecks the published account on every use.
func (a *Account) Recover(ctx context.Context) (config.Change, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change, e := a.config.Recover(ctx, a.validateAccountPublication)
	a.accountPublished(change, e)
	return change, e
}
func (a *Account) accountPublished(change config.Change, e error) {
	if e == nil && change.Published && change.AccountChanged {
		a.secret = ""
		a.consumed = true
	}
}

// ReloadInput performs an explicitly authorized protected-file refresh through
// the same publication boundary as login creation and password reset.
func (a *Account) ReloadInput(ctx context.Context, revision uint64, digest [32]byte) (config.Change, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change, e := a.config.ReloadInput(ctx, revision, digest, a.hasher.Hash, a.validateAccountPublication)
	a.accountPublished(change, e)
	return change, e
}

// UpdateConfig serializes complete typed configuration edits with account publication.
func (a *Account) UpdateConfig(ctx context.Context, revision uint64, digest [32]byte, d config.Document) (config.Change, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.validateAccountPublication(d); e != nil {
		return config.Change{}, e
	}
	change, e := a.config.Update(ctx, revision, digest, d)
	a.accountPublished(change, e)
	return change, e
}

func (a *Account) updateAuthorizedConfig(ctx context.Context, expected config.Admin, revision uint64, digest [32]byte, d config.Document) (config.Change, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.config.Snapshot().DiskValues().Admin != expected {
		return config.Change{}, ErrAccount
	}
	if e := a.validateAccountPublication(d); e != nil {
		return config.Change{}, e
	}
	change, e := a.config.Update(ctx, revision, digest, d)
	a.accountPublished(change, e)
	return change, e
}
func (a *Account) refreshAuthorized(ctx context.Context, expected config.Admin, s config.Snapshot, recover bool) (config.Change, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.config.Snapshot().DiskValues().Admin != expected {
		return config.Change{}, ErrAccount
	}
	var change config.Change
	var e error
	if recover {
		change, e = a.config.Recover(ctx, a.validateAccountPublication)
	} else {
		change, e = a.config.ReloadInput(ctx, s.Revision(), s.Digest(), a.hasher.Hash, a.validateAccountPublication)
	}
	a.accountPublished(change, e)
	return change, e
}

// validateAccountPublication rejects epoch rollback, including hash restoration.
// Caller holds Account.mu; claim-only pending=false keeps its existing epoch.
func (a *Account) validateAccountPublication(d config.Document) error {
	old := a.config.Snapshot().DiskValues().Admin
	if d.Admin.AuthEpoch < old.AuthEpoch || ((d.Admin.PasswordHash != old.PasswordHash || d.Admin.Username != old.Username) && d.Admin.AuthEpoch <= old.AuthEpoch) || (!old.BootstrapPending && d.Admin.BootstrapPending) {
		return pe.New(pe.ConfigConflict)
	}
	return nil
}
