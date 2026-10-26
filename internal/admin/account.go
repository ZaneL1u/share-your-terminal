package admin

import (
	"context"
	"math"
	"sync"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
)

// Account serializes bootstrap claim/reset within one serving process. The
// configuration CAS and stable OS lock reject cross-process stale writers.
type Account struct {
	mu       sync.Mutex
	config   *config.Service
	hasher   *Hasher
	secret   string
	consumed bool
}

// Open refreshes a pending bootstrap on each process start. Claimed accounts
// never generate a bootstrap secret on restart. Only a salted hash is written.
func Open(ctx context.Context, service *config.Service) (*Account, error) {
	if service == nil || service.Degraded() {
		return nil, ErrAccount
	}
	a := &Account{config: service, hasher: NewHasher()}
	s := service.Snapshot()
	d := s.DiskValues()
	if !d.Admin.BootstrapPending {
		if ValidateHash(d.Admin.PasswordHash) != nil {
			return nil, ErrAccount
		}
		a.consumed = true
		return a, nil
	}
	password, e := RandomPassword()
	if e != nil {
		return nil, e
	}
	hash, e := a.hasher.Hash(ctx, password)
	if e != nil {
		return nil, e
	}
	if d.Admin.AuthEpoch >= math.MaxInt64 {
		return nil, ErrAccount
	}
	d.Admin.AuthEpoch++
	d.Admin.PasswordHash = hash
	change, e := service.Update(ctx, s.Revision(), s.Digest(), d)
	if e != nil || !change.Published {
		return nil, ErrAccount
	}
	a.secret = password
	return a, nil
}

// Claim consumes the sole attempt before writing. No failure, cancellation,
// unknown durability, or delivery loss permits another claim in this process.
// The secret is released only after the pending=false update is durable.
func (a *Account) Claim(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.consumed || a.secret == "" || ctx.Err() != nil {
		return "", ErrAccount
	}
	a.consumed = true
	secret := a.secret
	a.secret = ""
	s := a.config.Snapshot()
	d := s.DiskValues()
	if !d.Admin.BootstrapPending {
		return "", ErrAccount
	}
	d.Admin.BootstrapPending = false
	change, e := a.config.Update(ctx, s.Revision(), s.Digest(), d)
	if e != nil || !change.Published || ctx.Err() != nil {
		return "", ErrAccount
	}
	return secret, nil
}

// Reset is a deliberate local recovery action; it revokes the account epoch
// after durable publication and never regenerates bootstrap state. It also
// clears any TOTP secret: local reset is the documented lost-device recovery.
func (a *Account) Reset(ctx context.Context, password string) (config.Change, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	hash, e := a.hasher.Hash(ctx, password)
	if e != nil {
		return config.Change{}, e
	}
	s := a.config.Snapshot()
	d := s.DiskValues()
	if d.Admin.AuthEpoch >= math.MaxInt64 {
		return config.Change{}, ErrAccount
	}
	d.Admin.PasswordHash = hash
	d.Admin.AuthEpoch++
	d.Admin.BootstrapPending = false
	d.Admin.TOTPSecret = ""
	change, e := a.config.Update(ctx, s.Revision(), s.Digest(), d)
	if e == nil && change.Published {
		a.secret = ""
		a.consumed = true
	}
	return change, e
}

// Verify authenticates only against the currently published account.
func (a *Account) Verify(ctx context.Context, password string) error {
	return a.hasher.Verify(ctx, a.config.Snapshot().DiskValues().Admin.PasswordHash, password)
}

// Close drops the in-memory secret. Go/OS copies are not a zero-residue guarantee.
func (a *Account) Close() { a.mu.Lock(); defer a.mu.Unlock(); a.secret = ""; a.consumed = true }

// Endpoint owns an OS-authenticated bootstrap listener and joins on Close.
type Endpoint struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// Close cancels and joins every outstanding local operation; repeated calls wait.
func (e *Endpoint) Close() { e.cancel(); <-e.done }

// ForLocalReset opens deliberate local recovery without refreshing a pending
// bootstrap. Invalid reset input therefore cannot mutate the deployed account.
// It supplies no claim secret and is not an authenticated HTTP reset path.
func ForLocalReset(service *config.Service) (*Account, error) {
	if service == nil || service.Degraded() {
		return nil, ErrAccount
	}
	d := service.Snapshot().DiskValues()
	if d.Admin.PasswordHash != "" && ValidateHash(d.Admin.PasswordHash) != nil {
		return nil, ErrAccount
	}
	return &Account{config: service, hasher: NewHasher(), consumed: true}, nil
}

func closeOnCancel(ctx context.Context, closeResource func()) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { closeResource(); close(done) })
	return func() {
		if !stop() {
			<-done
		}
	}
}
