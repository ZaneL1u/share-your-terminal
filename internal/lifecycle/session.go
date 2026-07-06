package lifecycle

import (
	"context"
	"sync"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
)

// Session is the P01 consent admission boundary, not a transport or SSH server.
// It must not be copied. Its zero value denies access. Later constructors must
// accept a live Session and check admission, not use the generic Owner directly.
// Workers must obey Context cancellation and must not call Stop on their Session.
type Session struct {
	mu        sync.Mutex
	grant     consent.Grant
	owner     *Owner
	stopWatch func() bool
	stopped   bool
}

// Admit requires a live process-local grant. Parent cancellation permanently
// stops this session; it does not grant permission to create a replacement.
func Admit(parent context.Context, grant consent.Grant) (*Session, error) {
	if parent == nil || parent.Err() != nil {
		return nil, pe.New(pe.ConsentRequired)
	}
	grantCtx, err := grant.Context()
	if err != nil {
		return nil, err
	}
	owner := New(parent)
	s := &Session{grant: grant, owner: owner}
	s.stopWatch = context.AfterFunc(grantCtx, owner.cancel)
	if err := s.Check(); err != nil {
		s.Stop()
		return nil, err
	}
	return s, nil
}

// Check validates current admission. It cannot revive a stopped session.
func (s *Session) Check() error {
	if s == nil {
		return pe.New(pe.ConsentRequired)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.check()
}
func (s *Session) check() error {
	if s.stopped || s.owner == nil || s.owner.ctx.Err() != nil {
		return pe.New(pe.ConsentRequired)
	}
	return s.grant.Check()
}

// Go admits caller-owned work only while the session remains authorized.
// Callers must enforce their own concurrency budgets before admission.
// Admission races linearize at the check; cancellation may immediately follow.
func (s *Session) Go(fn func(context.Context)) error {
	if s == nil {
		return pe.New(pe.ConsentRequired)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	return s.owner.Go(fn)
}

// Stop irrevocably revokes the grant, cancels and joins work. Concurrent calls
// all join. Recovery callbacks cannot clear the stopped state or replace grants.
func (s *Session) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.stopped = true
	s.grant.Revoke()
	owner := s.owner
	if s.stopWatch != nil {
		s.stopWatch()
	}
	s.mu.Unlock()
	if owner != nil {
		owner.Close()
	}
}
