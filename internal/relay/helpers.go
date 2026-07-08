package relay

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"golang.org/x/crypto/ssh"
)

// helperExtension carries the authenticated helper fingerprint (hex SHA-256 of
// the SSH wire key) in ssh.Permissions. Permissions never name a route.
const helperExtension = "helper"

// FollowInterval is how often FollowConfig observes the configuration writer.
// A committed helper change takes effect within one interval.
const FollowInterval = 100 * time.Millisecond

// helperSet is the enabled helper key snapshot. list is exactly what targets
// receive; names are present only while the show-helpers switch is on.
type helperSet struct {
	keys map[[32]byte]struct{}
	list protocol.HelperKeys
}

// helperConn is one authenticated gateway connection. close is idempotent.
type helperConn struct{ close func() }

// enabledHelpers derives the target-facing list from one validated document.
// Invalid or duplicate entries are skipped defensively; validation already
// rejects both. Only fingerprints and, when shown, names leave the platform.
func enabledHelpers(d config.Document) (map[[32]byte]struct{}, []protocol.HelperKey) {
	keys := map[[32]byte]struct{}{}
	list := []protocol.HelperKey{}
	for _, h := range d.Helpers {
		if !h.Enabled || len(list) >= config.MaxHelpers {
			continue
		}
		digest, e := protocol.ParseHelperFingerprint(h.Fingerprint())
		if e != nil {
			continue
		}
		if _, dup := keys[digest]; dup {
			continue
		}
		keys[digest] = struct{}{}
		k := protocol.HelperKey{Fingerprint: digest}
		if d.Target.ShowHelpers {
			k.Name = h.Name
		}
		list = append(list, k)
	}
	return keys, list
}

func sameHelperList(a, b []protocol.HelperKey) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// SetHelpers applies one configuration's enabled helper keys. Gateway
// connections authenticated by a key that is no longer enabled are closed
// before SetHelpers returns, and every online target is sent the new list.
// The list revision follows the configuration revision and always increases;
// an unchanged list sends nothing.
func (a *Authority) SetHelpers(d config.Document) {
	keys, list := enabledHelpers(d)
	var closers []func()
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	for fp, conns := range a.helperConns {
		if _, ok := keys[fp]; ok {
			continue
		}
		for c := range conns {
			closers = append(closers, c.close)
		}
		delete(a.helperConns, fp)
	}
	a.helpers.keys = keys
	if !sameHelperList(a.helpers.list.Keys, list) {
		revision := a.helpers.list.Revision + 1
		if d.Revision > revision {
			revision = d.Revision
		}
		a.helpers.list = protocol.HelperKeys{Revision: revision, Keys: list}
		for _, r := range a.routes {
			if r.online && r.mux != nil {
				// Never blocks: the mux retains only the newest unsent list.
				_ = r.mux.SendHelperKeys(a.helpers.list)
			}
		}
	}
	a.mu.Unlock()
	for _, c := range closers {
		c()
	}
}

// candidate has no admission effects: x/crypto also calls it for unsigned
// probes. Any username is accepted; only an enabled helper key authenticates.
func (a *Authority) candidate(key ssh.PublicKey) (*ssh.Permissions, error) {
	if key == nil {
		return nil, ErrAuthorization
	}
	fp := protocol.HelperKeyDigest(key.Marshal())
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.helpers.keys[fp]; a.closed || !ok {
		return nil, ErrAuthorization
	}
	return &ssh.Permissions{Extensions: map[string]string{helperExtension: hex.EncodeToString(fp[:])}}, nil
}

func helperFingerprint(p *ssh.Permissions) (fp [32]byte, ok bool) {
	if p == nil {
		return fp, false
	}
	b, e := hex.DecodeString(p.Extensions[helperExtension])
	if e != nil || len(b) != len(fp) {
		return fp, false
	}
	copy(fp[:], b)
	return fp, true
}

// admitHelper commits one authenticated gateway connection after its signed
// handshake. It rechecks the key under the same lock SetHelpers uses, so a
// connection is either refused here or closed by the revoking SetHelpers.
func (a *Authority) admitHelper(fp [32]byte, closeConn func()) (release func(), ok bool) {
	c := &helperConn{close: closeConn}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, enabled := a.helpers.keys[fp]; a.closed || !enabled {
		return nil, false
	}
	if a.helperConns[fp] == nil {
		a.helperConns[fp] = map[*helperConn]struct{}{}
	}
	a.helperConns[fp][c] = struct{}{}
	return func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if conns := a.helperConns[fp]; conns != nil {
			delete(conns, c)
			if len(conns) == 0 {
				delete(a.helperConns, fp)
			}
		}
	}, true
}

// helperEnabled reports whether fp is in the current enabled snapshot.
func (a *Authority) helperEnabled(fp [32]byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.helpers.keys[fp]
	return ok && !a.closed
}

// HelperConnections counts live authenticated gateway connections, for local
// tests and health only. It never exposes fingerprints or routes.
func (a *Authority) HelperConnections() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, conns := range a.helperConns {
		n += len(conns)
	}
	return n
}

// UpdateHelpers applies one committed configuration's helper set.
func (s *Service) UpdateHelpers(d config.Document) { s.authority.SetHelpers(d) }

// FollowConfig applies every published configuration's helpers and
// registration policy until ctx or the service ends. It compares only the immutable snapshot's revision and
// digest, so an unchanged configuration costs no document copy.
func (s *Service) FollowConfig(ctx context.Context, snapshot func() config.Snapshot) {
	current := snapshot()
	s.ApplyConfig(current.Values())
	revision, digest := current.Revision(), current.Digest()
	for {
		timer := s.clock.NewTimer(FollowInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.ctx.Done():
			timer.Stop()
			return
		case <-timer.C():
		}
		next := snapshot()
		if next.Revision() == revision && next.Digest() == digest {
			continue
		}
		revision, digest = next.Revision(), next.Digest()
		s.ApplyConfig(next.Values())
	}
}

// ApplyConfig applies one committed configuration's helper set and
// registration policy. The admin API calls it directly after a commit so that
// revocation does not wait for the follower; FollowConfig remains the
// fallback for every other writer. A document older than the newest one
// already applied is ignored, so a follower that read its snapshot just
// before an admin commit cannot briefly restore a revoked key.
func (s *Service) ApplyConfig(d config.Document) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.applied && d.Revision < s.appliedRevision {
		return
	}
	s.applied, s.appliedRevision = true, d.Revision
	s.UpdateHelpers(d)
	s.UpdateRegistration(d)
}
