package session

import (
	"sync"

	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"golang.org/x/crypto/ssh"
)

// helperGate is one registration's inner SSH login authority. It accepts only
// keys whose SHA-256 fingerprint is in the latest HELPERKEYS list received on
// that registration's authenticated WSS transport, for any username. Before
// the first list it accepts nothing, and an empty list accepts nothing.
//
// A new list closes every inner connection authenticated by a key it no
// longer contains, independently of the platform closing the outer gateway
// connection. Consent and admission checks stay with Identity and the SSH
// server; the gate only narrows who may log in.
type helperGate struct {
	*Identity
	mu       sync.Mutex
	ready    chan struct{}
	received bool
	keys     map[[32]byte]struct{}
	logins   map[[32]byte]map[*helperLogin]struct{}
	// display holds names and fingerprints only while the platform shows
	// helper names; otherwise it is empty and nothing about helpers is shown.
	display []HelperDisplay
}

// helperLogin is one signed inner connection; revoke is idempotent.
type helperLogin struct{ revoke func() }

func newHelperGate(i *Identity) *helperGate {
	return &helperGate{Identity: i, ready: make(chan struct{}), logins: map[[32]byte]map[*helperLogin]struct{}{}}
}

// Ready closes when the first helper list for this registration arrived.
func (g *helperGate) Ready() <-chan struct{} { return g.ready }

// update installs one validated list (the mux already enforced an increasing
// revision) and closes inner connections of removed keys outside the lock.
func (g *helperGate) update(h protocol.HelperKeys) error {
	keys := make(map[[32]byte]struct{}, len(h.Keys))
	var display []HelperDisplay
	for _, k := range h.Keys {
		keys[k.Fingerprint] = struct{}{}
		if k.Name != "" {
			display = append(display, HelperDisplay{Name: k.Name, Fingerprint: k.FingerprintString()})
		}
	}
	var revoked []*helperLogin
	g.mu.Lock()
	g.keys = keys
	g.display = display
	for fp, set := range g.logins {
		if _, ok := keys[fp]; ok {
			continue
		}
		for l := range set {
			revoked = append(revoked, l)
		}
		delete(g.logins, fp)
	}
	if !g.received {
		g.received = true
		close(g.ready)
	}
	g.mu.Unlock()
	for _, l := range revoked {
		l.revoke()
	}
	return nil
}

// helpers returns a copy of the latest displayable helper list.
func (g *helperGate) helpers() []HelperDisplay {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]HelperDisplay(nil), g.display...)
}

func (g *helperGate) listed(fp [32]byte) bool {
	_, ok := g.keys[fp]
	return g.received && ok
}

// AuthorizeLogin has no effects: x/crypto also calls it for unsigned probes.
// Any username is accepted; only a currently listed helper key authenticates.
func (g *helperGate) AuthorizeLogin(_ string, key ssh.PublicKey) error {
	if e := g.Check(); e != nil {
		return e
	}
	if key == nil {
		return ErrIdentity
	}
	fp := protocol.HelperKeyDigest(key.Marshal())
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.listed(fp) {
		return ErrIdentity
	}
	return nil
}

// TrackLogin commits one signed inner connection. It rechecks the key under
// the lock update uses, so a connection is either refused here or revoked by
// the list that removed its key.
func (g *helperGate) TrackLogin(fp [32]byte, revoke func()) (func(), error) {
	if e := g.Check(); e != nil {
		return nil, e
	}
	if revoke == nil {
		return nil, ErrIdentity
	}
	l := &helperLogin{revoke: revoke}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.listed(fp) {
		return nil, ErrIdentity
	}
	if g.logins[fp] == nil {
		g.logins[fp] = map[*helperLogin]struct{}{}
	}
	g.logins[fp][l] = struct{}{}
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if set := g.logins[fp]; set != nil {
			delete(set, l)
			if len(set) == 0 {
				delete(g.logins, fp)
			}
		}
	}, nil
}
