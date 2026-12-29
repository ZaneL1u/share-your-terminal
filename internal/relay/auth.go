// Package relay owns bounded, memory-only routing authentication.
package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"sync"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
)

// ErrAuthorization is deliberately independent of secret values and lookup results.
var ErrAuthorization = errors.New("relay authorization refused")

// ErrSessionConflict refuses a recovery whose signed session ID is held by a
// different route. The relay never reassigns or hijacks a session ID.
var ErrSessionConflict = errors.New("recovered session ID held by another route")

// ErrOwnerBusy is returned only after valid possession and exact authorization.
// It never displaces an existing owner or reveals information to a wrong key.
var ErrOwnerBusy = errors.New("authenticated route owner busy")

// ErrInvitationRequired is returned only after a valid registration proof that
// carried protocol.NoInvitation while the policy requires an invitation. It
// tells the target to ask its user for one; it reveals nothing about any
// invitation, route or session.
var ErrInvitationRequired = errors.New("registration invitation required")

// Infrastructure must be preprovisioned. New never rotates missing or invalid keys.
// HostCA signs target host certificates. It is optional only so configurations
// created before it existed keep starting: without it ACCEPT carries no host
// certificate, helpers' known_hosts cannot verify targets and connections fail
// closed at the helper. It never changes the deployment identifier.
type Infrastructure struct{ Signing, Gateway, HostCA ed25519.PrivateKey }

// DeploymentID is stable while both persisted public identities remain unchanged.
func (i Infrastructure) DeploymentID() [16]byte {
	return protocol.IdentityID("syt-deployment-v1", i.Signing.Public().(ed25519.PublicKey), i.Gateway.Public().(ed25519.PublicKey))
}

// SigningKeyID is independently domain-separated from the deployment identifier.
func (i Infrastructure) SigningKeyID() [16]byte {
	return protocol.IdentityID("syt-ticket-key-v1", i.Signing.Public().(ed25519.PublicKey))
}
func (i Infrastructure) validate() error {
	s, e := controller.PrivateKey(i.Signing)
	if e != nil {
		return ErrAuthorization
	}
	g, e := controller.PrivateKey(i.Gateway)
	if e != nil || string(s) == string(g) {
		return ErrAuthorization
	}
	if i.HostCA == nil {
		return nil
	}
	ca, e := controller.PrivateKey(i.HostCA)
	if e != nil || string(ca) == string(s) || string(ca) == string(g) {
		return ErrAuthorization
	}
	return nil
}

// AuthLimits bounds all persistent-in-process maps. Zero values are rejected.
type AuthLimits struct {
	Routes, Invitations int
	MaxStreams          uint32
}

// record deliberately has no serializer or management-facing representation.
// sessionID is routing identity: it is returned only to its own target in ACCEPT
// and is never part of SessionView, diagnostics or any log.
type record struct {
	mux        *protocol.Mux
	tuple      protocol.Tuple
	ticket     []byte
	invitation [32]byte
	// invited records consumed an issued invitation; others registered
	// without one under the open policy and hold no consumed entry.
	invited    bool
	generation uint64
	online     bool
	displayID  [16]byte
	sessionID  string
	reports    reports
}

// sessionIDAttempts bounds regeneration after an in-process collision. With 50
// random bits and at most 65,536 routes a single retry is already improbable.
const sessionIDAttempts = 8

// Authority serializes invitation consumption and route ownership. Epoch and all
// session/revocation records vanish on restart; no business expiration exists.
type Authority struct {
	mu             sync.Mutex
	infrastructure Infrastructure
	epoch          [32]byte
	limits         AuthLimits
	issued         map[[32]byte]struct{}
	consumed       map[[32]byte][32]byte
	routes         map[[32]byte]*record
	sessions       map[string][32]byte
	random         io.Reader
	revoked        map[[32]byte]struct{}
	generation     uint64
	closed         bool
	clock          lifecycle.Clock
	maxChannels    uint32
	helpers        helperSet
	helperConns    map[[32]byte]map[*helperConn]struct{}
	// requireInvitation is the registration policy for new registrations
	// only. It is hot: recoveries, ACK refetches and running routes never
	// consult it, so a flip never touches an admitted session.
	requireInvitation bool
}

// NewAuthority starts a fresh epoch with explicit, stable infrastructure keys.
func NewAuthority(i Infrastructure, l AuthLimits) (*Authority, error) {
	if i.validate() != nil || l.Routes <= 0 || l.Routes > 65536 || l.Invitations <= 0 || l.Invitations > 65536 || l.MaxStreams == 0 || l.MaxStreams > 65536 {
		return nil, ErrAuthorization
	}
	i.Signing = append(ed25519.PrivateKey(nil), i.Signing...)
	i.Gateway = append(ed25519.PrivateKey(nil), i.Gateway...)
	if i.HostCA != nil {
		i.HostCA = append(ed25519.PrivateKey(nil), i.HostCA...)
	}
	// The primitive fails closed: an invitation is required until the owner
	// applies a configured policy (Service applies registration.require_invitation).
	a := &Authority{requireInvitation: true, clock: lifecycle.RealClock{}, maxChannels: protocol.MaxTargetChannels, infrastructure: i, limits: l, issued: map[[32]byte]struct{}{}, consumed: map[[32]byte][32]byte{}, routes: map[[32]byte]*record{}, sessions: map[string][32]byte{}, random: rand.Reader, revoked: map[[32]byte]struct{}{}, helperConns: map[[32]byte]map[*helperConn]struct{}{}}
	// Until SetHelpers runs no helper key is enabled; targets still receive
	// a (empty) first list so they never wait for one.
	a.helpers = helperSet{keys: map[[32]byte]struct{}{}, list: protocol.HelperKeys{Revision: 1, Keys: []protocol.HelperKey{}}}
	if _, e := rand.Read(a.epoch[:]); e != nil {
		return nil, ErrAuthorization
	}
	return a, nil
}

// Issue is called only by the authenticated OS-local issuer, never HTTP management.
func (a *Authority) Issue() ([32]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var token [32]byte
	if a.closed || len(a.issued) >= a.limits.Invitations {
		return token, ErrAuthorization
	}
	if _, e := rand.Read(token[:]); e != nil || token == protocol.NoInvitation {
		return token, ErrAuthorization
	}
	a.issued[sha256.Sum256(token[:])] = struct{}{}
	return token, nil
}

// SetRequireInvitation applies the registration policy to new registrations.
// Admitted routes, their recoveries and their ACK refetches are unaffected.
func (a *Authority) SetRequireInvitation(require bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requireInvitation = require
}

// RequireInvitation reports the current registration policy.
func (a *Authority) RequireInvitation() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.requireInvitation
}

// Begin creates one challenge for one admitted transport. The challenge is not a route.
func (a *Authority) Begin(action byte) (*Attempt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || (action != protocol.Register && action != protocol.Recover) {
		return nil, ErrAuthorization
	}
	c := protocol.Challenge{Epoch: a.epoch, DeploymentID: a.infrastructure.DeploymentID()}
	if _, e := rand.Read(c.Nonce[:]); e != nil {
		return nil, ErrAuthorization
	}
	if _, e := rand.Read(c.ConnectionNonce[:]); e != nil {
		return nil, ErrAuthorization
	}
	return &Attempt{authority: a, action: action, challenge: c}, nil
}

// Attempt cannot be copied; even a failed AUTH consumes its challenge.
type Attempt struct {
	mu        sync.Mutex
	authority *Authority
	action    byte
	challenge protocol.Challenge
	used      bool
}

// Challenge returns a detached public challenge.
func (p *Attempt) Challenge() protocol.Challenge { return p.challenge }

// Authenticate proves possession before atomically admitting the route owner.
func (p *Attempt) Authenticate(payload []byte) (protocol.Accept, *Ownership, error) {
	return p.authenticate(payload, false)
}

func (p *Attempt) authenticate(payload []byte, fullName bool) (protocol.Accept, *Ownership, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used {
		return protocol.Accept{}, nil, ErrAuthorization
	}
	p.used = true
	a := p.authority
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return protocol.Accept{}, nil, ErrAuthorization
	}
	var tuple protocol.Tuple
	var digest [32]byte
	var ticket []byte
	// sessionID is the signed ID a recovery carries; a fresh registration
	// draws one below, after every proof and policy check.
	var sessionID string
	fresh, invited := false, false
	if p.action == protocol.Register {
		auth, e := protocol.ParseRegister(payload)
		if e != nil || !ed25519.Verify(ed25519.PublicKey(auth.Tuple.RoutePublic[:]), protocol.RegisterTranscript(p.challenge, auth.Tuple), auth.Signature[:]) {
			return protocol.Accept{}, nil, ErrAuthorization
		}
		tuple = auth.Tuple
		none := auth.Invitation == protocol.NoInvitation
		if !none {
			digest = sha256.Sum256(auth.Invitation[:])
		}
		existing := a.routes[tuple.RouteID]
		_, issued := a.issued[digest]
		consumedBy, consumed := a.consumed[digest]
		switch {
		case !none && issued:
			// An issued invitation is consumed under either policy.
			if existing != nil {
				return protocol.Accept{}, nil, ErrAuthorization
			}
			fresh, invited = true, true
		case !none && consumed && consumedBy == tuple.RouteID && existing != nil && existing.tuple == tuple:
			// ACK refetch by the owner of an invited record.
			ticket = existing.ticket
		case existing != nil && !existing.invited && existing.tuple == tuple:
			// ACK refetch by the owner of a record admitted without an
			// invitation. It is not a new registration, so a policy flip
			// to "required" never strands an admitted target.
			ticket = existing.ticket
		case a.requireInvitation && none:
			return protocol.Accept{}, nil, ErrInvitationRequired
		case a.requireInvitation:
			// Missing, invalid or already consumed invitation.
			return protocol.Accept{}, nil, ErrAuthorization
		default:
			// Open policy: no invitation is needed. Any presented value that
			// is not an issued invitation is ignored, not consumed. Rate,
			// pending-handshake and route caps still bound admission, and
			// helper keys remain the only control entry.
			if existing != nil {
				return protocol.Accept{}, nil, ErrAuthorization
			}
			fresh = true
		}
	} else {
		raw, sig, e := protocol.ParseRecover(payload)
		if e != nil {
			return protocol.Accept{}, nil, ErrAuthorization
		}
		t, e := protocol.ParseTicket(raw)
		if e != nil || t.DeploymentID != a.infrastructure.DeploymentID() || t.SigningKeyID != a.infrastructure.SigningKeyID() || !protocol.VerifyTicket(t, a.infrastructure.Signing.Public().(ed25519.PublicKey)) || !ed25519.Verify(ed25519.PublicKey(t.Tuple.RoutePublic[:]), protocol.RecoverTranscript(p.challenge, raw), sig[:]) {
			return protocol.Accept{}, nil, ErrAuthorization
		}
		tuple = t.Tuple
		ticket = raw
		sessionID = t.SessionID
	}
	if _, blocked := a.revoked[tuple.RouteID]; blocked {
		return protocol.Accept{}, nil, ErrAuthorization
	}
	r := a.routes[tuple.RouteID]
	if r != nil && r.tuple != tuple {
		return protocol.Accept{}, nil, ErrAuthorization
	}
	if r != nil && sessionID != "" && r.sessionID != sessionID {
		// A retained record always holds the ID its ticket was signed with.
		return protocol.Accept{}, nil, ErrAuthorization
	}
	if r != nil && r.online {
		return protocol.Accept{}, nil, ErrOwnerBusy
	}
	if r == nil && !fresh {
		// Recovery of a reclaimed record, including after a platform restart,
		// re-registers the signed session ID the target already displayed. A
		// different route holding it is refused, never displaced.
		if _, taken := a.sessions[sessionID]; taken {
			return protocol.Accept{}, nil, ErrSessionConflict
		}
	}
	// A new record draws its session ID before any reclaim, so a refusal here
	// leaves every existing record untouched.
	if fresh {
		var e error
		if sessionID, e = a.newSessionID(); e != nil {
			return protocol.Accept{}, nil, ErrAuthorization
		}
		t := protocol.Ticket{DeploymentID: a.infrastructure.DeploymentID(), Tuple: tuple, SessionID: sessionID, SigningKeyID: a.infrastructure.SigningKeyID()}
		ticket = protocol.EncodeTicket(protocol.SignTicket(t, a.infrastructure.Signing))
	}
	// Every ACCEPT (registration, ACK refetch and recovery, including after a
	// platform restart) re-issues the host certificate for the route's own
	// session ID and the host key bound into its tuple and ticket, under the
	// current host CA. It is signed before any state changes, so a failure
	// leaves every record untouched.
	certified := sessionID
	if r != nil {
		certified = r.sessionID
	}
	certificate, e := a.infrastructure.hostCertificate(certified, tuple.HostPublic, fullName)
	if e != nil {
		return protocol.Accept{}, nil, ErrAuthorization
	}
	if r == nil && len(a.routes)+len(a.revoked) >= a.limits.Routes {
		// Capacity is concurrent ownership, not a server-lifetime session quota.
		// Reclaim one oldest disconnected record only after all proof/policy checks.
		// Its signed ticket remains valid; its discarded initial ACK cannot be fetched.
		var victim *record
		for _, candidate := range a.routes {
			if !candidate.online && (victim == nil || candidate.generation < victim.generation) {
				victim = candidate
			}
		}
		if victim == nil {
			return protocol.Accept{}, nil, ErrAuthorization
		}
		a.remove(victim.tuple.RouteID)
	}
	if a.generation == ^uint64(0) {
		return protocol.Accept{}, nil, ErrAuthorization
	}
	if r == nil {
		r = &record{tuple: tuple, ticket: append([]byte(nil), ticket...), invitation: digest, invited: invited}
		if _, e := rand.Read(r.displayID[:]); e != nil {
			return protocol.Accept{}, nil, ErrAuthorization
		}
		r.sessionID = sessionID
		a.routes[tuple.RouteID] = r
		a.sessions[sessionID] = tuple.RouteID
	}
	if invited {
		delete(a.issued, digest)
		a.consumed[digest] = tuple.RouteID
	}
	a.generation++
	r.generation = a.generation
	r.online = true
	r.reports.metadataSet = false
	r.reports.sequence = 0
	r.reports.rateCount = 0
	r.reports.rateStart = a.clock.Now()
	return protocol.Accept{Generation: r.generation, Ticket: append([]byte(nil), r.ticket...), MaxStreams: a.limits.MaxStreams, SessionID: r.sessionID, HostCertificate: certificate}, &Ownership{authority: a, route: tuple.RouteID, generation: r.generation}, nil
}

// Ownership releases only its own generation; stale callbacks cannot affect successors.
type Ownership struct {
	authority  *Authority
	route      [32]byte
	generation uint64
}

// Close disconnects without revoking a still-live target's authorization.
func (o *Ownership) Close() {
	if o == nil {
		return
	}
	a := o.authority
	a.mu.Lock()
	defer a.mu.Unlock()
	if r := a.routes[o.route]; r != nil && r.generation == o.generation {
		r.online = false
		r.mux = nil
	}
}

// Revoke is explicit process-local revocation and refuses an overflowing cache.
func (a *Authority) Revoke(route [32]byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.revoked[route]; !ok && len(a.revoked) >= a.limits.Routes {
		return ErrAuthorization
	}
	a.revoked[route] = struct{}{}
	a.remove(route)
	return nil
}
func (a *Authority) remove(route [32]byte) {
	if r := a.routes[route]; r != nil {
		if r.invited {
			delete(a.consumed, r.invitation)
		}
		delete(a.sessions, r.sessionID)
		delete(a.routes, route)
	}
}

// newSessionID draws a session ID not held by any retained route record. The
// caller holds a.mu. A recovered route whose record was reclaimed keeps the
// session ID bound into its signed ticket; it never draws a new one.
func (a *Authority) newSessionID() (string, error) {
	for range sessionIDAttempts {
		id, e := protocol.NewSessionID(a.random)
		if e != nil {
			return "", e
		}
		if _, taken := a.sessions[id]; !taken {
			return id, nil
		}
	}
	return "", ErrAuthorization
}

// sessionRoute resolves a helper-typed session ID (normalized to lowercase) to
// its online route and generation. Unknown, offline and malformed names are
// indistinguishable to the caller. The result never leaves the process.
func (a *Authority) sessionRoute(name string) (route [32]byte, generation uint64, ok bool) {
	id, valid := protocol.ResolveHelperName(name)
	if !valid {
		return route, 0, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	route, found := a.sessions[id]
	r := a.routes[route]
	if !found || r == nil || !r.online || a.closed {
		return [32]byte{}, 0, false
	}
	return route, r.generation, true
}

// ReclaimDisconnected bounds retention without any session TTL. Signed recovery
// tickets can recreate reclaimed records, but consumed invitations never reissue.
func (a *Authority) ReclaimDisconnected() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, r := range a.routes {
		if !r.online {
			a.remove(id)
		}
	}
}

// Counts exposes only aggregate test/health resource counts, never identifiers.
func (a *Authority) Counts() (issued, routes, online, revoked int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range a.routes {
		if r.online {
			online++
		}
	}
	return len(a.issued), len(a.routes), online, len(a.revoked)
}

// Close permanently stops new admission, clears all ephemeral state and
// closes every authenticated helper gateway connection.
func (a *Authority) Close() {
	a.mu.Lock()
	a.closed = true
	clear(a.issued)
	clear(a.consumed)
	clear(a.routes)
	clear(a.sessions)
	clear(a.revoked)
	conns := a.helperConns
	a.helperConns = map[[32]byte]map[*helperConn]struct{}{}
	a.helpers.keys = map[[32]byte]struct{}{}
	a.mu.Unlock()
	for _, set := range conns {
		for c := range set {
			c.close()
		}
	}
}
