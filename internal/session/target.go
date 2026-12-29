package session

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/metrics"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/sshserver"
)

// State is target-local lifecycle state, never a relay administration DTO.
type State string

const (
	Created        State = "created"
	ConsentPending State = "consent_pending"
	Authorized     State = "authorized"
	Registering    State = "registering"
	Waiting        State = "waiting"
	Connected      State = "connected"
	Reconnecting   State = "reconnecting"
	Stopping       State = "stopping"
	Stopped        State = "stopped"
	Denied         State = "denied"
)

// Status contains fixed non-secret local state. Generation is process-local and
// monotonic even when a restarted relay's own generation starts over.
type Status struct {
	State                    State
	Generation               uint64
	Losses                   uint64
	AuthenticatedConnections int
	Paused                   bool
	CleanupFailed            bool
	Err                      error
}

// Target is the sole owner of a process's consent, identity and recovery loop.
// No command bytes or stream state are kept here. Stop is external to session
// workers, irreversibly revokes admission and joins all owned work.
type Target struct {
	mu                     sync.Mutex
	ctx                    context.Context
	cancel                 context.CancelFunc
	status                 Status
	changed                chan struct{}
	done                   chan struct{}
	finish                 sync.Once
	started                bool
	preparing              bool
	prepareDone            chan struct{}
	admission              *lifecycle.Session
	identity               *Identity
	invite                 [32]byte
	resume                 chan struct{}
	settings               config.Document
	client                 *http.Client
	clock                  lifecycle.Clock
	execution              *sshserver.ExecutionOptions
	processOptions         *process.Options
	diagnosticRegistration *Registration
	lastDiagnostics        TargetTransportDiagnostics
	traffic                metrics.Counter
	// share is the latest local helper connection information. It is target
	// display material only: never logged, persisted or sent to the platform.
	share           Share
	gatewayFetching bool
}

// TargetTransportDiagnostics is one detached registration observation. Generation
// is process-local, never the relay's generation. Unavailable transport is zero.
type TargetTransportDiagnostics struct {
	Generation uint64
	Available  bool
	Active     bool
	Transport  protocol.LocalDiagnostics
}

// TargetLocalDiagnostics separates the current attempt from the last joined
// registration. Last is a fixed value, never a retained registration or history.
type TargetLocalDiagnostics struct {
	Current TargetTransportDiagnostics
	Last    TargetTransportDiagnostics
}

// LocalDiagnostics pulls the existing registration outside the target lock,
// then validates its ownership. A racing retirement returns an unavailable
// current value and the latest completed Last, without retrying or joining.
func (t *Target) LocalDiagnostics() TargetLocalDiagnostics {
	t.mu.Lock()
	r, gen := t.diagnosticRegistration, t.status.Generation
	d := TargetLocalDiagnostics{Current: TargetTransportDiagnostics{Generation: gen}, Last: t.lastDiagnostics}
	t.mu.Unlock()
	if r == nil {
		return d
	}
	transport := r.LocalDiagnostics()
	t.mu.Lock()
	defer t.mu.Unlock()
	d = TargetLocalDiagnostics{Current: TargetTransportDiagnostics{Generation: t.status.Generation}, Last: t.lastDiagnostics}
	if r == t.diagnosticRegistration && gen == t.status.Generation && t.ctx.Err() == nil && (t.status.State == Waiting || t.status.State == Connected) {
		d.Current.Available = true
		d.Current.Transport = transport
		d.Current.Active = !transport.Closed
	}
	return d
}

// retireDiagnostics runs only in the recovery owner, after Registration.Close
// joined all workers and finalized the selected transport cause.
func (t *Target) retireDiagnostics(r *Registration, gen uint64) {
	transport := r.LocalDiagnostics()
	t.mu.Lock()
	defer t.mu.Unlock()
	if gen == t.status.Generation {
		t.diagnosticRegistration = nil
		t.lastDiagnostics = TargetTransportDiagnostics{Generation: gen, Available: true, Transport: transport}
	}
}

// NewTarget creates an inert target. Authorize must finish before Start.
func NewTarget(ctx context.Context, d config.Document, client *http.Client, clock lifecycle.Clock) (*Target, error) {
	if ctx == nil || ValidateTransport(d) != nil {
		return nil, ErrTransportSettings
	}
	if clock == nil {
		clock = lifecycle.RealClock{}
	}
	child, cancel := context.WithCancel(ctx)
	return &Target{ctx: child, cancel: cancel, status: Status{State: Created}, changed: make(chan struct{}), done: make(chan struct{}), resume: make(chan struct{}, 1), settings: d, client: client, clock: clock}, nil
}
func (t *Target) signal() { close(t.changed); t.changed = make(chan struct{}) }

// Snapshot atomically returns state and its next change signal. Observers cannot
// block the state owner and do not receive an unbounded event history.
func (t *Target) Snapshot() (Status, <-chan struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	status := t.status
	if t.execution != nil && t.execution.Runner != nil {
		status.CleanupFailed = t.execution.Runner.Diagnostics().Failed()
	}
	return status, t.changed
}

// Authorize requests consent once, then generates identities behind the original
// live grant. Denial ends the target without a registration side effect.
func (t *Target) Authorize(skip bool, prompt consent.Prompt) error {
	t.mu.Lock()
	if t.status.State != Created || t.ctx.Err() != nil {
		t.mu.Unlock()
		return pe.New(pe.ConsentRequired)
	}
	t.status.State = ConsentPending
	t.preparing = true
	t.prepareDone = make(chan struct{})
	t.signal()
	t.mu.Unlock()
	grant, e := consent.Request(t.ctx, skip, prompt)
	consentDenied := e != nil
	var a *lifecycle.Session
	var i *Identity
	if e == nil {
		a, e = lifecycle.Admit(t.ctx, grant)
	}
	if e == nil {
		i, e = New(a)
	}
	var execution *sshserver.ExecutionOptions
	if e == nil && t.processOptions != nil {
		execution, e = executionPolicy(t.settings, *t.processOptions, a)
	}
	t.mu.Lock()
	if e != nil || t.ctx.Err() != nil || t.status.State == Stopping {
		if e == nil {
			e = pe.New(pe.Cancelled)
		}
		if t.ctx.Err() == nil && t.status.State != Stopping && t.status.State != Stopped {
			if consentDenied {
				t.status.State = Denied
			} else {
				t.status.State = Stopping
			}
		}
		t.status.Err = e
		t.signal()
		t.mu.Unlock()
		if a != nil {
			a.Stop()
		}
		grant.Revoke()
		t.mu.Lock()
		t.status.State = Stopped
		t.preparing = false
		close(t.prepareDone)
		t.finish.Do(func() { close(t.done) })
		t.signal()
		t.mu.Unlock()
		return e
	}
	t.admission = a
	t.identity = i
	t.execution = execution
	if execution != nil && execution.Runner != nil {
		diagnostics := execution.Runner.Diagnostics()
		// A single admission-owned observer exposes only a sticky fixed diagnostic.
		// Reporting never waits for this observer and cannot affect remote bytes.
		_ = a.Go(func(life context.Context) {
			select {
			case <-life.Done():
				return
			case <-diagnostics.Changed():
			}
			t.mu.Lock()
			t.status.CleanupFailed = true
			t.signal()
			t.mu.Unlock()
		})
	}
	t.status.State = Authorized
	t.preparing = false
	close(t.prepareDone)
	t.signal()
	t.mu.Unlock()
	return nil
}

// Start begins exactly one owned loop with the initial invitation tuple.
// invite is protocol.NoInvitation when no invitation was supplied.
func (t *Target) Start(invite [32]byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.started || t.status.State != Authorized || t.ctx.Err() != nil {
		return pe.New(pe.ConsentRequired)
	}
	t.started = true
	t.invite = invite
	go t.run()
	return nil
}

// Identity returns the stable target-local identity after consent. It cannot
// bypass the underlying admission checks after cancellation or Stop.
func (t *Target) Identity() (*Identity, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.identity == nil || t.ctx.Err() != nil {
		return nil, pe.New(pe.ConsentRequired)
	}
	return t.identity, t.identity.Check()
}

// Resume retries a paused failure only on explicit local action, with the same
// consent and keys. NewInvitation is required for incomplete first registration
// and for a platform that requires an invitation.
func (t *Target) Resume() error { return t.resumeWith(nil) }

// NewInvitation replaces only an incomplete or invitation-required initial
// registration's invitation.
// It does not create a new grant, tuple, identity or connection bundle.
func (t *Target) NewInvitation(invite [32]byte) error { return t.resumeWith(&invite) }
func (t *Target) resumeWith(invite *[32]byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.status.Paused || t.ctx.Err() != nil || t.status.State != Reconnecting {
		return pe.New(pe.Cancelled)
	}
	incomplete := errors.Is(t.status.Err, ErrRegistrationIncomplete) || errors.Is(t.status.Err, ErrInvitationRequired)
	if incomplete != (invite != nil) {
		return pe.New(pe.Unauthorized)
	}
	if invite != nil {
		t.invite = *invite
	}
	t.status.Paused = false
	t.status.Err = nil
	t.signal()
	t.resume <- struct{}{}
	return nil
}

func (t *Target) run() {
	defer t.finish.Do(func() { close(t.done) })
	// This goroutine is owned by Target, never by admission.Go. Joining the
	// admission here cannot self-join its own worker.
	defer func() {
		t.cancel()
		t.admission.Stop()
		t.mu.Lock()
		t.status.State = Stopped
		t.status.AuthenticatedConnections = 0
		t.status.Paused = false
		t.signal()
		t.mu.Unlock()
	}()
	var backoff lifecycle.Backoff
	for {
		t.mu.Lock()
		if t.ctx.Err() != nil {
			t.mu.Unlock()
			return
		}
		if t.status.Generation == ^uint64(0) {
			t.mu.Unlock()
			return
		}
		t.status.Generation++
		gen := t.status.Generation
		if gen == 1 {
			t.status.State = Registering
		} else {
			t.status.State = Reconnecting
		}
		invite := t.invite
		t.signal()
		t.mu.Unlock()
		epoch := t.traffic.Begin(gen, t.clock.Now())
		r, e := t.identity.dial(t.ctx, t.settings, invite, t.client, t.clock, func(ctx context.Context) (func(), error) { return t.admitConnection(ctx, gen) }, t.execution, epoch)
		if e != nil {
			epoch.Retire(t.clock.Now())
		}
		if e == nil {
			backoff.Reset()
			t.mu.Lock()
			if t.ctx.Err() == nil {
				t.diagnosticRegistration = r
				// Always the latest ACCEPT's session ID, even across recovery.
				t.share.SessionID = t.identity.helperName(r.SessionID())
				t.share.Helpers = r.Helpers()
				t.fetchGatewayLocked()
				t.status.State = Waiting
				if t.status.AuthenticatedConnections > 0 {
					t.status.State = Connected
				}
				t.status.Err = nil
				t.signal()
			}
			t.mu.Unlock()
			select {
			case <-t.ctx.Done():
			case <-r.Done():
			}
			r.Close()
			t.retireDiagnostics(r, gen)
			if t.ctx.Err() != nil {
				return
			}
			e = r.Err()
			t.mu.Lock()
			if t.ctx.Err() != nil {
				t.mu.Unlock()
				return
			}
			t.status.Losses++
			t.status.AuthenticatedConnections = 0
			t.signal()
			t.mu.Unlock()
		}
		if t.ctx.Err() != nil {
			return
		}
		class := pe.TransientTransport
		if !t.identity.HasTicket() {
			class = pe.IdempotentFetch
		}
		retry := pe.CanRetry(e, class)
		t.mu.Lock()
		if t.ctx.Err() != nil {
			t.mu.Unlock()
			return
		}
		t.status.State = Reconnecting
		t.status.Err = e
		t.status.Paused = !retry
		t.signal()
		t.mu.Unlock()
		if retry {
			if lifecycle.Wait(t.ctx, t.clock, backoff.Next()) != nil {
				return
			}
		} else {
			select {
			case <-t.ctx.Done():
				return
			case <-t.resume:
				backoff.Reset()
			}
		}
	}
}

// fetchGatewayLocked starts at most one admission-owned read of the
// platform's public known_hosts while the gateway address is unknown. It runs
// after a successful registration, so a failed read is retried with the next
// one. Stop joins it with the admission.
func (t *Target) fetchGatewayLocked() {
	if t.share.Gateway.Host != "" || t.gatewayFetching || t.admission == nil {
		return
	}
	origin, client, clock, timeout := t.settings.Server.PublicURL, t.client, t.clock, t.settings.Session.UnauthenticatedHandshakeTimeout.Duration()
	if t.admission.Go(func(life context.Context) {
		g, e := fetchGateway(life, clock, timeout, origin, client)
		t.mu.Lock()
		defer t.mu.Unlock()
		t.gatewayFetching = false
		if t.ctx.Err() == nil {
			t.share.GatewayFailed = e != nil
			if e == nil {
				t.share.Gateway = g
			}
			t.signal()
		}
	}) == nil {
		t.gatewayFetching = true
		t.share.GatewayFailed = false
	}
}

// Share returns the latest local helper connection information. The helper
// list is read from the current registration outside the target lock, as
// LocalDiagnostics does; during recovery the last known values remain.
func (t *Target) Share() Share {
	t.mu.Lock()
	r := t.diagnosticRegistration
	t.mu.Unlock()
	var helpers []HelperDisplay
	if r != nil {
		helpers = r.Helpers()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if r != nil && r == t.diagnosticRegistration {
		t.share.Helpers = helpers
	}
	s := t.share
	s.Helpers = append([]HelperDisplay(nil), s.Helpers...)
	return s
}

// admitConnection linearizes signed SSH admission with Stop and generation changes.
// The release closure carries its generation and is idempotent; stale releases
// cannot decrement a newer generation. No queue, goroutine or joining callback.
func (t *Target) admitConnection(ctx context.Context, gen uint64) (func(), error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ctx.Err() != nil || gen != t.status.Generation || t.ctx.Err() != nil || t.admission.Check() != nil || t.status.State == Stopping || t.status.State == Stopped {
		return nil, pe.New(pe.Cancelled)
	}
	t.status.AuthenticatedConnections++
	if t.status.State == Waiting {
		t.status.State = Connected
	}
	t.signal()
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			if gen != t.status.Generation || t.ctx.Err() != nil {
				return
			}
			t.status.AuthenticatedConnections--
			if t.status.AuthenticatedConnections == 0 && t.status.State == Connected {
				t.status.State = Waiting
			}
			t.signal()
		})
	}, nil
}

// Stop rejects new work immediately, cancels backoff/handshakes and joins workers.
// Concurrent calls all join; calling from an owned worker is prohibited.
func (t *Target) Stop() {
	t.mu.Lock()
	t.cancel()
	t.diagnosticRegistration = nil
	if t.status.State != Stopped {
		t.status.State = Stopping
		t.signal()
	}
	a, started, preparing, prepared := t.admission, t.started, t.preparing, t.prepareDone
	t.mu.Unlock()
	if a != nil {
		a.Stop()
	}
	if preparing {
		<-prepared
	}
	if started {
		<-t.done
	}
	t.mu.Lock()
	t.status.State = Stopped
	t.status.AuthenticatedConnections = 0
	t.status.Paused = false
	t.finish.Do(func() { close(t.done) })
	t.signal()
	t.mu.Unlock()
}

// Done closes when terminal cleanup has joined, including denial or stop before Start.
func (t *Target) Done() <-chan struct{} { return t.done }

// ConfigureClient installs explicit TLS trust before starting transport work.
// It is rejected after Start and cannot mutate an already running connection.
func (t *Target) ConfigureClient(client *http.Client) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.started || t.status.State != Authorized || t.ctx.Err() != nil {
		return pe.New(pe.Cancelled)
	}
	t.client = client
	return nil
}

// MetricsSnapshot reads the current process totals at the target owned monotonic clock.
func (t *Target) MetricsSnapshot() metrics.Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.traffic.Snapshot(t.clock.Now())
	if s.Generation != t.status.Generation || t.ctx.Err() != nil || (t.status.State != Waiting && t.status.State != Connected) {
		s.Connected = false
	}
	if s.Connected && t.diagnosticRegistration != nil {
		s.RelayPostWrite = relayLatency(t.diagnosticRegistration.LocalDiagnostics())
	}
	return s
}
