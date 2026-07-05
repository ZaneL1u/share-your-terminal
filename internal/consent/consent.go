// Package consent issues nonserializable, process-local authorization grants.
package consent

import (
	"context"
	"crypto/rand"
	"errors"

	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
)

// Decision is an explicit local user's response; its zero value denies access.
type Decision uint8

const (
	// No is the default response, including absent local input.
	No Decision = iota
	// Yes denotes deliberate acceptance by the local user.
	Yes
)

// Prompt obtains a deliberate decision from local input, never a remote source.
// It must honor ctx and return on cancellation; Request starts no goroutines.
// The UI adapter owns terminal detection and input cleanup. EOF is denial.
type Prompt func(ctx context.Context) (Decision, error)

type state struct {
	nonce    [32]byte
	decision Decision
	ctx      context.Context
	cancel   context.CancelFunc
}

// Grant holds shared revocation state. Copies share cancellation, never renew it.
// Its zero value is invalid. It contains no public credential or routing identity.
// It cannot defend against malicious code inside the same trusted process.
type Grant struct{ state *state }

// Request issues a grant only after explicit launch --yes or a local Yes response.
// launchYes must come from the current process's explicit launch option, never
// configuration reload, an environment default, or a network callback.
func Request(ctx context.Context, launchYes bool, prompt Prompt) (Grant, error) {
	if ctx == nil || ctx.Err() != nil {
		return Grant{}, refused()
	}
	decision := No
	if launchYes {
		decision = Yes
	} else if prompt != nil {
		var err error
		decision, err = prompt(ctx)
		if err != nil {
			return Grant{}, refused()
		}
	}
	if decision != Yes || ctx.Err() != nil {
		return Grant{}, refused()
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Grant{}, pe.New(pe.Internal)
	}
	child, cancel := context.WithCancel(ctx)
	g := Grant{&state{nonce: nonce, decision: decision, ctx: child, cancel: cancel}}
	if g.Check() != nil {
		cancel()
		return Grant{}, refused()
	}
	return g, nil
}
func refused() error { return pe.New(pe.ConsentRequired) }

// Check rejects missing, revoked, or cancelled grants without time-based expiry.
func (g Grant) Check() error {
	if g.state == nil || g.state.nonce == [32]byte{} || g.state.decision != Yes || g.state.ctx.Err() != nil {
		return refused()
	}
	return nil
}

// Context returns the live cancellation context; consumers must still Check at
// each admission, and stop already admitted work when this context is cancelled.
func (g Grant) Context() (context.Context, error) {
	if err := g.Check(); err != nil {
		return nil, err
	}
	return g.state.ctx, nil
}

// Revoke irreversibly cancels all copies. Repeated calls and zero grants are safe.
func (g Grant) Revoke() {
	if g.state != nil {
		g.state.cancel()
	}
}
func serializationError() error { return errors.New("consent grants cannot be serialized") }

// MarshalJSON refuses persistence even for a zero grant.
func (Grant) MarshalJSON() ([]byte, error) { return nil, serializationError() }

// UnmarshalJSON refuses restoration from any input.
func (*Grant) UnmarshalJSON([]byte) error { return serializationError() }

// MarshalText refuses text persistence.
func (Grant) MarshalText() ([]byte, error) { return nil, serializationError() }

// UnmarshalText refuses text restoration.
func (*Grant) UnmarshalText([]byte) error { return serializationError() }

// GobEncode refuses gob persistence.
func (Grant) GobEncode() ([]byte, error) { return nil, serializationError() }

// GobDecode refuses gob restoration.
func (*Grant) GobDecode([]byte) error { return serializationError() }
