package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"golang.org/x/crypto/ssh"
)

func invitationPlatform(t *testing.T) *certPlatform {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	helper, e := ssh.NewPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	return newCertPlatform(t, helper, true)
}

func platformDocument(p *certPlatform) config.Document {
	d := config.Defaults()
	d.Server.PublicURL = p.server.URL
	return d
}

// TestP09TargetRegistersWithoutInvitationByDefault: the default platform
// admits a target that presents no invitation; flipping to "required" refuses
// new targets explicitly while the running registration stays online.
func TestP09TargetRegistersWithoutInvitationByDefault(t *testing.T) {
	p := invitationPlatform(t)
	d := platformDocument(p)
	id, _ := identity(t)
	running, e := id.DialConfigured(context.Background(), d, protocol.NoInvitation, p.server.Client())
	if e != nil {
		t.Fatal("open registration", e)
	}
	t.Cleanup(running.Close)
	if running.SessionID() == "" || len(running.HostCertificate()) == 0 {
		t.Fatal("open registration missing session identity")
	}
	required := d
	required.Registration.RequireInvitation = true
	p.service.UpdateRegistration(required)
	next, _ := identity(t)
	if _, e = next.DialConfigured(context.Background(), d, protocol.NoInvitation, p.server.Client()); !errors.Is(e, ErrInvitationRequired) {
		t.Fatal("missing invitation not reported explicitly", e)
	}
	var invalid [32]byte
	rand.Read(invalid[:])
	other, _ := identity(t)
	if _, e = other.DialConfigured(context.Background(), d, invalid, p.server.Client()); !errors.Is(e, ErrRegistrationIncomplete) {
		t.Fatal("invalid invitation", e)
	}
	select {
	case <-running.Done():
		t.Fatal("policy flip closed a running registration")
	default:
	}
	invite, e := p.service.Authority().Issue()
	if e != nil {
		t.Fatal(e)
	}
	invited, e := next.DialConfigured(context.Background(), d, invite, p.server.Client())
	if e != nil {
		t.Fatal("issued invitation refused", e)
	}
	t.Cleanup(invited.Close)
	reuse, _ := identity(t)
	if _, e = reuse.DialConfigured(context.Background(), d, invite, p.server.Client()); !errors.Is(e, ErrRegistrationIncomplete) {
		t.Fatal("reused invitation", e)
	}
}

// TestP09TargetAsksForInvitationOnlyWhenRequired: a target started without an
// invitation pauses with ErrInvitationRequired, keeps its consent, and
// completes registration once a local invitation is supplied.
func TestP09TargetAsksForInvitationOnlyWhenRequired(t *testing.T) {
	p := invitationPlatform(t)
	d := platformDocument(p)
	required := d
	required.Registration.RequireInvitation = true
	p.service.UpdateRegistration(required)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target, e := NewTarget(ctx, d, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(target.Stop)
	if e = target.Authorize(true, func(context.Context) (consent.Decision, error) { return consent.No, nil }); e != nil {
		t.Fatal(e)
	}
	if e = target.ConfigureClient(p.server.Client()); e != nil {
		t.Fatal(e)
	}
	if e = target.Resume(); e == nil {
		t.Fatal("resume before start")
	}
	if e = target.Start(protocol.NoInvitation); e != nil {
		t.Fatal(e)
	}
	status := waitStatus(t, target, func(s Status) bool { return s.Paused })
	if !errors.Is(status.Err, ErrInvitationRequired) {
		t.Fatal("paused for another reason", status.Err)
	}
	// Plain retry cannot skip the invitation.
	if e = target.Resume(); e == nil {
		t.Fatal("resume without invitation")
	}
	invite, e := p.service.Authority().Issue()
	if e != nil {
		t.Fatal(e)
	}
	if e = target.NewInvitation(invite); e != nil {
		t.Fatal(e)
	}
	waitStatus(t, target, func(s Status) bool { return s.State == Waiting })
}

func waitStatus(t *testing.T, target *Target, done func(Status) bool) Status {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		s, changed := target.Snapshot()
		if done(s) {
			return s
		}
		select {
		case <-changed:
		case <-deadline:
			t.Fatal("status not reached", s.State, s.Paused, s.Err)
		}
	}
}
