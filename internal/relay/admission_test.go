package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
)

func TestP02PreHeaderAdmissionAndRelease(t *testing.T) {
	d := config.Defaults()
	d.Limits.MaxPendingHandshakes = 1
	s, _ := testService(t, d)
	first, peer := net.Pipe()
	defer peer.Close()
	s.httpState(first, http.StateNew)
	rejected, other := net.Pipe()
	defer other.Close()
	s.httpState(rejected, http.StateNew)
	_ = other.SetWriteDeadline(time.Now().Add(time.Second))
	if _, e := other.Write([]byte{1}); e == nil {
		t.Fatal("slow header socket exceeded cap")
	}
	if s.admitKind("synthetic", true) {
		s.releasePending()
		s.wg.Done()
		t.Fatal("raw socket did not consume shared pending quota")
	}
	s.httpState(first, http.StateActive)
	if !s.admitKind("synthetic", true) {
		t.Fatal("header slot not released")
	}
	s.releasePending()
	s.wg.Done()
	s.httpState(first, http.StateIdle)
	s.httpState(first, http.StateHijacked)
	first.Close()
	s.httpState(first, http.StateClosed)
	s.mu.Lock()
	pending, sockets := s.pending, len(s.httpSockets)
	s.mu.Unlock()
	if pending != 0 || sockets != 0 {
		t.Fatal("double release", pending, sockets)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("ownership leaked")
	}
}

func TestP02UnsupportedTransportSettings(t *testing.T) {
	d := config.Defaults()
	s, _ := testService(t, d)
	for _, modify := range []func(*config.Document){func(d *config.Document) { d.Limits.MaxConnectionsPerSession = 513 }, func(d *config.Document) { d.Limits.RelayBufferBytes = 1 << 20 }} {
		candidate := d
		modify(&candidate)
		if service, e := NewService(candidate, s.authority.infrastructure); e != ErrSettings {
			if service != nil {
				service.Close()
			}
			t.Fatal("unsupported setting not rejected", e)
		}
	}
}

// rateTableService has room for three source windows: one pending handshake
// plus two sessions.
func rateTableService(t *testing.T) (*Service, *clocktest.Clock) {
	t.Helper()
	d := config.Defaults()
	d.Limits.MaxPendingHandshakes = 1
	d.Limits.MaxSessions = 2
	d.Limits.MaxRegistrationAttemptsPerMinutePerSource = 2
	d.Limits.MaxLoginAttemptsPerMinutePerSource = 1
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	clock := clocktest.New()
	service, e := NewServiceWithClock(d, Infrastructure{Signing: s, Gateway: g}, clock)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(service.Close)
	return service, clock
}

// tryAdmit releases the pending slot at once so only the rate table is under test.
func tryAdmit(s *Service, source string, login bool) bool {
	if !s.admitKind(source, login) {
		return false
	}
	s.releasePending()
	s.wg.Done()
	return true
}

func TestP08FullRateTableAdmitsNewSource(t *testing.T) {
	s, clock := rateTableService(t)
	for _, source := range []string{"203.0.113.1", "203.0.113.2"} {
		for range 2 {
			if !tryAdmit(s, source, false) {
				t.Fatal("fill attempt refused", source)
			}
		}
		clock.Advance(time.Second)
	}
	if !tryAdmit(s, "203.0.113.3", true) {
		t.Fatal("login fill attempt refused")
	}
	for _, c := range []struct {
		source string
		login  bool
	}{{"203.0.113.1", false}, {"203.0.113.2", false}, {"203.0.113.3", true}} {
		if tryAdmit(s, c.source, c.login) {
			t.Fatal("exhausted source admitted", c.source)
		}
	}
	// Every window is exhausted; recovery and login from new sources still get
	// a fresh window by displacing the oldest one.
	if !tryAdmit(s, "198.51.100.7", false) {
		t.Fatal("full table refused a recovering target")
	}
	if !tryAdmit(s, "198.51.100.8", true) {
		t.Fatal("full table refused a controller login")
	}
	s.mu.Lock()
	size := len(s.rates)
	s.mu.Unlock()
	if size != 3 {
		t.Fatal("rate table grew past its cap", size)
	}
	if tryAdmit(s, "203.0.113.3", true) {
		t.Fatal("newest exhausted login source was displaced")
	}
}

func TestP08RateTableEvictionKeepsExhaustedSources(t *testing.T) {
	s, clock := rateTableService(t)
	for range 2 {
		tryAdmit(s, "203.0.113.1", false)
	}
	clock.Advance(time.Second)
	tryAdmit(s, "203.0.113.2", false)
	clock.Advance(time.Second)
	tryAdmit(s, "203.0.113.3", true)
	// 203.0.113.2 still has one attempt left, so it is displaced instead of an
	// older but exhausted window.
	if !tryAdmit(s, "198.51.100.7", false) {
		t.Fatal("full table refused a new source")
	}
	if tryAdmit(s, "203.0.113.1", false) || tryAdmit(s, "203.0.113.3", true) {
		t.Fatal("exhausted source lost its limit")
	}
	s.mu.Lock()
	_, kept := s.rates["203.0.113.2"]
	s.mu.Unlock()
	if kept {
		t.Fatal("least-used window was not the one displaced")
	}
	clock.Advance(time.Minute)
	if !tryAdmit(s, "203.0.113.1", false) {
		t.Fatal("expired window still limited")
	}
}
