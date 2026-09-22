package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
)

// Actual native gateway TCP connections exercise the same per-source login
// admission boundary as fresh public helpers, without pretending unsigned
// handshakes are authentication: an admitted connection receives the SSH
// banner, a refused one is closed before any byte.
func TestP03CoordinatorLoopbackLoginBudget(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		document config.Document
		accepted int
	}{
		{"production-default-rejects-sixth", config.Defaults(), 5},
		{"P02-default-preserved", coordinatorDocument("P02"), 5},
		{"P03-explicit-bounded-attempts", coordinatorDocument("P03"), 12},
		{"P06-explicit-bounded-auth-only-attempts", coordinatorDocument("P06"), 12},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			_, signing, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			_, gateway, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			clock := clocktest.New()
			service, e := relay.NewServiceWithClock(scenario.document, relay.Infrastructure{Signing: signing, Gateway: gateway}, clock)
			if e != nil {
				t.Fatal(e)
			}
			defer service.Close()
			listener, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			served := make(chan error, 1)
			go func() { served <- service.ServeSSH(ctx, listener) }()
			defer func() { cancel(); <-served }()
			for attempt := 1; attempt <= scenario.accepted+1; attempt++ {
				c, e := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
				if e != nil {
					t.Fatal("loopback gateway dial", e)
				}
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				banner := make([]byte, len("SSH-2.0-"))
				_, e = io.ReadFull(c, banner)
				c.Close()
				admitted := e == nil && string(banner) == "SSH-2.0-"
				if attempt <= scenario.accepted && !admitted {
					t.Fatalf("login attempt %d unexpectedly refused", attempt)
				}
				// A refusal closes the connection at once (EOF or reset), never by
				// leaving it open until the read deadline.
				var timeout net.Error
				if attempt > scenario.accepted && (admitted || errors.As(e, &timeout) && timeout.Timeout()) {
					t.Fatalf("attempt %d did not hit source rate boundary", attempt)
				}
			}
			// The injected clock was never advanced: both sides of the boundary were
			// observed in one minute, without sleeps or waiting for rate expiry.
		})
	}
}

func TestP06CoordinatorRejectsUnknownBeforeSideEffects(t *testing.T) {
	for _, phases := range [][]string{{"P07"}, {""}, {"P06", "P03"}} {
		called := false
		_, e := coordinateControllers(t.Context(), "unavailable", "unavailable", hostProfile{}, "", func(string, map[string]string) ([]byte, error) { called = true; return nil, nil }, "", phases...)
		if e == nil || e.Error() != "unsupported coordinator phase" || called {
			t.Fatal("unknown coordinator phase reached side effects")
		}
	}
}
