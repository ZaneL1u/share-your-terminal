package main

import (
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"strings"
	"testing"
)

func TestP02RecoveryDiagnostics(t *testing.T) {
	if unknownDiagnostic != "share-your-terminal: OPERATION_UNKNOWN: interrupted operation result unknown; do not replay\n" {
		t.Fatal("unknown diagnostic changed")
	}
	if reconnectDiagnostic != "share-your-terminal: RECONNECTING: restoring transport with the existing local authorization\n" {
		t.Fatal("reconnect diagnostic changed")
	}
	if pauseDiagnostic(session.ErrRegistrationIncomplete) != "share-your-terminal: REGISTRATION_INCOMPLETE: request a new invitation; this process retains local consent\n" {
		t.Fatal("incomplete diagnostic changed")
	}
	if pauseDiagnostic(pe.New(pe.Unauthorized)) != "share-your-terminal: RECOVERY_PAUSED: check relay identity, policy and protocol; explicit local retry required\n" {
		t.Fatal("policy diagnostic changed")
	}
}

// F4: a headless launch reports that the terminal is shared and when a
// controller connects, using fixed lines that carry no session data.
func TestHeadlessSharingDiagnostics(t *testing.T) {
	for _, line := range []string{sharingDiagnostic, connectedDiagnostic} {
		if !strings.HasPrefix(line, "share-your-terminal: ") || !strings.HasSuffix(line, "\n") || strings.Count(line, "\n") != 1 {
			t.Fatalf("diagnostic shape %q", line)
		}
	}
	if !strings.Contains(sharingDiagnostic, "Ctrl-C") {
		t.Fatal("sharing line must say how to stop")
	}
}
