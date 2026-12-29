package main

import (
	"bytes"
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"strings"
	"testing"
	"time"
)

func TestHostConsentLaunch(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		exit    int
		message string
	}{
		{[]string{"host"}, 3, "CONSENT_REQUIRED"},
		{[]string{"host", "--yes=false"}, 3, "CONSENT_REQUIRED"},
		{[]string{"host", "--yes"}, 1, "REGISTRATION_REQUIRED"},
		{[]string{"host", "--yes=true"}, 1, "REGISTRATION_REQUIRED"},
		{[]string{"connect", "--yes"}, 2, "INVALID_ARGUMENTS"},
	} {
		var out, err bytes.Buffer
		ctx := context.Background()
		if tc.exit == 3 {
			// Cancellation denies authorization even when a real console is attached.
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
			defer cancel()
		}
		started := time.Now()
		code := runContext(ctx, tc.args, &out, &err)
		if time.Since(started) > 2*time.Second {
			t.Fatal("launch did not finish within the cancellation bound")
		}
		if code != tc.exit || out.Len() != 0 || !strings.Contains(err.String(), tc.message) {
			t.Fatalf("launch: %d / %q / %q", code, out.String(), err.String())
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, err bytes.Buffer
	if runContext(ctx, []string{"host", "--yes"}, &out, &err) != 3 {
		t.Fatal("cancelled launch admitted")
	}
	out.Reset()
	err.Reset()
	if run([]string{"host", "--help"}, &out, &err) != 0 || !strings.Contains(out.String(), "--yes") {
		t.Fatal("launch flag undocumented")
	}
}

func TestHostLanguageExplicitYesAndFalse(t *testing.T) {
	for _, lang := range []string{"en", "zh-CN"} {
		for _, yes := range []string{"--yes", "--yes=true", "--yes=false"} {
			var out, errout bytes.Buffer
			ctx := context.Background()
			if yes == "--yes=false" {
				// This checks denied/canceled authorization, not a user selecting No.
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
				defer cancel()
			}
			started := time.Now()
			code := runContext(ctx, []string{"host", "--lang", lang, yes}, &out, &errout)
			if time.Since(started) > 2*time.Second {
				t.Fatal("launch did not finish within the cancellation bound")
			}
			if out.Len() != 0 {
				t.Fatal("unexpected output")
			}
			if yes != "--yes=false" {
				if code != 1 || errout.String() != "share-your-terminal: "+registrationRequired+"\n" {
					t.Fatal("explicit consent failed", code, errout.String())
				}
			} else if code != 3 || !consentRefusal(lang, errout.String()) {
				t.Fatal("false authorized", code, errout.String())
			}
		}
	}
}

const consentRefusedLine = "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n"

// consentRefusal accepts the exact refusal for an in-process run: a runner with
// a terminal is refused by cancellation; one without a terminal is refused
// immediately with the localized --yes hint first.
func consentRefusal(lang, stderr string) bool {
	return stderr == consentRefusedLine || stderr == consent.NoTerminalHint(consent.Locale(lang))+consentRefusedLine
}
