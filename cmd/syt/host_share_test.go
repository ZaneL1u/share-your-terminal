package main

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestP09HeadlessPrintsHelperCommand runs the real CLI path with the
// documented --show-tui=false launch form: stdout carries exactly one helper
// command line; stderr carries exactly the SHARING status, never the line.
func TestP09HeadlessPrintsHelperCommand(t *testing.T) {
	r := newInvitationRelay(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out, errout lockedBuffer
	done := make(chan int, 1)
	args := append(append([]string(nil), r.args...), "--show-tui=false", "--lang", "en")
	go func() { done <- runContext(ctx, args, &out, &errout) }()
	line := regexp.MustCompile(`^ssh -J relay\.example:2222 (share-your-terminal-[a-hjkmnp-tv-z0-9]{10})\n$`)
	for !line.MatchString(out.String()) {
		select {
		case code := <-done:
			t.Fatalf("host exited early: %d %q %q", code, out.String(), errout.String())
		case <-ctx.Done():
			t.Fatalf("no helper command: %q %q", out.String(), errout.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	// Leave time for any duplicate print before stopping locally.
	time.Sleep(300 * time.Millisecond)
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d", code)
	}
	stdout, stderr := out.String(), errout.String()
	if !line.MatchString(stdout) {
		t.Fatalf("stdout %q", stdout)
	}
	if stderr != sharingDiagnostic {
		t.Fatalf("stderr %q", stderr)
	}
	id := line.FindStringSubmatch(stdout)[1]
	if strings.Contains(stderr, id) {
		t.Fatal("session ID on stderr")
	}
}

// TestP09HostFlags: the documented boolean --show-tui form is accepted and
// the connection-bundle era flags are gone.
func TestP09HostFlags(t *testing.T) {
	registration := "share-your-terminal: " + registrationRequired + "\n"
	invalid := "share-your-terminal: INVALID_ARGUMENTS: invalid arguments; use --help\n"
	for _, tc := range []struct {
		args   []string
		code   int
		stderr string
	}{
		{[]string{"host", "--yes", "--show-tui=false"}, 1, registration},
		{[]string{"host", "--yes", "--show-tui=true"}, 1, registration},
		{[]string{"host", "--yes", "--show-tui"}, 1, registration},
		{[]string{"host", "--yes", "--show-tui=maybe"}, 2, invalid},
		{[]string{"host", "--yes", "--show-tui=false", "--show-tui=true"}, 2, invalid},
		{[]string{"host", "--yes", "--bundle-output", "bundle"}, 2, invalid},
		{[]string{"host", "--yes", "--openssh-output", "dir"}, 2, invalid},
		{[]string{"host", "--yes", "--gateway-address", "relay.example:22"}, 2, invalid},
		{[]string{"host", "--yes", "--gateway-pin", "pin"}, 2, invalid},
		{[]string{"host", "--yes", "--relay", "http://relay.example"}, 2, "share-your-terminal: INVALID_CONFIG: invalid configuration\n"},
	} {
		var out, errout bytes.Buffer
		if code := runContext(context.Background(), tc.args, &out, &errout); code != tc.code || out.Len() != 0 || errout.String() != tc.stderr {
			t.Errorf("%q: %d %q %q", tc.args, code, out.String(), errout.String())
		}
	}
}

// TestP09HostHelpDescribesFlow: help names the ssh -J line and no removed flag.
func TestP09HostHelpDescribesFlow(t *testing.T) {
	var out, errout bytes.Buffer
	if code := run([]string{"host", "--help"}, &out, &errout); code != 0 || errout.Len() != 0 || out.String() != hostUsage {
		t.Fatalf("help %d %q", code, errout.String())
	}
	for _, want := range []string{"ssh -J HOST[:PORT] SESSION-ID", "--show-tui[=true|false]", "stdout carries only that line", "starts on Yes"} {
		if !strings.Contains(hostUsage, want) {
			t.Errorf("help lacks %q", want)
		}
	}
	for _, gone := range []string{"--bundle-output", "--openssh-output", "--gateway-address", "--gateway-pin"} {
		if strings.Contains(hostUsage, gone) {
			t.Errorf("help still names %s", gone)
		}
	}
}
