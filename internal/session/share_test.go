package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"golang.org/x/crypto/ssh"
)

const shareTestID = "syt-k7m2p9x4qa"

// TestP09HelperCommandFormat covers FR-056's two forms and -J host syntax.
func TestP09HelperCommandFormat(t *testing.T) {
	for _, tc := range []struct {
		gateway Gateway
		id      string
		want    string
	}{
		{Gateway{"relay.example", 22}, shareTestID, "ssh -J relay.example " + shareTestID},
		{Gateway{"relay.example", 2222}, shareTestID, "ssh -J relay.example:2222 " + shareTestID},
		{Gateway{"203.0.113.7", 22}, shareTestID, "ssh -J 203.0.113.7 " + shareTestID},
		{Gateway{"203.0.113.7", 443}, shareTestID, "ssh -J 203.0.113.7:443 " + shareTestID},
		// OpenSSH splits an unbracketed -J host at its first colon.
		{Gateway{"2001:db8::1", 22}, shareTestID, "ssh -J [2001:db8::1] " + shareTestID},
		{Gateway{"2001:db8::1", 2222}, shareTestID, "ssh -J [2001:db8::1]:2222 " + shareTestID},
		{Gateway{"relay.example", 2222}, "", ""},
		{Gateway{"relay.example", 2222}, "SYT-K7M2P9X4QA", ""},
		{Gateway{"relay.example", 2222}, "syt-k7m2p9x4qa; rm -rf /", ""},
		{Gateway{"", 2222}, shareTestID, ""},
		{Gateway{"relay.example", 0}, shareTestID, ""},
		{Gateway{"relay example", 22}, shareTestID, ""},
		{Gateway{"-oProxyCommand=x", 22}, shareTestID, ""},
		{Gateway{"fe80::1%eth0", 22}, shareTestID, ""},
	} {
		if got := HelperCommand(tc.gateway, tc.id); got != tc.want {
			t.Errorf("%+v %q: %q want %q", tc.gateway, tc.id, got, tc.want)
		}
		if got := (Share{SessionID: tc.id, Gateway: tc.gateway}).Command(); got != tc.want {
			t.Errorf("Share.Command %q want %q", got, tc.want)
		}
	}
}

// TestP09KnownHostsGatewayRoundTrip: the target reads back exactly the host
// and port the platform rendered into its helper known_hosts.
func TestP09KnownHostsGatewayRoundTrip(t *testing.T) {
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	infra := relay.Infrastructure{Signing: signing, Gateway: gateway, HostCA: ca}
	for _, tc := range []struct {
		host string
		port uint16
		want Gateway
	}{
		{"relay.example", 22, Gateway{"relay.example", 22}},
		{"Relay.Example", 2222, Gateway{"relay.example", 2222}},
		{"127.0.0.1", 65535, Gateway{"127.0.0.1", 65535}},
		{"2001:db8::1", 22, Gateway{"2001:db8::1", 22}},
		{"2001:db8::1", 2222, Gateway{"2001:db8::1", 2222}},
	} {
		doc, e := infra.KnownHosts(tc.host, tc.port)
		if e != nil {
			t.Fatal(e)
		}
		got, e := ParseKnownHostsGateway(doc)
		if e != nil || got != tc.want {
			t.Fatalf("%s:%d: %+v %v", tc.host, tc.port, got, e)
		}
	}
	doc, _ := infra.KnownHosts("relay.example", 2222)
	lines := strings.SplitAfter(string(doc), "\n")
	key := strings.SplitN(strings.TrimSpace(lines[1]), " ", 2)[1]
	for name, bad := range map[string]string{
		"empty":         "",
		"no authority":  lines[1],
		"no gateway":    lines[0],
		"two gateways":  lines[0] + lines[1] + lines[1],
		"two hosts":     lines[0] + "relay.example,other.example " + key + "\n",
		"hashed":        lines[0] + "|1|aGVsbG8=|d29ybGQ= " + key + "\n",
		"wildcard":      lines[0] + "*.example " + key + "\n",
		"revoked":       lines[0] + "@revoked relay.example " + key + "\n",
		"bad port":      lines[0] + "[relay.example]:0 " + key + "\n",
		"padded port":   lines[0] + "[relay.example]:02222 " + key + "\n",
		"big port":      lines[0] + "[relay.example]:70000 " + key + "\n",
		"bad host":      lines[0] + "relay_example " + key + "\n",
		"unbracketed":   lines[0] + "relay.example:2222 " + key + "\n",
		"garbage":       "not a known_hosts document\n",
		"truncated key": lines[0] + "relay.example ssh-ed25519 AAAA\n",
	} {
		if g, e := ParseKnownHostsGateway([]byte(bad)); e == nil {
			t.Errorf("%s accepted: %+v", name, g)
		}
	}
}

// sharePlatform is a real TLS relay with one registered helper.
func sharePlatform(t *testing.T, showHelpers bool, host string, port uint16) (*relay.Service, *httptest.Server, config.Document, ssh.PublicKey) {
	t.Helper()
	helperPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	helper, _ := ssh.NewPublicKey(helperPublic)
	d := config.Defaults()
	d.Limits.MaxRegistrationAttemptsPerMinutePerSource = 1000
	d.Server.SSHAdvertiseHost = host
	d.Server.SSHAdvertisePort = port
	d.Target.ShowHelpers = showHelpers
	d.Helpers = []config.Helper{{Name: "alice", PublicKey: strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(helper)), "\n"), Enabled: true, AddedAt: time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)}}
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	service, e := relay.NewService(d, relay.Infrastructure{Signing: signing, Gateway: gateway, HostCA: ca})
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewTLSServer(service)
	t.Cleanup(func() { service.Close(); server.Close() })
	return service, server, d, helper
}

func startShareTarget(t *testing.T, server *httptest.Server) *Target {
	t.Helper()
	d := config.Defaults()
	d.Server.PublicURL = server.URL
	target, e := NewTarget(context.Background(), d, server.Client(), nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(target.Stop)
	if e = target.Authorize(true, func(context.Context) (consent.Decision, error) { return consent.No, nil }); e != nil {
		t.Fatal(e)
	}
	if e = target.Start(protocol.NoInvitation); e != nil {
		t.Fatal(e)
	}
	return target
}

func waitShare(t *testing.T, target *Target, ready func(Share) bool) Share {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		s, changed := target.Snapshot()
		if share := target.Share(); ready(share) {
			return share
		}
		if s.State == Stopped {
			t.Fatal("target stopped", s.Err)
		}
		select {
		case <-changed:
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatalf("share never ready: %+v", target.Share())
		}
	}
}

// TestP09TargetShareFromRegistration: a real registration yields the
// relay-assigned session ID and the gateway the platform advertises in its
// known_hosts; with show_helpers off nothing about helpers reaches the target.
func TestP09TargetShareFromRegistration(t *testing.T) {
	_, server, _, _ := sharePlatform(t, false, "gateway.example", 2222)
	target := startShareTarget(t, server)
	share := waitShare(t, target, func(s Share) bool { return s.Command() != "" })
	if !strings.HasPrefix(share.SessionID, protocol.HelperNamePrefix) || len(share.SessionID) != len(protocol.HelperNamePrefix)+protocol.SessionIDSymbols || share.Gateway != (Gateway{"gateway.example", 2222}) {
		t.Fatalf("share %+v", share)
	}
	if share.Command() != "ssh -J gateway.example:2222 "+share.SessionID {
		t.Fatalf("command %q", share.Command())
	}
	if len(share.Helpers) != 0 {
		t.Fatal("helpers shown while the platform hides them", share.Helpers)
	}
}

// TestP09TargetShareHelpersFollowPlatform: with show_helpers on, only names
// and fingerprints arrive, and a later platform change replaces them.
func TestP09TargetShareHelpersFollowPlatform(t *testing.T) {
	service, server, d, helper := sharePlatform(t, true, "gateway.example", 22)
	target := startShareTarget(t, server)
	share := waitShare(t, target, func(s Share) bool { return s.Command() != "" && len(s.Helpers) == 1 })
	if share.Command() != "ssh -J gateway.example "+share.SessionID || share.Helpers[0] != (HelperDisplay{Name: "alice", Fingerprint: ssh.FingerprintSHA256(helper)}) {
		t.Fatalf("share %+v", share)
	}
	d.Target.ShowHelpers = false
	service.UpdateHelpers(d)
	share = waitShare(t, target, func(s Share) bool { return len(s.Helpers) == 0 })
	if share.Command() == "" {
		t.Fatal("command lost with the helper list")
	}
}

// TestP09TargetShareWithoutKnownHosts: without the platform's known_hosts the
// target still shares but never invents a gateway address.
func TestP09TargetShareWithoutKnownHosts(t *testing.T) {
	d := config.Defaults()
	d.Limits.MaxRegistrationAttemptsPerMinutePerSource = 1000
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	service, e := relay.NewService(d, relay.Infrastructure{Signing: signing, Gateway: gateway})
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewTLSServer(service)
	t.Cleanup(func() { service.Close(); server.Close() })
	target := startShareTarget(t, server)
	share := waitShare(t, target, func(s Share) bool { return s.GatewayFailed })
	if share.SessionID == "" || share.Gateway != (Gateway{}) || share.Command() != "" {
		t.Fatalf("gateway invented: %+v", share)
	}
}

func TestHostCertificateNamesStayBoundToOneSession(t *testing.T) {
	const full = "share-your-terminal-k7m2p9x4qa"
	if !validPrincipals([]string{shareTestID}, shareTestID) || !validPrincipals([]string{shareTestID, full}, shareTestID) {
		t.Fatal("valid names refused")
	}
	for _, names := range [][]string{{}, {full}, {shareTestID, full + "1"}, {shareTestID, "share-your-terminal-k7m2p9x4qb"}, {shareTestID, full, "extra"}, {shareTestID, shareTestID}} {
		if validPrincipals(names, shareTestID) {
			t.Fatalf("unexpected certificate accepted: %q", names)
		}
	}
}
