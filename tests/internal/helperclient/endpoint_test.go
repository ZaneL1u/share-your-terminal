package helperclient

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestP09ParseCommand(t *testing.T) {
	for _, tc := range []struct{ line, jump, gateway, id string }{
		{"ssh -J relay.example syt-k7m2p9x4qa", "relay.example", "relay.example:22", "syt-k7m2p9x4qa"},
		{"ssh -J relay.example:2222 syt-k7m2p9x4qa", "relay.example:2222", "relay.example:2222", "syt-k7m2p9x4qa"},
		{"ssh -J 127.0.0.1:40001 syt-0123456789", "127.0.0.1:40001", "127.0.0.1:40001", "syt-0123456789"},
		{"ssh -J [::1]:2222 syt-abcdefghjk", "[::1]:2222", "[::1]:2222", "syt-abcdefghjk"},
		{"ssh -J [2001:db8::1] syt-mnpqrstvwx", "[2001:db8::1]", "[2001:db8::1]:22", "syt-mnpqrstvwx"},
	} {
		e, err := ParseCommand(tc.line)
		if err != nil || e.Jump != tc.jump || e.Gateway != tc.gateway || e.SessionID != tc.id {
			t.Errorf("%q: %+v %v", tc.line, e, err)
		}
	}
	for _, bad := range []string{
		"", "ssh -J relay.example syt-k7m2p9x4qa\n", "ssh  -J relay.example syt-k7m2p9x4qa", "ssh -J relay.example syt-k7m2p9x4qa extra",
		"scp -J relay.example syt-k7m2p9x4qa", "ssh -W relay.example syt-k7m2p9x4qa", "ssh -J relay.example SYT-K7M2P9X4QA",
		"ssh -J relay.example syt-k7m2p9x4qi", "ssh -J relay.example syt-k7m2p9x4q", "ssh -J relay.example syt-k7m2p9x4qaa",
		"ssh -J user@relay.example syt-k7m2p9x4qa", "ssh -J ::1:22 syt-k7m2p9x4qa", "ssh -J relay.example:0 syt-k7m2p9x4qa",
		"ssh -J relay.example:65536 syt-k7m2p9x4qa", "ssh -J relay.example:022 syt-k7m2p9x4qa", "ssh -J [relay.example]:22 syt-k7m2p9x4qa",
		"ssh -J :22 syt-k7m2p9x4qa", "ssh -J relay.example: syt-k7m2p9x4qa", "ssh -J [::1]x syt-k7m2p9x4qa",
	} {
		if e, err := ParseCommand(bad); err == nil {
			t.Errorf("accepted %q as %+v", bad, e)
		}
	}
}

func publicKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	k, e := ssh.NewPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	return k
}

func authorized(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestP09ParseKnownHosts(t *testing.T) {
	ca, gateway := publicKey(t), publicKey(t)
	good := "@cert-authority syt-* " + authorized(ca) + "\n[127.0.0.1]:2222 " + authorized(gateway) + "\n"
	k, e := ParseKnownHosts([]byte(good))
	if e != nil || k.Pattern != "syt-*" || k.GatewayHost != "[127.0.0.1]:2222" || string(k.HostCA.Marshal()) != string(ca.Marshal()) || string(k.GatewayKey.Marshal()) != string(gateway.Marshal()) {
		t.Fatalf("%+v %v", k, e)
	}
	if !k.Covers("127.0.0.1:2222") || k.Covers("127.0.0.1:22") || k.Covers("localhost:2222") {
		t.Fatal("gateway address coverage")
	}
	if !k.MatchesCA("syt-k7m2p9x4qa") || k.MatchesCA("relay.example") || k.MatchesCA("xsyt-k7m2p9x4qa") {
		t.Fatal("CA pattern coverage")
	}
	port22, e := ParseKnownHosts([]byte("@cert-authority syt-* " + authorized(ca) + "\nrelay.example " + authorized(gateway) + "\n"))
	if e != nil || !port22.Covers("relay.example:22") || port22.Covers("relay.example:2222") {
		t.Fatal("port 22 gateway coverage", e)
	}
	for _, bad := range []string{
		"",
		"@cert-authority syt-* " + authorized(ca) + "\n",
		"@cert-authority syt-* " + authorized(ca) + "\n[127.0.0.1]:2222 " + authorized(gateway),
		"[127.0.0.1]:2222 " + authorized(gateway) + "\n@cert-authority syt-* " + authorized(ca) + "\n",
		"@revoked syt-* " + authorized(ca) + "\n[127.0.0.1]:2222 " + authorized(gateway) + "\n",
		"@cert-authority syt-*,* " + authorized(ca) + "\n[127.0.0.1]:2222 " + authorized(gateway) + "\n",
		"@cert-authority syt-* " + authorized(ca) + " comment\n[127.0.0.1]:2222 " + authorized(gateway) + "\n",
		"@cert-authority syt-* " + authorized(ca) + "\r\n[127.0.0.1]:2222 " + authorized(gateway) + "\r\n",
		"@cert-authority syt-* " + authorized(ca) + "\n[127.0.0.1]:2222 " + authorized(gateway) + "\nextra " + authorized(gateway) + "\n",
	} {
		if _, e := ParseKnownHosts([]byte(bad)); e == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
