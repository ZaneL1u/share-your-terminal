package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
)

// dockerQuickStartInit is the init command deploy/docker/compose.yaml runs,
// with the Compose variables resolved to synthetic values.
func dockerQuickStartInit(path string) []string {
	return []string{"admin", "init", "--config", path, "--if-absent",
		"--public-url", "https://relay.example.com",
		"--http-listen", "0.0.0.0:8080", "--ssh-listen", "0.0.0.0:2222",
		"--ssh-advertise-host", "relay.example.com", "--ssh-advertise-port", "2222",
		"--tls-mode", "reverse_proxy", "--trusted-proxy", "172.30.67.3/32",
		"--release-directory", "/opt/syt/releases"}
}

// TestDockerQuickStartInit: one init produces a configuration serve can load
// with no hand editing, keeps the three infrastructure keys distinct, and a
// repeated --if-absent run never rewrites it.
func TestDockerQuickStartInit(t *testing.T) {
	base, e := os.MkdirTemp("", "syt-init-deploy-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	dir := filepath.Join(base, "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	path := filepath.Join(dir, "config.toml")
	var stdout, stderr bytes.Buffer
	if code := localAdmin(ctx, dockerQuickStartInit(path), &stdout, &stderr); code != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("init exit %d stdout %q stderr %q", code, stdout.String(), stderr.String())
	}
	s, e := config.Open(ctx, path, config.Overrides{}, nil)
	if e != nil {
		t.Fatal(e)
	}
	d := s.Snapshot().Values()
	if d.Server.PublicURL != "https://relay.example.com" || d.Server.HTTPListen != "0.0.0.0:8080" || d.Server.SSHListen != "0.0.0.0:2222" ||
		d.Server.SSHAdvertiseHost != "relay.example.com" || d.Server.SSHAdvertisePort != 2222 || d.TLS.Mode != "reverse_proxy" ||
		len(d.TLS.TrustedProxyCIDRs) != 1 || d.TLS.TrustedProxyCIDRs[0] != "172.30.67.3/32" || d.Launch.ReleaseDirectory != "/opt/syt/releases" {
		t.Fatalf("settings not applied: %+v %+v %+v", d.Server.PublicURL, d.TLS, d.Launch.ReleaseDirectory)
	}
	keys := []string{d.Server.GatewayHostPrivateKey, d.Server.RoutingTicketSigningKey, d.Infrastructure.HostCAPrivateKey}
	if keys[0] == "" || keys[1] == "" || keys[2] == "" || keys[0] == keys[1] || keys[0] == keys[2] || keys[1] == keys[2] {
		t.Fatal("infrastructure keys missing or reused")
	}
	// The relay accepts the generated identities: helpers get known_hosts lines.
	lines, e := relay.KnownHosts(d)
	if e != nil || strings.Count(string(lines), "\n") != 2 || !strings.Contains(string(lines), "[relay.example.com]:2222") {
		t.Fatalf("known_hosts from generated keys: %q %v", lines, e)
	}
	if !d.Admin.BootstrapPending || d.Admin.PasswordHash != "" || len(d.Helpers) != 0 {
		t.Fatal("account defaults changed")
	}
	before, _ := os.ReadFile(path)
	if code := localAdmin(ctx, dockerQuickStartInit(path), &stdout, &stderr); code != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("repeat --if-absent exit %d stderr %q", code, stderr.String())
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("--if-absent rewrote an existing configuration")
	}
	if code := localAdmin(ctx, []string{"admin", "init", "--config", path, "--public-url", "https://relay.example.com"}, &stdout, &stderr); code == 0 {
		t.Fatal("init without --if-absent replaced an existing configuration")
	}
	for _, key := range keys {
		if bytes.Contains(stdout.Bytes(), []byte(key)) || bytes.Contains(stderr.Bytes(), []byte(key)) {
			t.Fatal("init printed an infrastructure key")
		}
	}
}

// TestInitRejectsInvalidSettings: a bad setting fails before any file exists,
// and init-only flags are refused by the other account actions.
func TestInitRejectsInvalidSettings(t *testing.T) {
	base, e := os.MkdirTemp("", "syt-init-invalid-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	dir := filepath.Join(base, "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	path := filepath.Join(dir, "config.toml")
	for _, tc := range [][]string{
		{"--public-url", "http://relay.example.com"},
		{"--ssh-advertise-port", "0"},
		{"--ssh-advertise-port", "70000"},
		{"--tls-mode", "plaintext"},
		{"--trusted-proxy", "not-a-cidr"},
		{"--http-listen", "nowhere"},
	} {
		var stdout, stderr bytes.Buffer
		args := append([]string{"admin", "init", "--config", path}, tc...)
		if code := localAdmin(ctx, args, &stdout, &stderr); code == 0 {
			t.Fatalf("%v accepted", tc)
		}
		if _, e := os.Lstat(path); e == nil {
			t.Fatalf("%v left a configuration behind", tc)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := localAdmin(ctx, []string{"admin", "reset", "--config", path, "--stdin", "--public-url", "https://relay.example.com"}, &stdout, &stderr); code == 0 {
		t.Fatal("reset accepted an init-only flag")
	}
	if code := localAdmin(ctx, []string{"admin", "claim", "--bootstrap", filepath.Join(dir, "absent.sock"), "--tty", "--if-absent"}, &stdout, &stderr); code == 0 {
		t.Fatal("claim accepted --if-absent")
	}
}

// TestDockerQuickStartFilesAgree keeps deploy/docker consistent with the
// init flags tested above: Compose passes exactly those flags, the platform
// trusts exactly the Caddy container, and Caddy proxies to the server.
func TestDockerQuickStartFilesAgree(t *testing.T) {
	compose, e := os.ReadFile(filepath.Join("..", "..", "deploy", "docker", "compose.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	caddy, e := os.ReadFile(filepath.Join("..", "..", "deploy", "docker", "Caddyfile"))
	if e != nil {
		t.Fatal(e)
	}
	text := string(compose)
	for _, flag := range dockerQuickStartInit("/var/lib/syt/config.toml")[2:] {
		if !strings.HasPrefix(flag, "--") {
			continue
		}
		if !strings.Contains(text, "      - "+flag+"\n") {
			t.Fatalf("compose.yaml init command lacks %s", flag)
		}
	}
	for _, want := range []string{
		"      - 172.30.67.3/32\n",            // trusted proxy passed to init
		"        ipv4_address: 172.30.67.3\n", // the caddy container
		"        ipv4_address: 172.30.67.2\n", // the server container
		"      - /opt/syt/releases\n",
		"      - ./releases:/opt/syt/releases:ro\n",
		"      - 0.0.0.0:8080\n",
		"      - 0.0.0.0:2222\n",
		`"${SHARE_YOUR_TERMINAL_SSH_PORT:-${SYT_SSH_PORT:-2222}}:2222"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("compose.yaml lacks %q", want)
		}
	}
	for _, want := range []string{"{$SHARE_YOUR_TERMINAL_DOMAIN}", "reverse_proxy 172.30.67.2:8080", "request_header -Forwarded", "request_header -X-Real-IP", "request_header -X-Forwarded-*"} {
		if !strings.Contains(string(caddy), want) {
			t.Fatalf("Caddyfile lacks %q", want)
		}
	}
	if strings.Contains(string(caddy), "\tlog") {
		t.Fatal("Caddyfile must not enable access logs")
	}
}
