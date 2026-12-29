package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"golang.org/x/crypto/ssh"
)

func noEnvironment(string) (string, bool) { return "", false }

func TestP09HelperKnownHostsCommand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	ca, e := config.NewHostCAPrivateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	caKey, _ := config.Infrastructure{HostCAPrivateKey: ca}.HostCA()
	caPublic, _ := ssh.NewPublicKey(caKey.Public())
	gatewayPublic, _ := ssh.NewPublicKey(gateway.Public())
	write := func(name string, change func(*config.Document)) (string, config.Document) {
		t.Helper()
		d := config.Defaults()
		d.Server.RoutingTicketSigningKey = base64.StdEncoding.EncodeToString(signing)
		d.Server.GatewayHostPrivateKey = base64.StdEncoding.EncodeToString(gateway)
		d.Infrastructure.HostCAPrivateKey = ca
		change(&d)
		raw, e := config.Encode(d)
		if e != nil {
			t.Fatal(e)
		}
		path := filepath.Join(dir, name)
		if e = controller.WritePrivate(path, raw); e != nil {
			t.Fatal(e)
		}
		return path, d
	}
	run := func(args ...string) (string, string, int) {
		var stdout, stderr bytes.Buffer
		code := localHelper(args, noEnvironment, &stdout, &stderr)
		return stdout.String(), stderr.String(), code
	}
	caLine := "@cert-authority share-your-terminal-*,syt-* ssh-ed25519 " + base64.StdEncoding.EncodeToString(caPublic.Marshal()) + "\n"
	gatewayText := " ssh-ed25519 " + base64.StdEncoding.EncodeToString(gatewayPublic.Marshal()) + "\n"
	for _, c := range []struct {
		host string
		port uint16
		want string
	}{{"relay.example", 22, "relay.example"}, {"relay.example", 2222, "[relay.example]:2222"}} {
		path, d := write(fmt.Sprintf("config-%d.toml", c.port), func(d *config.Document) { d.Server.SSHAdvertiseHost, d.Server.SSHAdvertisePort = c.host, c.port })
		before, _ := os.ReadFile(path)
		stdout, stderr, code := run("known-hosts", "--config", path)
		if code != 0 || stderr != "" || stdout != caLine+c.want+gatewayText {
			t.Fatalf("known-hosts %d %q %q", code, stdout, stderr)
		}
		// Exactly what the platform serves at GET /ssh/known_hosts.
		served, e := relay.KnownHosts(d)
		if e != nil || stdout != string(served) {
			t.Fatal("CLI and endpoint disagree")
		}
		for _, secret := range []string{ca, d.Server.GatewayHostPrivateKey, d.Server.RoutingTicketSigningKey} {
			if strings.Contains(stdout, secret) {
				t.Fatal("known-hosts printed a private key")
			}
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(before, after) {
			t.Fatal("known-hosts changed the configuration")
		}
	}
	// Through the real command dispatcher too.
	path, _ := write("dispatch.toml", func(*config.Document) {})
	var stdout, stderr bytes.Buffer
	if code := runContext(context.Background(), []string{"helper", "known-hosts", "--config", path}, &stdout, &stderr); code != 0 || stderr.Len() != 0 || !strings.HasPrefix(stdout.String(), caLine) {
		t.Fatalf("dispatch %d %q %q", code, stdout.String(), stderr.String())
	}
	// A configuration without a host CA cannot publish helper trust.
	bare, _ := write("bare.toml", func(d *config.Document) { d.Infrastructure.HostCAPrivateKey = "" })
	if stdout, stderr, code := run("known-hosts", "--config", bare); code != 1 || stdout != "" || stderr != hostCAMissing {
		t.Fatalf("missing host CA %d %q %q", code, stdout, stderr)
	}
	// Missing keys or file are configuration errors, never partial output.
	keyless, _ := write("keyless.toml", func(d *config.Document) { d.Server.GatewayHostPrivateKey = "" })
	for _, args := range [][]string{{"known-hosts", "--config", keyless}, {"known-hosts", "--config", filepath.Join(dir, "absent.toml")}, {"known-hosts"}} {
		if stdout, stderr, code := run(args...); code != 2 || stdout != "" || stderr != "share-your-terminal-server: INVALID_CONFIG: invalid configuration\n" {
			t.Fatalf("%q: %d %q %q", args, code, stdout, stderr)
		}
	}
	invalid := "share-your-terminal-server: INVALID_ARGUMENTS: invalid arguments; use --help\n"
	for _, args := range [][]string{{}, {"unknown"}, {"known-hosts", "extra"}, {"known-hosts", "--bogus"}, {"known-hosts", "--help", "--config", path}, {"--help", "known-hosts"}} {
		if stdout, stderr, code := run(args...); code != 2 || stdout != "" || stderr != invalid {
			t.Fatalf("%q: %d %q %q", args, code, stdout, stderr)
		}
	}
	for _, args := range [][]string{{"--help"}, {"-h"}, {"known-hosts", "--help"}, {"known-hosts", "-h"}} {
		if stdout, stderr, code := run(args...); code != 0 || stderr != "" || stdout != helperUsage {
			t.Fatalf("%q help: %d %q %q", args, code, stdout, stderr)
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := runContext(context.Background(), []string{"help", "helper"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 || stdout.String() != helperUsage {
		t.Fatal("help helper")
	}
}
