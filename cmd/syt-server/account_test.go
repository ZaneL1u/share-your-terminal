package main

import (
	"bytes"
	"context"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestClaimUnavailableOutputDoesNotConsume(t *testing.T) {
	base, e := os.MkdirTemp("", "syt-account-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	dir := filepath.Join(base, "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	s, e := config.Initialize(context.Background(), filepath.Join(dir, "config.toml"), config.Defaults(), config.Overrides{})
	if e != nil {
		t.Fatal(e)
	}
	a, e := admin.Open(context.Background(), s)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	endpoint := filepath.Join(dir, "claim.sock")
	if runtime.GOOS == "windows" {
		endpoint = `\\.\pipe\syt-preflight-` + filepath.Base(base)
	}
	server, e := admin.StartEndpoint(context.Background(), endpoint, a)
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	before := s.Snapshot()
	refusal := errors.New("console unavailable")
	password, e := claimAfterPreflight(context.Background(), endpoint, func() error { return refusal })
	if !errors.Is(e, refusal) || password != "" || before.Digest() != s.Snapshot().Digest() {
		t.Fatal("failed preflight consumed/mutated")
	}
	password, e = admin.RequestClaim(context.Background(), endpoint)
	if e != nil || a.Verify(context.Background(), password) != nil {
		t.Fatal("password unavailable after failed preflight", e)
	}
}

// TestAdminInitGeneratesHostCA checks that init persists a fresh, valid,
// distinct host CA infrastructure key without printing it, and never overwrites.
func TestAdminInitGeneratesHostCA(t *testing.T) {
	base, e := os.MkdirTemp("", "syt-init-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	dir := filepath.Join(base, "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	keys := map[string]bool{}
	for _, name := range []string{"one.toml", "two.toml"} {
		path := filepath.Join(dir, name)
		var stdout, stderr bytes.Buffer
		if code := localAdmin(ctx, []string{"admin", "init", "--config", path}, &stdout, &stderr); code != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
			t.Fatalf("init exit %d stdout %q stderr %q", code, stdout.String(), stderr.String())
		}
		s, e := config.Open(ctx, path, config.Overrides{}, nil)
		if e != nil {
			t.Fatal(e)
		}
		d := s.Snapshot().Values()
		k, e := d.Infrastructure.HostCA()
		if e != nil || len(k) == 0 {
			t.Fatal("host CA not persisted", e)
		}
		if d.Infrastructure.HostCAPrivateKey == d.Server.GatewayHostPrivateKey || d.Infrastructure.HostCAPrivateKey == d.Server.RoutingTicketSigningKey {
			t.Fatal("host CA reused another infrastructure key")
		}
		if len(d.Helpers) != 0 || d.Registration.RequireInvitation || d.Target.ShowHelpers || d.Admin.TOTPSecret != "" || !d.Admin.BootstrapPending {
			t.Fatal("init defaults")
		}
		keys[d.Infrastructure.HostCAPrivateKey] = true
		before, _ := os.ReadFile(path)
		stdout.Reset()
		stderr.Reset()
		if code := localAdmin(ctx, []string{"admin", "init", "--config", path}, &stdout, &stderr); code == 0 || stdout.Len() != 0 || bytes.Contains(stderr.Bytes(), []byte(d.Infrastructure.HostCAPrivateKey)) {
			t.Fatal("repeat init succeeded or leaked key")
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(before, after) {
			t.Fatal("repeat init replaced key")
		}
	}
	if len(keys) != 2 {
		t.Fatal("host CA keys repeat across init")
	}
	var stdout, stderr bytes.Buffer
	if code := localAdmin(ctx, []string{"admin", "init"}, &stdout, &stderr); code == 0 {
		t.Fatal("init without config succeeded")
	}
}

// TestP09ProvisionHostCA: a pre-P09 configuration gains a host CA once through
// the CAS writer; a configured key is never replaced.
func TestP09ProvisionHostCA(t *testing.T) {
	base, e := os.MkdirTemp("", "syt-hostca-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	dir := filepath.Join(base, "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "config.toml")
	service, e := config.Initialize(context.Background(), path, config.Defaults(), config.Overrides{})
	if e != nil {
		t.Fatal(e)
	}
	d := service.Snapshot().DiskValues()
	if e = provisionHostCA(context.Background(), service); e != nil {
		t.Fatal(e)
	}
	first := service.Snapshot()
	key := first.DiskValues().Infrastructure.HostCAPrivateKey
	if _, e := first.DiskValues().Infrastructure.HostCA(); e != nil || key == "" || first.Revision() != d.Revision+1 {
		t.Fatal("host CA not provisioned", e)
	}
	persisted, _ := os.ReadFile(path)
	loaded, e := config.Load(persisted, config.Overrides{})
	if e != nil || loaded.DiskValues().Infrastructure.HostCAPrivateKey != key {
		t.Fatal("provisioned key not persisted", e)
	}
	if e = provisionHostCA(context.Background(), service); e != nil || service.Snapshot().Revision() != first.Revision() || service.Snapshot().DiskValues().Infrastructure.HostCAPrivateKey != key {
		t.Fatal("configured host CA replaced or rewritten", e)
	}
}
