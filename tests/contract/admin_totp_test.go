package contract_test

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/platform"
)

// TestP09TOTPSecretIsAccountStateOnly (FR-061): the optional TOTP secret is
// persisted only through the configuration CAS as an admin account change and
// never appears in a management projection.
func TestP09TOTPSecretIsAccountStateOnly(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(privateDirectory(t), "config.toml")
	s, e := config.Initialize(ctx, p, config.Defaults(), config.Overrides{})
	if e != nil {
		t.Fatal(e)
	}
	key := make([]byte, 20)
	if _, e = rand.Read(key); e != nil {
		t.Fatal(e)
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key)
	old := s.Snapshot()
	d := old.DiskValues()
	d.Admin.TOTPSecret = secret
	d.Admin.AuthEpoch++
	c, e := s.Update(ctx, old.Revision(), old.Digest(), d)
	if e != nil || !c.Published || !c.AccountChanged {
		t.Fatal("TOTP secret must publish as an account change", e)
	}
	raw, _, e := (config.OSStore{}).Read(p)
	if e != nil || !strings.Contains(string(raw), secret) {
		t.Fatal("persisted form", e)
	}
	dto, e := json.Marshal(platform.Helpers(s.Snapshot().DiskValues(), false))
	if e != nil || strings.Contains(string(dto), secret) || strings.Contains(string(dto), "totp") {
		t.Fatal("helper DTO exposes TOTP state")
	}
	// Disabling is also an account change.
	old = s.Snapshot()
	d = old.DiskValues()
	d.Admin.TOTPSecret = ""
	d.Admin.AuthEpoch++
	if c, e = s.Update(ctx, old.Revision(), old.Digest(), d); e != nil || !c.AccountChanged {
		t.Fatal("disable", e)
	}
	if raw, _, e = (config.OSStore{}).Read(p); e != nil || strings.Contains(string(raw), secret) {
		t.Fatal("disabled secret remains on disk", e)
	}
}
