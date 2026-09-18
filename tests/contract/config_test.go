package contract_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/limits"
	"golang.org/x/crypto/ssh"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestP01ConfigPrecedence(t *testing.T) {
	testPublicURLPorts(t)
	data := []byte("schema_version=1\n[launch]\nlanguage='zh-CN'\nshow_tui=false\n")
	s, e := config.Load(data, config.Overrides{Environment: map[string]string{"SYT_LANG": "en"}, CLI: map[string]string{"lang": "auto"}})
	if e != nil || s.Values().Launch.Language != "auto" || s.Values().Launch.ShowTUI || s.DiskValues().Launch.Language != "zh-CN" {
		t.Fatal("precedence", e)
	}
	if s.Source("launch.language") != "cli" {
		t.Fatal("source")
	}
	if _, e = config.Load([]byte("schema_version=1\nuser_session_key='synthetic'"), config.Overrides{}); e == nil {
		t.Fatal("forbidden unknown accepted")
	}
	d := s.Values()
	d.TLS.TrustedProxyCIDRs = append(d.TLS.TrustedProxyCIDRs, "invalid")
	if len(s.Values().TLS.TrustedProxyCIDRs) != 0 {
		t.Fatal("snapshot mutation")
	}
}

type boundaryStore struct {
	config.OSStore
	fail bool
}

func (s *boundaryStore) SyncDir(p string) error {
	if s.fail {
		return io.ErrUnexpectedEOF
	}
	return s.OSStore.SyncDir(p)
}
func TestP01ConfigCommitBoundary(t *testing.T) {
	dir := privateDirectory(t)
	p := filepath.Join(dir, "config.toml")
	b, e := config.Encode(config.Defaults())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	store := &boundaryStore{}
	s, e := config.Open(context.Background(), p, config.Overrides{}, store)
	if e != nil {
		t.Fatal(e)
	}
	old := s.Snapshot()
	d := old.DiskValues()
	d.Launch.Language = "en"
	store.fail = true
	c, e := s.Update(context.Background(), old.Revision(), old.Digest(), d)
	if !errors.Is(e, pe.New(pe.ConfigDurabilityUnknown)) || c.Published || !s.Degraded() || s.Snapshot().Digest() != old.Digest() {
		t.Fatal("commit boundary", e)
	}
	onDisk, _, e := store.Read(p)
	if e != nil {
		t.Fatal(e)
	}
	disk, e := config.Load(onDisk, config.Overrides{})
	if e != nil || disk.Values().Launch.Language != "en" {
		t.Fatal("replace was not visible")
	}
	if _, e = s.Update(context.Background(), 0, old.Digest(), d); !errors.Is(e, pe.New(pe.ConfigDurabilityUnknown)) {
		t.Fatal("write freeze")
	}
	store.fail = false
	c, e = s.Recover(context.Background())
	if e != nil || !c.Published || s.Degraded() || c.Snapshot.Revision() != 1 {
		t.Fatal("recovery", e)
	}
	if _, e = s.Update(context.Background(), 0, old.Digest(), d); !errors.Is(e, pe.New(pe.ConfigConflict)) {
		t.Fatal("stale CAS accepted")
	}
}
func TestP01BudgetCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, e := limits.New(1)
		if e != nil {
			t.Fatal(e)
		}
		lease, e := b.Acquire(context.Background(), 1)
		if e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error)
		go func() { _, e := b.Acquire(ctx, 1); done <- e }()
		synctest.Wait()
		cancel()
		if !errors.Is(<-done, context.Canceled) {
			t.Fatal("cancellation")
		}
		lease.Close()
		lease.Close()
		if b.Used() != 0 {
			t.Fatal("leak")
		}
		ctx, cancel = context.WithCancel(context.Background())
		cancel()
		if _, e = b.Acquire(ctx, 1); !errors.Is(e, context.Canceled) || b.Used() != 0 {
			t.Fatal("pre-cancel acquired")
		}
	})
}

func testPublicURLPorts(t *testing.T) {
	for _, authority := range []struct{ name, host string }{{"hostname", "relay.example"}, {"ipv6", "[::1]"}} {
		for _, tc := range []struct {
			name, suffix string
			valid        bool
		}{
			{"omitted", "", true}, {"minimum", ":1", true}, {"https", ":443", true}, {"maximum", ":65535", true},
			{"empty", ":", false}, {"zero", ":0", false}, {"above-maximum", ":65536", false}, {"five-digits", ":99999", false},
			{"overflow", ":184467440737095516160", false}, {"nonnumeric", ":https", false}, {"positive-sign", ":+443", false}, {"negative-sign", ":-443", false}, {"non-ascii", ":４４３", false},
		} {
			for _, source := range []string{"file", "environment", "cli"} {
				t.Run("public-url/"+authority.name+"/"+tc.name+"/"+source, func(t *testing.T) {
					value := "https://" + authority.host + tc.suffix
					data := []byte("schema_version=1\n[server]\npublic_url='https://disk.example:1'\n")
					original := "https://disk.example:1"
					o := config.Overrides{}
					switch source {
					case "file":
						data = []byte("schema_version=1\n[server]\npublic_url='" + value + "'\n")
						original = value
					case "environment":
						o.Environment = map[string]string{"SYT_PUBLIC_URL": value}
					case "cli":
						o.CLI = map[string]string{"public-url": value}
					}
					snapshot, err := config.Load(data, o)
					if tc.valid {
						if err != nil {
							t.Fatal(err)
						}
						if snapshot.Values().Server.PublicURL != value || snapshot.DiskValues().Server.PublicURL != original || snapshot.Source("server.public_url") != source {
							t.Fatal("incorrect value, source or persisted override")
						}
					} else {
						if err == nil {
							t.Fatal("invalid port accepted")
						}
						// Every invalid lower layer must remain an error even with a valid CLI.
						if source != "cli" {
							o.CLI = map[string]string{"public-url": "https://override.example:443"}
							if _, err = config.Load(data, o); err == nil {
								t.Fatal("CLI hid invalid lower layer")
							}
							if source == "file" {
								o.Environment = map[string]string{"SYT_PUBLIC_URL": "https://environment.example:443"}
								if _, err = config.Load(data, o); err == nil {
									t.Fatal("environment and CLI hid invalid file")
								}
							}
						}
					}
				})
			}
		}
	}
	t.Run("public-url/valid-precedence-memory-only", func(t *testing.T) {
		data := []byte("schema_version=1\n[server]\npublic_url='https://disk.example:1'\n")
		o := config.Overrides{Environment: map[string]string{"SYT_PUBLIC_URL": "https://env.example:443"}, CLI: map[string]string{"public-url": "https://[::1]:65535"}}
		s, err := config.Load(data, o)
		if err != nil || s.Values().Server.PublicURL != "https://[::1]:65535" || s.DiskValues().Server.PublicURL != "https://disk.example:1" || s.Source("server.public_url") != "cli" {
			t.Fatal("precedence or disk separation", err)
		}
	})
}

func p09HelperKey(t *testing.T) string {
	t.Helper()
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	k, e := ssh.NewPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
}

// TestP09HelperConfigCAS exercises helper keys and bounded change records through
// the existing revision+digest CAS writer, including rejected and stale writes.
func TestP09HelperConfigCAS(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(privateDirectory(t), "config.toml")
	ca, e := config.NewHostCAPrivateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	initial := config.Defaults()
	initial.Infrastructure.HostCAPrivateKey = ca
	s, e := config.Initialize(ctx, p, initial, config.Overrides{})
	if e != nil {
		t.Fatal(e)
	}
	old := s.Snapshot()
	if v := old.Values(); v.Registration.RequireInvitation || v.Target.ShowHelpers || len(v.Helpers) != 0 || v.Admin.TOTPSecret != "" {
		t.Fatal("defaults")
	}
	key, e := config.ParseHelperKey(p09HelperKey(t) + " helper@example")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	d := old.DiskValues()
	d.Helpers = append(d.Helpers, config.Helper{Name: "helper", PublicKey: key.Canonical, Enabled: true, AddedAt: now})
	d.KeyChanges = config.AppendKeyChange(d.KeyChanges, config.KeyChange{Time: now, Action: config.KeyChangeAdd, Fingerprint: key.Fingerprint})
	c, e := s.Update(ctx, old.Revision(), old.Digest(), d)
	if e != nil || !c.Published || c.AccountChanged || c.Snapshot.Values().Helpers[0].Fingerprint() != key.Fingerprint {
		t.Fatal("helper add", e)
	}
	raw, _, e := (config.OSStore{}).Read(p)
	if e != nil || strings.Contains(string(raw), "helper@example") || !strings.Contains(string(raw), "[[admin.key_changes]]") {
		t.Fatal("persisted form", e)
	}
	if _, e = s.Update(ctx, old.Revision(), old.Digest(), d); !errors.Is(e, pe.New(pe.ConfigConflict)) {
		t.Fatal("stale CAS accepted", e)
	}
	cur := s.Snapshot()
	dup := cur.DiskValues()
	dup.Helpers = append(dup.Helpers, config.Helper{Name: "again", PublicKey: key.Canonical, AddedAt: now})
	if _, e = s.Update(ctx, cur.Revision(), cur.Digest(), dup); !errors.Is(e, pe.New(pe.InvalidConfig)) || s.Snapshot().Digest() != cur.Digest() {
		t.Fatal("duplicate published", e)
	}
	over := cur.DiskValues()
	for len(over.KeyChanges) <= config.MaxKeyChanges {
		over.KeyChanges = append(over.KeyChanges, over.KeyChanges[0])
	}
	if _, e = s.Update(ctx, cur.Revision(), cur.Digest(), over); !errors.Is(e, pe.New(pe.InvalidConfig)) || s.Snapshot().Digest() != cur.Digest() {
		t.Fatal("unbounded records published", e)
	}
	weak := cur.DiskValues()
	weak.Helpers[0].PublicKey = "ssh-dss AAAA"
	if _, e = s.Update(ctx, cur.Revision(), cur.Digest(), weak); !errors.Is(e, pe.New(pe.InvalidConfig)) {
		t.Fatal("invalid key published", e)
	}
	reopened, e := config.Open(ctx, p, config.Overrides{}, nil)
	if e != nil {
		t.Fatal(e)
	}
	v := reopened.Snapshot().Values()
	if len(v.Helpers) != 1 || len(v.KeyChanges) != 1 || v.KeyChanges[0].Fingerprint != key.Fingerprint || v.Infrastructure.HostCAPrivateKey != ca {
		t.Fatal("reopen lost fields")
	}
	if _, e = v.Infrastructure.HostCA(); e != nil {
		t.Fatal(e)
	}
}
