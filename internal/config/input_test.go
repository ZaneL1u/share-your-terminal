package config

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestControlledInputDurability(t *testing.T) {
	for _, fault := range []string{"", "short-write", "file-sync", "close", "replace", "directory-sync"} {
		t.Run(fault, func(t *testing.T) {
			s, store, path, raw := fixture(t, Overrides{CLI: map[string]string{"lang": "en"}})
			raw = []byte(strings.Replace(string(raw), "[admin]", "[admin]\npassword_plaintext = 'synthetic-password-012345'", 1))
			if e := os.WriteFile(path, raw, 0600); e != nil {
				t.Fatal(e)
			}
			// startup conversion has no runtime until success, and reaches the same writer.
			store.stage = fault
			calls := 0
			hasher := func(context.Context, string) (string, error) {
				calls++
				return "$argon2id$v=19$m=8192,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA", nil
			}
			opened, e := OpenInput(context.Background(), path, Overrides{CLI: map[string]string{"lang": "en"}}, store, hasher)
			if calls != 1 {
				t.Fatal("conversion hash count", calls)
			}
			if fault == "" {
				if e != nil || opened.Snapshot().Values().Launch.Language != "en" || opened.Snapshot().DiskValues().Launch.Language != "auto" {
					t.Fatal("open", e)
				}
				disk, _ := os.ReadFile(path)
				if strings.Contains(string(disk), "password_plaintext") || strings.Contains(string(disk), "synthetic-password") {
					t.Fatal("plaintext retained")
				}
			} else if !store.hit {
				t.Fatal("injected fault was not reached")
			} else if e == nil || opened != nil {
				t.Fatal("failed startup published")
			}
			_ = s
		})
	}
}
func TestControlledInputRejectsBeforeHash(t *testing.T) {
	_, _, _, raw := fixture(t, Overrides{})
	for _, field := range []string{"password_plaintext = 17", "password_plaintext = 'short'", "password_plaintext = '$argon2id$v=19$m=8192,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA'", "password_plaintext = 'synthetic-password-012345'\nunknown_field = true"} {
		input := []byte(strings.Replace(string(raw), "[admin]", "[admin]\n"+field, 1))
		if _, e := Load(input, Overrides{}); e == nil {
			t.Fatal("normal Load accepted input")
		}
		if _, _, e := parseInput(input, Overrides{}); e == nil {
			t.Fatal("controlled parser accepted invalid")
		}
	}
}
func FuzzControlledInput(f *testing.F) {
	f.Add([]byte("schema_version=1\n[admin]\npassword_plaintext='synthetic-password-012345'"))
	f.Add([]byte("schema_version=1\n[admin]\npassword_plaintext=17"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxDocumentBytes {
			return
		}
		s, p, e := parseInput(b, Overrides{})
		if e == nil {
			if s.DiskValues().Validate() != nil {
				t.Fatal("invalid")
			}
			if p != "" && len(p) < 12 {
				t.Fatal("short-write")
			}
		}
	})
}
func TestControlledReloadRecovery(t *testing.T) {
	s, store, path, _ := fixture(t, Overrides{})
	old := s.Snapshot()
	d := old.DiskValues()
	d.Revision++
	raw, e := Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	raw = []byte(strings.Replace(string(raw), "[admin]", "[admin]\npassword_plaintext='synthetic-password-012345'", 1))
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	store.stage = "directory-sync"
	hash := func(context.Context, string) (string, error) {
		return "$argon2id$v=19$m=8192,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA", nil
	}
	change, e := s.ReloadInput(context.Background(), old.Revision(), old.Digest(), hash)
	if e == nil || change.Published || !s.Degraded() || s.Snapshot().Digest() != old.Digest() {
		t.Fatal("unknown durability applied")
	}
	if _, e = s.ReloadInput(context.Background(), old.Revision(), old.Digest(), hash); e == nil {
		t.Fatal("degraded reload")
	}
	store.stage = ""
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = s.Recover(cancelCtx); !errors.Is(e, context.Canceled) {
		t.Fatal("cancel recovery")
	}
	change, e = s.Recover(context.Background())
	if e != nil || !change.Published || !change.AccountChanged || s.Degraded() {
		t.Fatal("recover", e)
	}
}

func TestControlledInputCancellationCommit(t *testing.T) {
	s, store, path, _ := fixture(t, Overrides{})
	old := s.Snapshot()
	d := old.DiskValues()
	d.Revision++
	raw, _ := Encode(d)
	raw = []byte(strings.Replace(string(raw), "[admin]", "[admin]\npassword_plaintext='synthetic-password-012345'", 1))
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	hash := func(context.Context, string) (string, error) {
		return "$argon2id$v=19$m=8192,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA", nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := s.ReloadInput(ctx, old.Revision(), old.Digest(), hash); !errors.Is(e, context.Canceled) {
		t.Fatal("early cancel")
	}
	disk, _ := os.ReadFile(path)
	if string(disk) != string(raw) {
		t.Fatal("early cancellation mutated input")
	}
	store.syncEntered = make(chan struct{})
	store.syncResume = make(chan struct{})
	ctx, cancel = context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		change, e := s.ReloadInput(ctx, old.Revision(), old.Digest(), hash)
		if e == nil && !change.Published {
			e = errors.New("not published")
		}
		done <- e
	}()
	<-store.syncEntered
	cancel()
	close(store.syncResume)
	if e := <-done; e != nil || s.Degraded() || s.Snapshot().DiskValues().Admin.AuthEpoch == old.DiskValues().Admin.AuthEpoch {
		t.Fatal("post-visibility cancellation was reported as rollback", e)
	}
}

func TestRuntimeWhitelist(t *testing.T) {
	started := Defaults()
	latest := Defaults()
	latest.Launch.Consent = "skip"
	latest.Launch.Language = "en"
	latest.Launch.ShowTUI = false
	latest.Limits.MaxLoginAttemptsPerMinutePerSource = 1
	latest.Limits.MaxRegistrationAttemptsPerMinutePerSource = 1
	effective, restart := RuntimeView(started, latest)
	if len(restart) != 0 || effective.Launch.Consent != "skip" || effective.Launch.ShowTUI || effective.Limits.MaxLoginAttemptsPerMinutePerSource != 1 {
		t.Fatal("supported hot fields")
	}
	latest.Server.HTTPListen = "127.0.0.1:9999"
	latest.TLS.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
	latest.Limits.MaxSessions = 1
	latest.Launch.ReleaseDirectory = "new-release"
	effective, restart = RuntimeView(started, latest)
	if len(restart) != 4 || effective.Server.HTTPListen != started.Server.HTTPListen || effective.Limits.MaxSessions != started.Limits.MaxSessions || effective.Launch.ReleaseDirectory != started.Launch.ReleaseDirectory {
		t.Fatal("restart policy")
	}
}
