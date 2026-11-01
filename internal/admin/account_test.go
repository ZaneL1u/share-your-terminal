package admin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

func fixture(t *testing.T) (*config.Service, string) {
	t.Helper()
	base, e := os.MkdirTemp("", "syt-ad-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	dir := filepath.Join(base, "private")
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "config.toml")
	s, e := config.Initialize(context.Background(), path, config.Defaults(), config.Overrides{})
	if e != nil {
		t.Fatal(e)
	}
	return s, path
}
func TestPasswordBounds(t *testing.T) {
	h := NewHasher()
	ctx := context.Background()
	password, e := RandomPassword()
	if e != nil || len(password) != 43 {
		t.Fatal("random")
	}
	hash, e := h.Hash(ctx, password)
	if e != nil {
		t.Fatal(e)
	}
	if h.Verify(ctx, hash, password) != nil || h.Verify(ctx, hash, password+"wrong") == nil {
		t.Fatal("verify")
	}
	hash2, e := h.Hash(ctx, password)
	if e != nil || hash == hash2 {
		t.Fatal("independent salt")
	}
	for _, bad := range []string{strings.Repeat("x", 513), strings.Replace(hash, "v=19", "v=16", 1), strings.Replace(hash, "m=65536", "m=8191", 1), strings.Replace(hash, "m=65536", "m=262145", 1), strings.Replace(hash, "t=3", "t=0", 1), strings.Replace(hash, "t=3", "t=11", 1), strings.Replace(hash, "p=1", "p=0", 1), strings.Replace(hash, "p=1", "p=17", 1), strings.Replace(hash, "m=65536", "m=065536", 1), hash + "=", "$argon2id$v=19$m=8192,t=1,p=1$AA$AA"} {
		if ValidateHash(bad) == nil {
			t.Fatal("unbounded/noncanonical hash accepted")
		}
	}
	leave1, e := h.enter(ctx)
	if e != nil {
		t.Fatal(e)
	}
	leave2, e := h.enter(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = h.Hash(ctx, password); e == nil {
		t.Fatal("hash concurrency unbounded")
	}
	leave1()
	leave2()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e = h.Hash(canceled, password); !errors.Is(e, context.Canceled) {
		t.Fatal("cancel")
	}
	// Decoder maximum is 256 MiB per operation, gate maximum two: 512 MiB
	// plus Go/runtime overhead. This is not a low-memory container guarantee.
}
func TestAccountClaimRaceRestartReset(t *testing.T) {
	ctx := context.Background()
	s, path := fixture(t)
	a, e := Open(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	hash := s.Snapshot().DiskValues().Admin.PasswordHash
	a.Close()
	reopened, e := config.Open(ctx, path, config.Overrides{}, nil)
	if e != nil {
		t.Fatal(e)
	}
	a, e = Open(ctx, reopened)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if hash == reopened.Snapshot().DiskValues().Admin.PasswordHash {
		t.Fatal("pending restart reused secret")
	}
	var wg sync.WaitGroup
	results := make(chan string, 16)
	for range 16 {
		wg.Go(func() {
			password, e := a.Claim(ctx)
			if e == nil {
				results <- password
			}
		})
	}
	wg.Wait()
	close(results)
	passwords := []string{}
	for p := range results {
		passwords = append(passwords, p)
	}
	if len(passwords) != 1 {
		t.Fatal("claim count", len(passwords))
	}
	password := passwords[0]
	if a.Verify(ctx, password) != nil || reopened.Snapshot().DiskValues().Admin.BootstrapPending {
		t.Fatal("claim publication")
	}
	raw, e := os.ReadFile(path)
	if e != nil || strings.Contains(string(raw), password) {
		t.Fatal("plaintext persisted")
	}
	reopened, e = config.Open(ctx, path, config.Overrides{}, nil)
	if e != nil {
		t.Fatal(e)
	}
	restarted, e := Open(ctx, reopened)
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.Close()
	if _, e = restarted.Claim(ctx); e == nil {
		t.Fatal("claimed restart bootstrapped")
	}
	before := reopened.Snapshot().DiskValues().Admin.AuthEpoch
	next, e := RandomPassword()
	if e != nil {
		t.Fatal(e)
	}
	change, e := restarted.Reset(ctx, next)
	if e != nil || !change.Published || !change.AccountChanged {
		t.Fatal("reset", e)
	}
	if reopened.Snapshot().DiskValues().Admin.AuthEpoch != before+1 || restarted.Verify(ctx, password) == nil || restarted.Verify(ctx, next) != nil {
		t.Fatal("reset epoch/password")
	}
}

// updateFault injects precisely one post-bootstrap transaction failure.
type updateFault struct {
	config.OSStore
	failReplace, failSync bool
}

func (s *updateFault) Replace(from, to string) error {
	if s.failReplace {
		return ErrAccount
	}
	return s.OSStore.Replace(from, to)
}
func (s *updateFault) SyncDir(path string) error {
	if s.failSync {
		return ErrAccount
	}
	return s.OSStore.SyncDir(path)
}
func TestClaimFailureConsumed(t *testing.T) {
	for _, uncertain := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-replace", true: "after-replace"}[uncertain], func(t *testing.T) {
			ctx := context.Background()
			_, path := fixture(t)
			store := &updateFault{}
			s, e := config.Open(ctx, path, config.Overrides{}, store)
			if e != nil {
				t.Fatal(e)
			}
			a, e := Open(ctx, s)
			if e != nil {
				t.Fatal(e)
			}
			defer a.Close()
			secret := a.secret
			store.failReplace = !uncertain
			store.failSync = uncertain
			if password, e := a.Claim(ctx); e == nil || password != "" {
				t.Fatal("failed claim released secret")
			}
			store.failReplace = false
			store.failSync = false
			if password, e := a.Claim(ctx); e == nil || password != "" {
				t.Fatal("claim retried")
			}
			if s.Degraded() != uncertain {
				t.Fatal("durability classification")
			}
			raw, _ := os.ReadFile(path)
			if strings.Contains(string(raw), secret) {
				t.Fatal("secret persisted")
			}
			if uncertain {
				if _, e = s.Recover(ctx); e != nil {
					t.Fatal(e)
				}
				if s.Snapshot().DiskValues().Admin.BootstrapPending {
					t.Fatal("failed delivery recovery reclaims")
				}
			}
		})
	}
}
func FuzzHashEnvelope(f *testing.F) {
	for _, s := range []string{"", "$argon2id$v=19$m=8192,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA", "$argon2id$v=19$m=999999999999999999999,t=1,p=1$AA$AA"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { _ = ValidateHash(s) })
}

func TestInvalidLocalResetDoesNotRefreshPending(t *testing.T) {
	ctx := context.Background()
	s, path := fixture(t)
	before, _ := os.ReadFile(path)
	a, e := ForLocalReset(s)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if _, e = a.Reset(ctx, "short"); e == nil {
		t.Fatal("invalid reset accepted")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || s.Snapshot().DiskValues().Admin.AuthEpoch != 0 {
		t.Fatal("invalid reset mutated pending account")
	}
}

func TestClaimResponseCanonical(t *testing.T) {
	password, e := RandomPassword()
	if e != nil {
		t.Fatal(e)
	}
	if got, e := claimPassword([]byte(password)); e != nil || got != password {
		t.Fatal("canonical claim")
	}
	for _, bad := range []string{password + "=", strings.Repeat("!", 43), password[:42], password[:42] + "\n"} {
		if _, e := claimPassword([]byte(bad)); e == nil {
			t.Fatal("noncanonical claim response")
		}
	}
}
