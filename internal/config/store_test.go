package config

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
)

type faultStore struct {
	OSStore
	stage       string
	hit         bool
	reads       int
	syncEntered chan struct{}
	syncResume  chan struct{}
}

func (f *faultStore) Read(p string) ([]byte, Permissions, error) {
	f.reads++
	if f.stage == "read" || f.stage == "last-read" && f.reads == 2 {
		f.hit = true
		return nil, Permissions{}, io.ErrUnexpectedEOF
	}
	b, m, e := f.OSStore.Read(p)
	if f.stage == "conflict" && f.reads == 2 {
		f.hit = true
		b = append(b, '\n')
	}
	return b, m, e
}
func (f *faultStore) CreateTemp(d string) (Temporary, error) {
	if f.stage == "create" {
		f.hit = true
		return nil, io.ErrUnexpectedEOF
	}
	v, e := f.OSStore.CreateTemp(d)
	if e != nil {
		return nil, e
	}
	return faultTemp{v, f}, nil
}
func (f *faultStore) Preserve(p string, m Permissions) error {
	if f.stage == "permission" {
		f.hit = true
		return io.ErrUnexpectedEOF
	}
	return f.OSStore.Preserve(p, m)
}
func (f *faultStore) Replace(a, b string) error {
	if f.stage == "replace" {
		f.hit = true
		return io.ErrUnexpectedEOF
	}
	return f.OSStore.Replace(a, b)
}
func (f *faultStore) SyncDir(d string) error {
	if f.syncEntered != nil {
		close(f.syncEntered)
		<-f.syncResume
	}
	if f.stage == "directory-sync" {
		f.hit = true
		return io.ErrUnexpectedEOF
	}
	return f.OSStore.SyncDir(d)
}

type faultTemp struct {
	Temporary
	store *faultStore
}

func (f faultTemp) Write(b []byte) (int, error) {
	if f.store.stage == "write" {
		f.store.hit = true
		return 0, io.ErrUnexpectedEOF
	}
	if f.store.stage == "short-write" {
		f.store.hit = true
		return len(b) - 1, nil
	}
	return f.Temporary.Write(b)
}
func (f faultTemp) Sync() error {
	if f.store.stage == "file-sync" {
		f.store.hit = true
		return io.ErrUnexpectedEOF
	}
	return f.Temporary.Sync()
}
func (f faultTemp) Close() error {
	e := f.Temporary.Close()
	if f.store.stage == "close" {
		f.store.hit = true
		return io.ErrUnexpectedEOF
	}
	return e
}

func fixture(t *testing.T, o Overrides) (*Service, *faultStore, string, []byte) {
	t.Helper()
	dir := privateDirectory(t)
	p := filepath.Join(dir, "config.toml")
	b, e := Encode(Defaults())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	fs := &faultStore{}
	s, e := Open(context.Background(), p, o, fs)
	if e != nil {
		t.Fatal(e)
	}
	fs.reads = 0
	return s, fs, p, b
}
func syntheticHash(char byte) string {
	return "$argon2id$v=19$m=65536,t=3,p=1$MTIzNDU2Nzg5MDEyMzQ1Ng$" + string(bytes.Repeat([]byte{char}, 43))
}
func TestCommitFailures(t *testing.T) {
	for _, stage := range []string{"read", "last-read", "create", "permission", "write", "short-write", "file-sync", "close", "replace", "conflict"} {
		t.Run(stage, func(t *testing.T) {
			s, f, p, b := fixture(t, Overrides{})
			old := s.Snapshot()
			d := old.DiskValues()
			d.Launch.Language = "en"
			f.stage = stage
			if _, e := s.Update(context.Background(), old.Revision(), old.Digest(), d); e == nil {
				t.Fatal("fault accepted")
			}
			if !f.hit {
				t.Fatal("intended injected fault was not reached")
			}
			after, e := os.ReadFile(p)
			if e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(after, b) || s.Snapshot().Digest() != old.Digest() || s.Degraded() {
				t.Fatal("precommit state changed")
			}
			entries, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".syt-config-*"))
			if len(entries) != 0 {
				t.Fatal("temporary leaked")
			}
		})
	}
}
func TestDurabilityRecoveryAccountChange(t *testing.T) {
	s, f, p, b := fixture(t, Overrides{CLI: map[string]string{"lang": "en"}})
	old := s.Snapshot()
	d := old.DiskValues()
	d.Admin.PasswordHash = syntheticHash('A')
	d.Admin.BootstrapPending = false
	f.stage = "directory-sync"
	change, e := s.Update(context.Background(), old.Revision(), old.Digest(), d)
	if !errors.Is(e, pe.New(pe.ConfigDurabilityUnknown)) || change.Published || change.AccountChanged || !s.Degraded() {
		t.Fatal("wrong commit status", e)
	}
	after, _ := os.ReadFile(p)
	if bytes.Equal(after, b) || s.Snapshot().Digest() != old.Digest() {
		t.Fatal("wrong visibility boundary")
	}
	if _, e = s.Update(context.Background(), old.Revision(), old.Digest(), d); !errors.Is(e, pe.New(pe.ConfigDurabilityUnknown)) {
		t.Fatal("writes not frozen")
	}
	f.stage = ""
	change, e = s.Recover(context.Background())
	if e != nil || !change.Published || !change.AccountChanged || s.Degraded() {
		t.Fatal("recovery", e)
	}
	if change.Snapshot.Values().Launch.Language != "en" || change.Snapshot.DiskValues().Launch.Language != "auto" {
		t.Fatal("override persisted")
	}
	if _, e = s.Recover(context.Background()); e == nil {
		t.Fatal("duplicate publication")
	}
}
func TestRecoveryTamperAndCancellation(t *testing.T) {
	s, f, p, _ := fixture(t, Overrides{})
	old := s.Snapshot()
	d := old.DiskValues()
	d.Launch.Language = "en"
	f.stage = "directory-sync"
	_, _ = s.Update(context.Background(), 0, old.Digest(), d)
	good, _ := os.ReadFile(p)
	if e := os.WriteFile(p, append(good, []byte("\n[forbidden]\npassword_plaintext='synthetic'\n")...), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Recover(context.Background()); e == nil || !s.Degraded() {
		t.Fatal("tamper accepted")
	}
	if e := os.WriteFile(p, good, 0600); e != nil {
		t.Fatal(e)
	}
	f.stage = ""
	f.syncEntered = make(chan struct{})
	f.syncResume = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { _, e := s.Recover(ctx); done <- e }()
	<-f.syncEntered
	cancel()
	close(f.syncResume)
	if e := <-done; !errors.Is(e, context.Canceled) || !s.Degraded() || s.Snapshot().Digest() != old.Digest() {
		t.Fatal("cancel published", e)
	}
}
func TestConcurrentCAS(t *testing.T) {
	s, _, p, _ := fixture(t, Overrides{})
	other, e := Open(context.Background(), p, Overrides{}, nil)
	if e != nil {
		t.Fatal(e)
	}
	old := s.Snapshot()
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, v := range []*Service{s, other} {
		wg.Go(func() {
			d := old.DiskValues()
			d.Launch.Language = "en"
			_, e := v.Update(context.Background(), old.Revision(), old.Digest(), d)
			results <- e
		})
	}
	wg.Wait()
	close(results)
	success, conflicts := 0, 0
	for e := range results {
		if e == nil {
			success++
		} else if errors.Is(e, pe.New(pe.ConfigConflict)) {
			conflicts++
		} else {
			t.Fatal(e)
		}
	}
	if success != 1 || conflicts != 1 {
		t.Fatal("CAS did not serialize")
	}
}

func TestRevisionOverflowAndPermissions(t *testing.T) {
	s, _, _, _ := fixture(t, Overrides{})
	s.current.disk.Revision = ^uint64(0)
	d := s.Snapshot().DiskValues()
	if _, e := s.Update(context.Background(), d.Revision, s.Snapshot().Digest(), d); !errors.Is(e, pe.New(pe.InvalidConfig)) {
		t.Fatal("revision overflow", e)
	}
}
func TestOverrideInputsDetached(t *testing.T) {
	o := Overrides{CLI: map[string]string{"lang": "en"}}
	s, _, _, _ := fixture(t, o)
	o.CLI["lang"] = "zh-CN"
	old := s.Snapshot()
	d := old.DiskValues()
	d.Launch.Language = "zh-CN"
	change, e := s.Update(context.Background(), old.Revision(), old.Digest(), d)
	if e != nil || change.Snapshot.Values().Launch.Language != "en" || change.Snapshot.DiskValues().Launch.Language != "zh-CN" {
		t.Fatal("mutable override", e)
	}
}
func TestRecoveryPermissionAndSyncFailure(t *testing.T) {
	s, f, p, _ := fixture(t, Overrides{})
	old := s.Snapshot()
	d := old.DiskValues()
	d.Launch.Language = "en"
	f.stage = "directory-sync"
	_, _ = s.Update(context.Background(), 0, old.Digest(), d)
	if _, e := s.Recover(context.Background()); !errors.Is(e, pe.New(pe.ConfigDurabilityUnknown)) || !s.Degraded() {
		t.Fatal("sync failure unfroze writer")
	}
	makeUnsafeFile(t, p)
	f.stage = ""
	if _, e := s.Recover(context.Background()); e == nil || !s.Degraded() {
		t.Fatal("unsafe permissions accepted")
	}
}
func TestReloadNoFallback(t *testing.T) {
	s, _, p, _ := fixture(t, Overrides{})
	old := s.Snapshot()
	if e := os.WriteFile(p, []byte("schema_version=1\n[admin]\npassword_plaintext='synthetic'"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Reload(context.Background(), 0, old.Digest()); e == nil || s.Snapshot().Digest() != old.Digest() {
		t.Fatal("reload accepted plaintext")
	}
	d := old.DiskValues()
	d.Revision = 1
	d.Launch.Language = "en"
	b, _ := Encode(d)
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	c, e := s.Reload(context.Background(), 0, old.Digest())
	if e != nil || !c.Published || c.Snapshot.Revision() != 1 {
		t.Fatal("reload", e)
	}
}

func TestInterprocessLock(t *testing.T) {
	if os.Getenv("SYT_TEST_LOCK_CHILD") == "1" {
		path := os.Getenv("SYT_TEST_LOCK_PATH")
		unlock, e := (OSStore{}).Lock(context.Background(), path)
		if e != nil {
			os.Exit(5)
		}
		_, _ = os.Stdout.Write([]byte{1})
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		unlock()
		os.Exit(0)
	}
	_, _, path, _ := fixture(t, Overrides{})
	cmd := exec.Command(os.Args[0], "-test.run=^TestInterprocessLock$")
	cmd.Env = append(os.Environ(), "SYT_TEST_LOCK_CHILD=1", "SYT_TEST_LOCK_PATH="+path)
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	in, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { in.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	var ready [1]byte
	if _, e = io.ReadFull(out, ready[:]); e != nil {
		t.Fatal(e)
	}
	f, e := os.OpenFile(path+".lock", os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	acquired, e := tryLock(f)
	if e != nil || acquired {
		t.Fatal("cross-process exclusion failed", e)
	}
	f.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() {
		unlock, e := (OSStore{}).Lock(ctx, path)
		if e == nil {
			unlock()
		}
		done <- e
	}()
	cancel()
	if e = <-done; !errors.Is(e, context.Canceled) {
		t.Fatal("lock cancellation", e)
	}
	in.Close()
	if e = cmd.Wait(); e != nil {
		t.Fatal(e)
	}
	unlock, e := (OSStore{}).Lock(context.Background(), path)
	if e != nil {
		t.Fatal(e)
	}
	unlock()
}

func TestPublicURLOverridesStayMemoryOnly(t *testing.T) {
	s, _, path, _ := fixture(t, Overrides{Environment: map[string]string{"SYT_PUBLIC_URL": "https://env.example:1"}, CLI: map[string]string{"public-url": "https://[::1]:65535"}})
	old := s.Snapshot()
	d := old.DiskValues()
	d.Launch.Language = "en"
	change, err := s.Update(context.Background(), old.Revision(), old.Digest(), d)
	if err != nil || !change.Published {
		t.Fatal("update", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := Load(data, Overrides{})
	if err != nil || disk.Values().Server.PublicURL != Defaults().Server.PublicURL || change.Snapshot.Values().Server.PublicURL != "https://[::1]:65535" {
		t.Fatal("public URL override persisted", err)
	}
}
