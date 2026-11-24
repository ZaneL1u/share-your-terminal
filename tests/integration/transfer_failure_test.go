package integration

import (
	"bytes"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/pkg/sftp"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestP04InterruptedWrite(t *testing.T) {
	t.Run("real-budgets-and-chunk", p04TransferBudgets)
	t.Run("original-open-handle", p04OpenHandleIdentity)
	r := newP04Recorder()
	connect := p04Clients(t, r, nil)
	c := connect()
	s := p04SFTP(t, c)
	path := filepath.Join(t.TempDir(), "partial")
	f, e := s.Create(filepath.ToSlash(path))
	if e != nil {
		t.Fatal(e)
	}
	chunk := bytes.Repeat([]byte("p"), 64<<10)
	if n, e := f.WriteAt(chunk, 0); e != nil || n != len(chunk) {
		t.Fatal(e)
	}
	// Acknowledged write is an explicit error barrier: transport shutdown leaves
	// exactly that prefix, with no completion/resume operation requested.
	c.Close()
	deadline := time.After(5 * time.Second)
	for {
		found := false
		for _, v := range r.snapshot() {
			if v.Kind == activity.FileResult && v.Direction == "upload" && v.Result == "interrupted" && v.Bytes == uint64(len(chunk)) {
				found = true
			}
		}
		if found {
			break
		}
		select {
		case <-r.changed:
		case <-deadline:
			t.Fatal("partial outcome/resource cleanup missing")
		}
	}
	next := p04SFTP(t, connect())
	st, e := next.Stat(filepath.ToSlash(path))
	if e != nil || st.Size() != int64(len(chunk)) {
		t.Fatal("reconnection resumed/removed partial file")
	}
	if _, e = f.WriteAt(chunk, int64(len(chunk))); e == nil {
		t.Fatal("old handle reused")
	}
	f.Close()
	f.Close()
	raw, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(raw, chunk) {
		t.Fatal("unknown write replayed")
	}
	read, e := next.Open(filepath.ToSlash(path))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, append(chunk, 1), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = read.ReadAt(make([]byte, 8), 0); e == nil {
		t.Fatal("source change silently reused old offsets")
	}
	read.Close()
}
func p04TransferBudgets(t *testing.T) {
	r := newP04Recorder()
	connect := p04Clients(t, r, func(d *config.Document) { d.Limits.MaxParallelTransfersPerSession = 1 })
	c1 := connect()
	s1 := p04SFTP(t, c1)
	s2 := p04SFTP(t, connect())
	path := filepath.Join(t.TempDir(), "budget")
	if e := os.WriteFile(path, []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := s1.Open(filepath.ToSlash(path))
	if e != nil {
		t.Fatal(e)
	}
	if v, e := s2.Open(filepath.ToSlash(path)); e == nil {
		v.Close()
		t.Fatal("cross-connection budget ignored")
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	f.Close()
	v, e := s2.Open(filepath.ToSlash(path))
	if e != nil {
		t.Fatal("budget not released", e)
	}
	v.Close()
	connect64 := p04Clients(t, nil, func(d *config.Document) { d.Limits.MaxParallelTransfersPerSession = 100 })
	s := p04SFTP(t, connect64())
	handles := []*sftp.File{}
	for range 64 {
		v, e := s.Open(filepath.ToSlash(path))
		if e != nil {
			t.Fatal(e)
		}
		handles = append(handles, v)
	}
	if v, e := s.Open(filepath.ToSlash(path)); e == nil {
		v.Close()
		t.Fatal("per-channel handle bound")
	}
	for _, v := range handles {
		v.Close()
		v.Close()
	}
	c := connect()
	oversize, e := sftp.NewClient(c, sftp.MaxPacketUnchecked((64<<10)+1), sftp.UseConcurrentWrites(false))
	if e != nil {
		t.Fatal(e)
	}
	defer oversize.Close()
	out := filepath.Join(t.TempDir(), "oversized")
	w, e := oversize.Create(filepath.ToSlash(out))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = w.WriteAt(make([]byte, (64<<10)+1), 0); e == nil {
		t.Fatal("oversized write accepted")
	}
	w.Close()
	if st, e := os.Stat(out); e != nil || st.Size() != 0 {
		t.Fatal("oversized chunk changed file")
	}
}
func p04OpenHandleIdentity(t *testing.T) {
	s := p04SFTP(t, p04Clients(t, nil, nil)())
	dir := t.TempDir()
	old := filepath.Join(dir, "open")
	moved := filepath.Join(dir, "moved")
	if e := os.WriteFile(old, []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := s.OpenFile(filepath.ToSlash(old), os.O_RDWR)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = s.Rename(filepath.ToSlash(old), filepath.ToSlash(moved)); e != nil {
		t.Fatal(e)
	}
	replacement := []byte("new-path-object")
	if e = os.WriteFile(old, replacement, 0644); e != nil {
		t.Fatal(e)
	}
	st, e := f.Stat()
	if e != nil || st.Size() != 8 {
		t.Fatal("fstat redirected to replaced path")
	}
	if e = f.Truncate(4); e != nil {
		t.Fatal(e)
	}
	st, e = os.Stat(moved)
	if e != nil || st.Size() != 4 {
		t.Fatal("fsetstat did not address original handle")
	}
	raw, e := os.ReadFile(old)
	if e != nil || !bytes.Equal(raw, replacement) {
		t.Fatal("replacement modified by fsetstat")
	}
}
