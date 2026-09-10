package transfer

import (
	"context"
	"encoding/binary"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/pkg/sftp"
	"io"
	"os"
	"testing"
)

func FuzzP04SFTPRequestBoundary(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0, 3})
	f.Add([]byte{5, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0})
	f.Add([]byte{6})
	f.Fuzz(func(t *testing.T, p []byte) { _ = ValidateRequest(p) })
}
func TestBoundary(t *testing.T) {
	p := make([]byte, 21)
	p[0] = 5
	binary.BigEndian.PutUint32(p[17:], ChunkSize)
	if ValidateRequest(p) != nil {
		t.Fatal("64KiB refused")
	}
	binary.BigEndian.PutUint32(p[17:], ChunkSize+1)
	if ValidateRequest(p) == nil {
		t.Fatal("chunk exceeded")
	}
	binary.BigEndian.PutUint32(p[5:], 1<<31)
	if ValidateRequest(p) == nil {
		t.Fatal("handle length exceeded")
	}
}
func TestBudgetHandlesAndSource(t *testing.T) {
	b, _ := NewBudget(100)
	h := &handler{ctx: context.Background(), o: Options{Budget: b}}
	path := t.TempDir() + "/source"
	if e := os.WriteFile(path, []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	r := &sftp.Request{Filepath: path, Flags: 1}
	files := []*file{}
	for range MaxHandles {
		f, e := h.open(r)
		if e != nil {
			t.Fatal(e)
		}
		files = append(files, f)
	}
	if _, e := h.open(r); e == nil {
		t.Fatal("handle budget")
	}
	if e := os.WriteFile(path, []byte("changed-longer"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := files[0].ReadAt(make([]byte, 8), 0); e != io.ErrUnexpectedEOF {
		t.Fatal("source change accepted", e)
	}
	for _, f := range files {
		f.Close()
		f.Close()
	}
	if b.Active() != 0 || h.handles != 0 {
		t.Fatal("lease leak")
	}
	b, _ = NewBudget(1)
	h.o.Budget = b
	f, e := h.open(r)
	if e != nil {
		t.Fatal(e)
	}
	h2 := &handler{ctx: context.Background(), o: Options{Budget: b}}
	if _, e := h2.open(r); e == nil {
		t.Fatal("session budget ignored")
	}
	f.Close()
	if _, e := h2.open(&sftp.Request{Filepath: path + "missing", Flags: 1}); e == nil {
		t.Fatal("missing accepted")
	}
	if b.Active() != 0 {
		t.Fatal("error lease leak")
	}
}

type shortWriter struct{ f *os.File }

func (w shortWriter) WriteAt(p []byte, off int64) (int, error) { return w.f.WriteAt(p[:3], off) }
func TestPartialShortWriteOutcome(t *testing.T) {
	b, _ := NewBudget(1)
	store := activity.NewStore()
	h := &handler{ctx: context.Background(), o: Options{Budget: b, Sink: store}}
	path := t.TempDir() + "/partial"
	f, e := h.open(&sftp.Request{Filepath: path, Flags: 2 | 8 | 16})
	if e != nil {
		t.Fatal(e)
	}
	f.writer = shortWriter{f.File}
	if n, e := f.WriteAt([]byte("abcdef"), 0); n != 3 || e != io.ErrShortWrite {
		t.Fatal("short write falsely completed")
	}
	f.Close()
	f.Close()
	r := store.Results()
	if len(r) != 1 || r[0].Bytes != 3 || r[0].Result != "failed" || b.Active() != 0 {
		t.Fatal("partial outcome/accounting")
	}
	raw, e := os.ReadFile(path)
	if e != nil || string(raw) != "abc" {
		t.Fatal("partial file policy")
	}
}
