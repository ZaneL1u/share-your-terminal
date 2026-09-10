//go:build !windows

package transfer

import (
	"context"
	"github.com/pkg/sftp"
	"syscall"
	"testing"
)

func TestNonregularNoBlocking(t *testing.T) {
	p := t.TempDir() + "/fifo"
	if e := syscall.Mkfifo(p, 0600); e != nil {
		t.Fatal(e)
	}
	b, _ := NewBudget(1)
	h := &handler{ctx: context.Background(), o: Options{Budget: b}}
	if f, e := h.open(&sftp.Request{Filepath: p, Flags: 1}); e == nil {
		f.Close()
		t.Fatal("FIFO accepted")
	}
	if b.Active() != 0 {
		t.Fatal("FIFO lease leak")
	}
}
