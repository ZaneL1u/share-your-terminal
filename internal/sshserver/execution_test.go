package sshserver

import (
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"golang.org/x/crypto/ssh"
	"testing"
)

func TestBoundedRequestParsing(t *testing.T) {
	for _, b := range [][]byte{nil, {0, 0, 128, 1}, append(ssh.Marshal(struct{ S string }{"true"}), 1), ssh.Marshal(struct{ S string }{string([]byte{255})})} {
		if _, ok := commandPayload(b); ok {
			t.Fatal("malformed exec accepted")
		}
	}
	if s, ok := commandPayload(ssh.Marshal(struct{ S string }{"echo 好"})); !ok || s != "echo 好" {
		t.Fatal("valid exec rejected")
	}
	p := ssh.Marshal(struct {
		Name             string
		Cols, Rows, X, Y uint32
		Modes            string
	}{"xterm", 80, 24, 0, 0, "\x00"})
	if term, ok := terminalPayload(p); !ok || term.Columns != 80 {
		t.Fatal("valid terminal rejected")
	}
	for _, m := range []string{"", "\x00x", "\x35\x00\x00\x00\x02\x00", "\x35\x00"} {
		p = ssh.Marshal(struct {
			Name             string
			Cols, Rows, X, Y uint32
			Modes            string
		}{"xterm", 80, 24, 0, 0, m})
		if _, ok := terminalPayload(p); ok {
			t.Fatal("invalid modes accepted")
		}
	}
	p = ssh.Marshal(struct {
		Name             string
		Cols, Rows, X, Y uint32
		Modes            string
	}{"xterm", 80, 24, 0, 0, "\x2a\x00\x00\x00\x01\x9f\x00\x00\x00\x07\xa0"})
	if term, ok := terminalPayload(p); !ok || term.Modes[42] != 1 {
		t.Fatal("standard/optional tty hints rejected")
	}
	if (process.Terminal{Name: "x", Columns: 32768, Rows: 1}).Validate() == nil {
		t.Fatal("unbounded dimension")
	}
}
func FuzzExecutionPayload(f *testing.F) {
	for _, b := range [][]byte{nil, ssh.Marshal(struct{ S string }{"true"}), {0, 0, 0, 1, 255}, ssh.Marshal(struct {
		Name             string
		Cols, Rows, X, Y uint32
		Modes            string
	}{"xterm", 80, 24, 0, 0, "\x00"})} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65536 {
			return
		}
		_, _ = commandPayload(b)
		_, _ = terminalPayload(b)
		_, _ = dimensions(b)
	})
}
