package integration

import (
	"bytes"
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"golang.org/x/crypto/ssh"
	"io"
	"runtime"
	"strings"
	"testing"
)

func TestP03ActivityProducer(t *testing.T) {
	for _, pty := range []bool{false, true} {
		t.Run(map[bool]string{false: "exec", true: "pty"}[pty], func(t *testing.T) {
			sink := activity.NewQueue(256)
			conn, inner := executionConnection(t, sink)
			cmd := "printf 'marker';exit 19"
			if runtime.GOOS == "windows" {
				cmd = "[Console]::Write('marker');exit 19"
			}
			if !pty {
				var out, err bytes.Buffer
				r := p03Exec(context.Background(), conn, cmd, strings.NewReader(""), &out, &err)
				if !r.HasExit || r.Exit != 19 || out.String() != "marker" {
					t.Fatal("real exec", r)
				}
			} else {
				s, e := inner.NewSession()
				if e != nil {
					t.Fatal(e)
				}
				defer s.Close()
				var out bytes.Buffer
				s.Stdout = &out
				s.Stderr = io.Discard
				if e = s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); e != nil {
					t.Fatal(e)
				}
				e = s.Run(cmd)
				exit, ok := e.(*ssh.ExitError)
				if !ok || exit.ExitStatus() != 19 || !bytes.Contains(out.Bytes(), []byte("marker")) {
					t.Fatal("real pty", e, out.Len())
				}
			}
			id := ""
			start, chunk, exit := false, false, false
			for {
				select {
				case e := <-sink.Events():
					if id == "" {
						id = e.ExecutionID
					}
					if id != e.ExecutionID || e.PTY != pty || len(e.Data) > activity.MaxChunk {
						t.Fatal("event association/bound")
					}
					switch e.Kind {
					case activity.Started:
						start = true
					case activity.Chunk:
						if strings.Contains(e.Data, "marker") {
							chunk = true
						}
					case activity.Exited:
						exit = e.HasExit && e.Exit == 19
					}
				default:
					if !start || !chunk || !exit {
						t.Fatal("real producer incomplete", start, chunk, exit)
					}
					return
				}
			}
		})
	}
	t.Run("full-slow-observer", func(t *testing.T) {
		sink := activity.NewQueue(1)
		sink.TryPublish(activity.Event{})
		conn, inner := executionConnection(t, sink)
		r := p03Exec(context.Background(), conn, exactCommand(19), strings.NewReader(""), io.Discard, io.Discard)
		if r.Exit != 19 || !r.HasExit {
			t.Fatal("full observer blocked exec")
		}
		s, e := inner.NewSession()
		if e != nil {
			t.Fatal(e)
		}
		defer s.Close()
		if e = s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); e != nil {
			t.Fatal(e)
		}
		s.Stdout = io.Discard
		s.Stderr = io.Discard
		e = s.Run(exactCommand(19))
		if x, ok := e.(*ssh.ExitError); !ok || x.ExitStatus() != 19 {
			t.Fatal("full observer blocked pty", e)
		}
	})
}
