package sshserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/activity"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"golang.org/x/crypto/ssh"
	"net"
	"runtime"
	"testing"
	"time"
)

type replyFaultIdentity struct {
	admission *lifecycle.Session
	host      ssh.Signer
	login     ssh.PublicKey
}

func (i replyFaultIdentity) Check() error                    { return i.admission.Check() }
func (i replyFaultIdentity) HostSigner() (ssh.Signer, error) { return i.host, i.Check() }
func (i replyFaultIdentity) AuthorizeLogin(user string, key ssh.PublicKey) error {
	if i.Check() != nil || user != "support" || !bytes.Equal(key.Marshal(), i.login.Marshal()) {
		return errors.New("denied synthetic login")
	}
	return nil
}

func (i replyFaultIdentity) TrackLogin([32]byte, func()) (func(), error) {
	return func() {}, i.Check()
}

type replyFaultSink struct {
	queue        *activity.Queue
	closeChannel func() error
}

func (s *replyFaultSink) TryPublish(e activity.Event) bool {
	ok := s.queue.TryPublish(e)
	if e.Kind == activity.Started {
		_ = s.closeChannel()
	}
	return ok
}

// Real signature-verified SSH and real OS processes exercise the exact handler.
// Closing its real accepted channel after Started makes Request.Reply return
// io.EOF deterministically; no process, SSH Request or native wait is faked.
func TestP03ReplyFailureAbortsOriginalProcess(t *testing.T) {
	for _, pty := range []bool{false, true} {
		t.Run(map[bool]string{false: "exec", true: "pty"}[pty], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			grant, e := consent.Request(ctx, true, nil)
			if e != nil {
				t.Fatal(e)
			}
			a, e := lifecycle.Admit(ctx, grant)
			if e != nil {
				t.Fatal(e)
			}
			defer a.Stop()
			_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
			_, loginKey, _ := ed25519.GenerateKey(rand.Reader)
			host, _ := ssh.NewSignerFromKey(hostKey)
			login, _ := ssh.NewSignerFromKey(loginKey)
			identity := replyFaultIdentity{a, host, login.PublicKey()}
			sink := &replyFaultSink{queue: activity.NewQueue(16)}
			o := process.Options{Admission: a, Sink: sink}
			if runtime.GOOS != "windows" {
				o.Shell = "/bin/sh"
			}
			runner, e := process.New(o)
			if e != nil {
				t.Fatal(e)
			}
			server, e := NewExecution(a, identity, time.Second, protocol.NewPool(128<<20), 2, nil, ExecutionOptions{Runner: runner, AllowExec: true, AllowShell: true, MaxChannels: 2})
			if e != nil {
				t.Fatal(e)
			}
			listener, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				raw, e := listener.Accept()
				if e != nil {
					done <- e
					return
				}
				conn, channels, requests, e := ssh.NewServerConn(raw, server.config)
				if e != nil {
					raw.Close()
					done <- e
					return
				}
				rejectDone := make(chan struct{})
				go func() { ssh.DiscardRequests(requests); close(rejectDone) }()
				incoming, ok := <-channels
				if !ok {
					conn.Close()
					<-rejectDone
					done <- net.ErrClosed
					return
				}
				ch, rs, e := incoming.Accept()
				if e != nil {
					conn.Close()
					<-rejectDone
					done <- e
					return
				}
				sink.closeChannel = ch.Close
				server.serveChannel(ctx, ch, rs, "synthetic-connection", "synthetic-channel")
				conn.Close()
				<-rejectDone
				done <- nil
			}()
			client, e := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{User: "support", Auth: []ssh.AuthMethod{ssh.PublicKeys(login)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()), Timeout: time.Second})
			if e != nil {
				t.Fatal(e)
			}
			defer client.Close()
			channel, e := client.NewSession()
			if e != nil {
				t.Fatal(e)
			}
			defer channel.Close()
			if pty {
				if e = channel.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); e != nil {
					t.Fatal(e)
				}
			}
			command := "sleep 600"
			if runtime.GOOS == "windows" {
				command = "Start-Sleep -Seconds 600"
			}
			if channel.Start(command) == nil {
				t.Fatal("failed reply accepted command")
			}
			timer := time.NewTimer(3 * time.Second)
			defer timer.Stop()
			cancelled := false
			exited := false
			for !exited {
				select {
				case e := <-sink.queue.Events():
					switch e.Kind {
					case activity.Cancelled:
						cancelled = true
					case activity.Exited:
						exited = true
					}
				case <-timer.C:
					t.Fatal("process created before reply failure never joined")
				}
			}
			if !cancelled {
				t.Fatal("failed reply fabricated completion")
			}
			select {
			case e := <-done:
				if e != nil {
					t.Fatal(e)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("server abort did not join process/cleanup")
			}
		})
	}
}
