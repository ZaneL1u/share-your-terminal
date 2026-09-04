package sshserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"golang.org/x/crypto/ssh"
)

// heldEOFChannel delays only the final input-pump join after a real SSH channel
// has closed. Output, requests, authentication and the child process stay real.
type heldEOFChannel struct {
	ssh.Channel
	entered, release chan struct{}
	once             sync.Once
}

func (c *heldEOFChannel) Read(p []byte) (int, error) {
	n, e := c.Channel.Read(p)
	if e != nil {
		c.once.Do(func() { close(c.entered) })
		<-c.release
	}
	return n, e
}
func TestNormalCompletionPreservesConnection(t *testing.T) {
	grant, e := consent.Request(context.Background(), true, nil)
	if e != nil {
		t.Fatal(e)
	}
	admission, e := lifecycle.Admit(context.Background(), grant)
	if e != nil {
		t.Fatal(e)
	}
	defer admission.Stop()
	options := process.Options{Admission: admission}
	if runtime.GOOS != "windows" {
		options.Shell = "/bin/sh"
	}
	runner, e := process.New(options)
	if e != nil {
		t.Fatal(e)
	}
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(key)
	if e != nil {
		t.Fatal(e)
	}
	_, loginKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	login, e := ssh.NewSignerFromKey(loginKey)
	if e != nil {
		t.Fatal(e)
	}
	config := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != "synthetic" || !bytes.Equal(key.Marshal(), login.PublicKey().Marshal()) || admission.Check() != nil {
			return nil, errors.New("synthetic login denied")
		}
		return &ssh.Permissions{}, nil
	}}
	config.AddHostKey(signer)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	aborted := make(chan struct{})
	var abortOnce sync.Once
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		raw, e := listener.Accept()
		if e != nil {
			return
		}
		defer raw.Close()
		conn, channels, requests, e := ssh.NewServerConn(raw, config)
		if e != nil {
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(requests)
		server := &Server{admission: admission, execution: &ExecutionOptions{Runner: runner, AllowExec: true}}
		var workers sync.WaitGroup
		defer workers.Wait()
		index := 0
		for next := range channels {
			ch, rs, e := next.Accept()
			if e != nil {
				return
			}
			index++
			var selected ssh.Channel = ch
			if index == 1 {
				selected = &heldEOFChannel{Channel: ch, entered: entered, release: release}
			}
			workers.Go(func() {
				server.serveChannelOwned(context.Background(), selected, rs, "regression", "1", func() { abortOnce.Do(func() { close(aborted) }); raw.Close() })
			})
		}
	}()
	client, e := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{User: "synthetic", Auth: []ssh.AuthMethod{ssh.PublicKeys(login)}, HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: time.Second})
	if e != nil {
		t.Fatal(e)
	}
	defer func() { unblock(); client.Close(); <-serverDone }()
	run := func() {
		t.Helper()
		session, e := client.NewSession()
		if e != nil {
			t.Fatal("connection lost after known exit", e)
		}
		defer session.Close()
		var out, stderr bytes.Buffer
		session.Stdout = &out
		session.Stderr = &stderr
		command := "printf '\\000\\377o';printf '\\000\\376e' >&2;exit 19"
		if runtime.GOOS == "windows" {
			command = "$o=[Console]::OpenStandardOutput();$o.Write([byte[]](0,255,111),0,3);$e=[Console]::OpenStandardError();$e.Write([byte[]](0,254,101),0,3);exit 19"
		}
		err := session.Run(command)
		exit, ok := err.(*ssh.ExitError)
		if !ok || exit.ExitStatus() != 19 || !bytes.Equal(out.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(stderr.Bytes(), []byte{0, 254, 'e'}) {
			t.Fatalf("exact completion failed: %T %d %d", err, out.Len(), stderr.Len())
		}
	}
	run()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("normal close did not reach held input join")
	}
	// The completed first channel remains in its owned join while another real
	// child and then a fresh channel execute over the same authenticated transport.
	run()
	run()
	select {
	case <-aborted:
		t.Fatal("normal completion aborted sibling transport")
	default:
	}

}

// blockedResultChannel holds the actual result write at a controlled boundary.
// Closing the raw transport releases the write, just as a congested sibling
// would; it does not change the process result or synthesize an SSH response.
type blockedResultChannel struct {
	ssh.Channel
	ready, closed chan struct{}
	once          sync.Once
}

func (c *blockedResultChannel) SendRequest(name string, want bool, payload []byte) (bool, error) {
	if name == "exit-status" {
		c.once.Do(func() { close(c.ready) })
		<-c.closed
	}
	return c.Channel.SendRequest(name, want, payload)
}
func TestStopWhileKnownResultCallbackBlocked(t *testing.T) {
	grant, e := consent.Request(context.Background(), true, nil)
	if e != nil {
		t.Fatal(e)
	}
	admission, e := lifecycle.Admit(context.Background(), grant)
	if e != nil {
		t.Fatal(e)
	}
	defer admission.Stop()
	opts := process.Options{Admission: admission}
	if runtime.GOOS != "windows" {
		opts.Shell = "/bin/sh"
	}
	runner, e := process.New(opts)
	if e != nil {
		t.Fatal(e)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(key)
	_, key, _ = ed25519.GenerateKey(rand.Reader)
	login, _ := ssh.NewSignerFromKey(key)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(k.Marshal(), login.PublicKey().Marshal()) {
			return nil, errors.New("denied")
		}
		return &ssh.Permissions{}, nil
	}}
	cfg.AddHostKey(host)
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	ready, closed, joined := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var closeOnce sync.Once
	if e = admission.Go(func(ctx context.Context) {
		defer close(joined)
		raw, e := l.Accept()
		if e != nil {
			return
		}
		defer raw.Close()
		// Production ServeAuthenticated owns this same admission-to-raw close path.
		stop := context.AfterFunc(ctx, func() { raw.Close(); closeOnce.Do(func() { close(closed) }) })
		defer stop()
		conn, channels, requests, e := ssh.NewServerConn(raw, cfg)
		if e != nil {
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(requests)
		next := <-channels
		if next == nil {
			return
		}
		channel, requests, e := next.Accept()
		if e != nil {
			return
		}
		s := &Server{admission: admission, execution: &ExecutionOptions{Runner: runner, AllowExec: true}}
		s.serveChannelOwned(ctx, &blockedResultChannel{Channel: channel, ready: ready, closed: closed}, requests, "regression", "1", func() { raw.Close(); closeOnce.Do(func() { close(closed) }) })
	}); e != nil {
		t.Fatal(e)
	}
	client, e := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{User: "synthetic", Auth: []ssh.AuthMethod{ssh.PublicKeys(login)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()), Timeout: time.Second})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	channel, e := client.NewSession()
	if e != nil {
		t.Fatal(e)
	}
	defer channel.Close()
	command := "exit 19"
	if e = channel.Start(command); e != nil {
		t.Fatal(e)
	}
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("real process never reached known result callback")
	}
	stopped := make(chan struct{})
	go func() { admission.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop blocked in known result callback")
	}
	select {
	case <-joined:
	default:
		t.Fatal("Stop failed to join channel/handle")
	}
	if admission.Check() == nil {
		t.Fatal("Stop retained grant")
	}
}
