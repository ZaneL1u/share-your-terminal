package sshserver_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/sshserver"
	"golang.org/x/crypto/ssh"
)

type unsigned struct {
	ssh.Signer
	called atomic.Bool
}

func (s *unsigned) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	s.called.Store(true)
	return nil, errors.New("synthetic unsigned")
}

// listIdentity authorizes one helper key for any username and records the
// tracked login, so a test can revoke it or refuse the commit.
type listIdentity struct {
	admission   *lifecycle.Session
	host        ssh.Signer
	login       ssh.PublicKey
	refuseTrack bool
	mu          sync.Mutex
	tracked     [32]byte
	revoke      func()
	released    atomic.Int32
}

func (i *listIdentity) Check() error                    { return i.admission.Check() }
func (i *listIdentity) HostSigner() (ssh.Signer, error) { return i.host, i.Check() }
func (i *listIdentity) AuthorizeLogin(_ string, key ssh.PublicKey) error {
	if i.Check() != nil || !bytes.Equal(key.Marshal(), i.login.Marshal()) {
		return errors.New("denied synthetic login")
	}
	return nil
}
func (i *listIdentity) TrackLogin(fp [32]byte, revoke func()) (func(), error) {
	if i.refuseTrack {
		return nil, errors.New("synthetic revoked before commit")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.tracked, i.revoke = fp, revoke
	return func() { i.released.Add(1) }, nil
}
func (i *listIdentity) revokeTracked() {
	i.mu.Lock()
	revoke := i.revoke
	i.mu.Unlock()
	revoke()
}

func TestP02SignedLifecycleNotification(t *testing.T) {
	for _, kind := range []string{"signed", "any_username", "wrong_key", "unsigned", "stop_at_admission", "track_refused", "revoked"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			grant, _ := consent.Request(ctx, true, nil)
			admission, _ := lifecycle.Admit(ctx, grant)
			defer admission.Stop()
			_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
			_, loginKey, _ := ed25519.GenerateKey(rand.Reader)
			_, wrongKey, _ := ed25519.GenerateKey(rand.Reader)
			host, _ := ssh.NewSignerFromKey(hostKey)
			login, _ := ssh.NewSignerFromKey(loginKey)
			wrong, _ := ssh.NewSignerFromKey(wrongKey)
			id := &listIdentity{admission: admission, host: host, login: login.PublicKey(), refuseTrack: kind == "track_refused"}
			pool := protocol.NewPool(64 << 20)
			server, e := sshserver.New(admission, id, time.Second, pool, 2)
			if e != nil {
				t.Fatal(e)
			}
			listener, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			var admitted, released atomic.Int32
			arrived := make(chan struct{})
			finished := make(chan error, 1)
			go func() {
				c, e := listener.Accept()
				if e != nil {
					finished <- e
					return
				}
				finished <- server.ServeAuthenticated(ctx, c, func(ctx context.Context) (func(), error) {
					if kind == "stop_at_admission" {
						cancel()
						return nil, context.Canceled
					}
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					admitted.Add(1)
					close(arrived)
					return func() { released.Add(1) }, nil
				})
			}()
			signer := ssh.Signer(login)
			probe := &unsigned{Signer: login}
			user := "support"
			switch kind {
			case "wrong_key":
				signer = wrong
			case "unsigned":
				signer = probe
			case "any_username":
				user = "any-name"
			}
			client, e := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()), Timeout: time.Second})
			signed := kind == "signed" || kind == "any_username" || kind == "revoked"
			if signed {
				if e != nil {
					t.Fatal(e)
				}
				select {
				case <-arrived:
				case <-time.After(time.Second):
					t.Fatal("signed connection not admitted")
				}
				if id.tracked != protocol.HelperKeyDigest(login.PublicKey().Marshal()) {
					t.Fatal("tracked fingerprint is not the authenticated key's")
				}
				if kind == "revoked" {
					// Revocation alone must end the live connection promptly.
					id.revokeTracked()
					waited := make(chan struct{})
					go func() { _ = client.Wait(); close(waited) }()
					select {
					case <-waited:
					case <-time.After(time.Second):
						t.Fatal("revoked login still connected")
					}
				}
				client.Close()
			} else if client != nil {
				client.Close()
			}
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("server failed to join")
			}
			want := int32(0)
			if signed {
				want = 1
			}
			// Every committed login is released once, including one whose
			// later lifecycle admission was refused.
			tracked := want
			if kind == "stop_at_admission" {
				tracked = 1
			}
			if admitted.Load() != want || released.Load() != want || id.released.Load() != tracked {
				t.Fatal("incorrect lifecycle", admitted.Load(), released.Load(), id.released.Load())
			}
			if kind == "unsigned" && !probe.called.Load() {
				t.Fatal("unsigned probe not tested")
			}
			if used, n := pool.Usage(); used != 0 || n != 0 {
				t.Fatal("transport reservation leak")
			}
		})
	}
}
