package sshserver_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/sshserver"
	"golang.org/x/crypto/ssh"
)

// certIdentity presents a fixed host signer, which may be a certificate signer.
type certIdentity struct {
	admission *lifecycle.Session
	host      ssh.Signer
	login     ssh.PublicKey
}

func (i certIdentity) Check() error                    { return i.admission.Check() }
func (i certIdentity) HostSigner() (ssh.Signer, error) { return i.host, i.Check() }
func (i certIdentity) AuthorizeLogin(user string, key ssh.PublicKey) error {
	if i.Check() != nil || !bytes.Equal(key.Marshal(), i.login.Marshal()) {
		return errors.New("denied synthetic login")
	}
	return nil
}

func (i certIdentity) TrackLogin([32]byte, func()) (func(), error) { return func() {}, i.Check() }

func hostCertSigner(t *testing.T, host ssh.Signer, ca ed25519.PrivateKey, principal string) ssh.Signer {
	t.Helper()
	authority, _ := ssh.NewSignerFromKey(ca)
	c := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, KeyId: "syt-target", ValidPrincipals: []string{principal}, ValidBefore: ssh.CertTimeInfinity}
	if e := c.SignCert(rand.Reader, authority); e != nil {
		t.Fatal(e)
	}
	s, e := ssh.NewCertSigner(c, host)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

// The inner server presents the host certificate it is given, and a helper
// trusting only the host CA (HostKeyFallback nil) accepts exactly a
// certificate for the session ID it asked for.
func TestP09InnerServerPresentsHostCertificate(t *testing.T) {
	const sessionID = "syt-k7m2p9x4qa"
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	_, loginKey, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hostKey)
	login, _ := ssh.NewSignerFromKey(loginKey)
	caPublic, _ := ssh.NewPublicKey(ca.Public())
	for _, c := range []struct {
		name   string
		signer ssh.Signer
		ok     bool
	}{
		{"correct certificate", hostCertSigner(t, host, ca, sessionID), true},
		{"wrong principal", hostCertSigner(t, host, ca, "syt-k7m2p9x4qb"), false},
		{"wrong CA", hostCertSigner(t, host, rogue, sessionID), false},
		{"plain host key", host, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			grant, _ := consent.Request(ctx, true, nil)
			admission, _ := lifecycle.Admit(ctx, grant)
			defer admission.Stop()
			server, e := sshserver.New(admission, certIdentity{admission: admission, host: c.signer, login: login.PublicKey()}, time.Second, protocol.NewPool(64<<20), 2)
			if e != nil {
				t.Fatal(e)
			}
			listener, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				conn, e := listener.Accept()
				if e != nil {
					return
				}
				_ = server.Serve(ctx, conn)
			}()
			var presented ssh.PublicKey
			checker := &ssh.CertChecker{IsHostAuthority: func(auth ssh.PublicKey, _ string) bool {
				return bytes.Equal(auth.Marshal(), caPublic.Marshal())
			}}
			conn, e := net.Dial("tcp", listener.Addr().String())
			if e != nil {
				t.Fatal(e)
			}
			client, _, _, e := ssh.NewClientConn(conn, net.JoinHostPort(sessionID, "22"), &ssh.ClientConfig{User: "helper", Auth: []ssh.AuthMethod{ssh.PublicKeys(login)}, Timeout: time.Second, HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
				presented = key
				return checker.CheckHostKey(hostname, remote, key)
			}})
			if c.ok {
				if e != nil {
					t.Fatal("certified host refused: ", e)
				}
				client.Close()
				if _, isCert := presented.(*ssh.Certificate); !isCert {
					t.Fatal("server did not present its certificate")
				}
			} else {
				if e == nil {
					client.Close()
					t.Fatal("wrong host identity accepted")
				}
				conn.Close()
			}
			cancel()
			select {
			case <-finished:
			case <-time.After(2 * time.Second):
				t.Fatal("server did not finish")
			}
		})
	}
}
