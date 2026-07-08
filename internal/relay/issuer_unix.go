//go:build !windows

package relay

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

// StartIssuer binds an exclusive socket in an already protected directory.
// The directory and socket modes are OS authorization, not an HTTP token.
func StartIssuer(ctx context.Context, path string, a *Authority) (*Issuer, error) {
	if controller.CheckDirectory(filepath.Dir(path)) != nil {
		return nil, ErrAuthorization
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return nil, ErrAuthorization
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return nil, ErrAuthorization
	}
	l.SetUnlinkOnClose(false)
	if os.Chmod(path, 0600) != nil {
		l.Close()
		os.Remove(path)
		return nil, ErrAuthorization
	}
	created, e := os.Lstat(path)
	if e != nil {
		l.Close()
		return nil, ErrAuthorization
	}
	child, cancel := context.WithCancel(ctx)
	i := &Issuer{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(i.done)
		defer l.Close()
		defer func() {
			current, e := os.Lstat(path)
			if e == nil && os.SameFile(created, current) {
				_ = os.Remove(path)
			}
		}()
		stop := context.AfterFunc(child, func() { l.Close() })
		defer stop()
		for {
			conn, e := l.AcceptUnix()
			if e != nil {
				return
			}
			func() {
				defer conn.Close()
				interrupt := context.AfterFunc(child, func() { conn.Close() })
				defer interrupt()
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				if !trustedPeer(conn) {
					return
				}
				var request [1]byte
				if _, e := io.ReadFull(conn, request[:]); e != nil || request[0] != 1 {
					return
				}
				token, e := a.Issue()
				if e != nil {
					return
				}
				response := append([]byte{1}, token[:]...)
				_, _ = conn.Write(response)
			}()
		}
	}()
	return i, nil
}

// RequestInvitation authenticates the local peer and retrieves one fresh token.
func RequestInvitation(ctx context.Context, path string) (token [32]byte, err error) {
	if controller.CheckDirectory(filepath.Dir(path)) != nil {
		return token, ErrAuthorization
	}
	info, e := os.Lstat(path)
	if e != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return token, ErrAuthorization
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	c, e := d.DialContext(ctx, "unix", path)
	if e != nil {
		return token, ErrAuthorization
	}
	defer c.Close()
	conn, ok := c.(*net.UnixConn)
	if !ok || !trustedPeer(conn) {
		return token, ErrAuthorization
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, e = c.Write([]byte{1}); e != nil {
		return token, ErrAuthorization
	}
	var response [33]byte
	if _, e = io.ReadFull(c, response[:]); e != nil || response[0] != 1 {
		return token, ErrAuthorization
	}
	copy(token[:], response[1:])
	return token, nil
}
