//go:build darwin || linux

package admin

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

// StartEndpoint binds an exclusive socket in an already protected directory.
// The directory and socket modes are OS authorization, not an HTTP token.
func StartEndpoint(ctx context.Context, path string, a *Account) (*Endpoint, error) {
	if a == nil || ctx.Err() != nil {
		return nil, ErrAccount
	}
	if controller.CheckDirectory(filepath.Dir(path)) != nil {
		return nil, ErrAccount
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return nil, ErrAccount
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return nil, ErrAccount
	}
	l.SetUnlinkOnClose(false)
	if os.Chmod(path, 0600) != nil {
		l.Close()
		os.Remove(path)
		return nil, ErrAccount
	}
	created, e := os.Lstat(path)
	if e != nil {
		l.Close()
		return nil, ErrAccount
	}
	child, cancel := context.WithCancel(ctx)
	i := &Endpoint{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(i.done)
		defer l.Close()
		defer func() {
			current, e := os.Lstat(path)
			if e == nil && os.SameFile(created, current) {
				_ = os.Remove(path)
			}
		}()
		stop := closeOnCancel(child, func() { _ = l.Close() })
		defer stop()
		for {
			conn, e := l.AcceptUnix()
			if e != nil {
				return
			}
			func() {
				defer conn.Close()
				interrupt := closeOnCancel(child, func() { _ = conn.Close() })
				defer interrupt()
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				if !trustedPeer(conn) {
					return
				}
				requestCtx, cancelRequest := context.WithTimeout(child, 15*time.Second)
				defer cancelRequest()
				var request [1]byte
				if _, e := io.ReadFull(conn, request[:]); e != nil || request[0] != 1 {
					return
				}
				token, e := a.Claim(requestCtx)
				if e != nil {
					return
				}
				response := append([]byte{1}, []byte(token)...)
				_, _ = conn.Write(response)
			}()
		}
	}()
	return i, nil
}

// RequestClaim authenticates the local peer and retrieves one fresh token.
func RequestClaim(ctx context.Context, path string) (token string, err error) {
	if controller.CheckDirectory(filepath.Dir(path)) != nil {
		return token, ErrAccount
	}
	info, e := os.Lstat(path)
	if e != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return token, ErrAccount
	}
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil || st.Uid != uint32(os.Geteuid()) {
		return token, ErrAccount
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	c, e := d.DialContext(ctx, "unix", path)
	if e != nil {
		return token, ErrAccount
	}
	defer c.Close()
	conn, ok := c.(*net.UnixConn)
	if !ok || !trustedPeer(conn) {
		return token, ErrAccount
	}
	stop := closeOnCancel(ctx, func() { _ = c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, e = c.Write([]byte{1}); e != nil {
		return token, ErrAccount
	}
	var response [44]byte
	if _, e = io.ReadFull(c, response[:]); e != nil || response[0] != 1 {
		return token, ErrAccount
	}
	token, err = claimPassword(response[1:])
	if err != nil {
		return "", err
	}
	return token, nil
}
