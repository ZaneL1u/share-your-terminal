package relay

import (
	"context"
	"golang.org/x/sys/windows"
	"strings"
	"unsafe"
)

func pipeName(path string) bool {
	for _, prefix := range []string{`\\.\pipe\share-your-terminal-`, `\\.\pipe\syt-`} {
		if tail, ok := strings.CutPrefix(path, prefix); ok {
			return len(tail) > 0 && len(path) <= 200 && !strings.ContainsAny(tail, `\/:`)
		}
	}
	return false
}
func pipeSecurity() (*windows.SECURITY_DESCRIPTOR, error) {
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return nil, e
	}
	return windows.SecurityDescriptorFromString("O:" + u.User.Sid.String() + "D:P(A;;GA;;;" + u.User.Sid.String() + ")")
}
func sameProcessUser(pid uint32) bool {
	p, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if e != nil {
		return false
	}
	defer windows.CloseHandle(p)
	var token windows.Token
	if windows.OpenProcessToken(p, windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	other, e := token.GetTokenUser()
	if e != nil {
		return false
	}
	self, e := windows.GetCurrentProcessToken().GetTokenUser()
	return e == nil && self.User.Sid.Equals(other.User.Sid)
}
func pipeOperation(ctx context.Context, h windows.Handle, fn func(*windows.Overlapped, *uint32) error) (uint32, error) {
	event, e := windows.CreateEvent(nil, 1, 0, nil)
	if e != nil {
		return 0, e
	}
	defer windows.CloseHandle(event)
	o := windows.Overlapped{HEvent: event}
	var n uint32
	e = fn(&o, &n)
	if e == nil || e == windows.ERROR_PIPE_CONNECTED {
		return n, nil
	}
	if e != windows.ERROR_IO_PENDING {
		return 0, e
	}
	for {
		if ctx.Err() != nil {
			_ = windows.CancelIoEx(h, &o)
			_ = windows.GetOverlappedResult(h, &o, &n, true)
			return 0, ctx.Err()
		}
		status, e := windows.WaitForSingleObject(event, 50)
		if e != nil {
			return 0, e
		}
		if status == windows.WAIT_OBJECT_0 {
			e = windows.GetOverlappedResult(h, &o, &n, false)
			return n, e
		}
	}
}
func pipeRead(ctx context.Context, h windows.Handle, b []byte) error {
	n, e := pipeOperation(ctx, h, func(o *windows.Overlapped, n *uint32) error { return windows.ReadFile(h, b, n, o) })
	if e != nil || int(n) != len(b) {
		return ErrAuthorization
	}
	return nil
}
func pipeWrite(ctx context.Context, h windows.Handle, b []byte) error {
	n, e := pipeOperation(ctx, h, func(o *windows.Overlapped, n *uint32) error { return windows.WriteFile(h, b, n, o) })
	if e != nil || int(n) != len(b) {
		return ErrAuthorization
	}
	return nil
}

// StartIssuer creates a current-user-only, local-only named pipe. First-instance
// exclusivity prevents replacing a running endpoint; both ends verify peer SID.
func StartIssuer(ctx context.Context, path string, a *Authority) (*Issuer, error) {
	if !pipeName(path) {
		return nil, ErrAuthorization
	}
	name, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return nil, ErrAuthorization
	}
	sd, e := pipeSecurity()
	if e != nil {
		return nil, ErrAuthorization
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, e := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 128, 128, 15000, &sa)
	if e != nil {
		return nil, ErrAuthorization
	}
	child, cancel := context.WithCancel(ctx)
	i := &Issuer{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(i.done)
		defer windows.CloseHandle(h)
		for {
			_, e := pipeOperation(child, h, func(o *windows.Overlapped, _ *uint32) error { return windows.ConnectNamedPipe(h, o) })
			if e != nil {
				return
			}
			func() {
				defer windows.DisconnectNamedPipe(h)
				requestCtx, stop := context.WithTimeout(child, 15_000_000_000)
				defer stop()
				var pid uint32
				if windows.GetNamedPipeClientProcessId(h, &pid) != nil || !sameProcessUser(pid) {
					return
				}
				var request [1]byte
				if pipeRead(requestCtx, h, request[:]) != nil || request[0] != 1 {
					return
				}
				token, e := a.Issue()
				if e != nil {
					return
				}
				if pipeWrite(requestCtx, h, append([]byte{1}, token[:]...)) != nil {
					return
				}
				var ack [1]byte
				_ = pipeRead(requestCtx, h, ack[:])
			}()
			if child.Err() != nil {
				return
			}
		}
	}()
	return i, nil
}

// RequestInvitation verifies the server process user before sending a request.
func RequestInvitation(ctx context.Context, path string) (token [32]byte, err error) {
	if !pipeName(path) {
		return token, ErrAuthorization
	}
	name, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return token, ErrAuthorization
	}
	h, e := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if e != nil {
		return token, ErrAuthorization
	}
	defer windows.CloseHandle(h)
	var pid uint32
	if windows.GetNamedPipeServerProcessId(h, &pid) != nil || !sameProcessUser(pid) {
		return token, ErrAuthorization
	}
	child, stop := context.WithTimeout(ctx, 15_000_000_000)
	defer stop()
	if pipeWrite(child, h, []byte{1}) != nil {
		return token, ErrAuthorization
	}
	var response [33]byte
	if pipeRead(child, h, response[:]) != nil || response[0] != 1 {
		return token, ErrAuthorization
	}
	copy(token[:], response[1:])
	_ = pipeWrite(child, h, []byte{1})
	return token, nil
}
