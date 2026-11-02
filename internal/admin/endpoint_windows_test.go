package admin

import (
	"context"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"runtime"
	"testing"
	"time"
	"unsafe"
)

func nativePipeName(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf(`\\.\pipe\syt-admin-%d-%d`, os.Getpid(), time.Now().UnixNano())
}
func TestP07BootstrapPipe(t *testing.T) {
	token := windows.GetCurrentProcessToken()
	t.Logf("P07_NATIVE_ENV os=%s arch=%s go=%s elevated=%t", runtime.GOOS, runtime.GOARCH, runtime.Version(), token.IsElevated())
	t.Run("pending-io-join", TestPipePendingOperationsJoin)
	ctx := context.Background()
	t.Run("claim-once", func(t *testing.T) {
		s, _ := fixture(t)
		a, e := Open(ctx, s)
		if e != nil {
			t.Fatal(e)
		}
		defer a.Close()
		path := nativePipeName(t)
		server, e := StartEndpoint(ctx, path, a)
		if e != nil {
			t.Fatal(e)
		}
		defer server.Close()
		if _, e = StartEndpoint(ctx, path, a); e == nil {
			t.Fatal("first-instance replaced")
		}
		password, e := RequestClaim(ctx, path)
		if e != nil || a.Verify(ctx, password) != nil {
			t.Fatal("native claim", e)
		}
		// A busy pipe is also a closed repeat claim, never a second secret.
		if _, e = RequestClaim(ctx, path); e == nil {
			t.Fatal("repeat")
		}
	})
	t.Run("spoof-acl", func(t *testing.T) {
		path := nativePipeName(t)
		name, _ := windows.UTF16PtrFromString(path)
		sd, e := windows.SecurityDescriptorFromString("D:P(A;;GA;;;WD)")
		if e != nil {
			t.Fatal(e)
		}
		sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		h, e := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_TYPE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 128, 128, 1000, &sa)
		if e != nil {
			t.Fatal(e)
		}
		defer windows.CloseHandle(h)
		if protectedPipe(h) {
			t.Fatal("broad ACL trusted")
		}
		if sameProcessUser(0) {
			t.Fatal("unknown peer trusted")
		}
	})
	t.Run("partial-read", func(t *testing.T) {
		path := nativePipeName(t)
		name, _ := windows.UTF16PtrFromString(path)
		sd, e := pipeSecurity()
		if e != nil {
			t.Fatal(e)
		}
		sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		h, e := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_TYPE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 128, 128, 1000, &sa)
		if e != nil {
			t.Fatal(e)
		}
		defer windows.CloseHandle(h)
		child, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		done := make(chan error, 1)
		password, e := RandomPassword()
		if e != nil {
			t.Fatal(e)
		}
		go func() {
			_, e := pipeOperation(child, h, func(o *windows.Overlapped, _ *uint32) error { return windows.ConnectNamedPipe(h, o) })
			if e == nil {
				var req [1]byte
				e = pipeRead(child, h, req[:])
				if e == nil {
					for _, v := range append([]byte{1}, []byte(password)...) {
						if e = pipeWrite(child, h, []byte{v}); e != nil {
							break
						}
					}
				}
				if e == nil {
					var ack [1]byte
					e = pipeRead(child, h, ack[:])
				}
			}
			done <- e
		}()
		got, e := RequestClaim(child, path)
		nativeErr := <-done
		if e != nil || got != password || nativeErr != nil {
			t.Fatal("partial response", e, nativeErr)
		}
	})
	t.Run("cancel-cleanup", func(t *testing.T) {
		s, _ := fixture(t)
		a, e := Open(ctx, s)
		if e != nil {
			t.Fatal(e)
		}
		defer a.Close()
		path := nativePipeName(t)
		server, e := StartEndpoint(ctx, path, a)
		if e != nil {
			t.Fatal(e)
		}
		done := make(chan struct{})
		go func() { server.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("overlapped cancellation not joined")
		}
		server.Close()
		replacement, e := StartEndpoint(ctx, path, a)
		if e != nil {
			t.Fatal("handle residue", e)
		}
		replacement.Close()
	})
}

func TestPipePendingOperationsJoin(t *testing.T) {
	for _, operation := range []string{"connect", "read", "write"} {
		t.Run(operation, func(t *testing.T) {
			path := nativePipeName(t)
			name, _ := windows.UTF16PtrFromString(path)
			sd, e := pipeSecurity()
			if e != nil {
				t.Fatal(e)
			}
			sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
			h, e := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_TYPE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 128, 128, 1000, &sa)
			if e != nil {
				t.Fatal(e)
			}
			defer windows.CloseHandle(h)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			entered := make(chan struct{})
			done := make(chan error, 1)
			pending := func(call func(*windows.Overlapped, *uint32) error) {
				go func() {
					_, e := pipeOperation(ctx, h, func(o *windows.Overlapped, n *uint32) error {
						e := call(o, n)
						if e != windows.ERROR_IO_PENDING {
							done <- fmt.Errorf("operation never pending: %v", e)
							return e
						}
						close(entered)
						return e
					})
					done <- e
				}()
			}
			if operation == "connect" {
				pending(func(o *windows.Overlapped, _ *uint32) error { return windows.ConnectNamedPipe(h, o) })
			} else {
				ready := make(chan error, 1)
				go func() {
					_, e := pipeOperation(ctx, h, func(o *windows.Overlapped, _ *uint32) error { return windows.ConnectNamedPipe(h, o) })
					ready <- e
				}()
				client, e := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
				if e != nil {
					cancel()
					<-ready
					t.Fatal(e)
				}
				defer windows.CloseHandle(client)
				if e = <-ready; e != nil {
					t.Fatal(e)
				}
				if operation == "read" {
					b := make([]byte, 1)
					pending(func(o *windows.Overlapped, n *uint32) error { return windows.ReadFile(h, b, n, o) })
				} else {
					b := make([]byte, 1<<20)
					pending(func(o *windows.Overlapped, n *uint32) error { return windows.WriteFile(h, b, n, o) })
				}
			}
			select {
			case <-entered:
			case e := <-done:
				t.Fatal(e)
			case <-time.After(3 * time.Second):
				t.Fatal("operation start did not complete")
			}
			cancel()
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("pending operation succeeded after cancel")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("overlapped completion not joined")
			}
		})
	}
}
