package controller

import (
	"context"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"runtime"
	"sync"
	"time"
)

type synchronousOutput struct {
	ctx      context.Context
	handle   windows.Handle
	cancelIO *windows.LazyProc
	mu       sync.Mutex
	thread   windows.Handle
	pending  chan struct{}
	closed   bool
}

// ContextOutput gives a CLI-owned file/pipe a cancellable synchronous Windows
// write path. The active writer locks its OS thread and retains an original
// thread handle through WriteFile; cancellation uses CancelSynchronousIo, not
// CancelIoEx (which cannot cancel this synchronous inherited stdout handle).
// Caller joins pumps before close. Arbitrary writers own their cancellation.
func ContextOutput(ctx context.Context, w io.Writer) (io.Writer, func(), error) {
	f, ok := w.(*os.File)
	if !ok {
		return w, func() {}, nil
	}
	s := &synchronousOutput{ctx: ctx, handle: windows.Handle(f.Fd()), cancelIO: windows.NewLazySystemDLL("kernel32.dll").NewProc("CancelSynchronousIo")}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); s.interrupt() })
	return s, func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		if !stop() {
			<-done
		}
		runtime.KeepAlive(f)
	}, nil
}
func (s *synchronousOutput) Interrupt() { s.interrupt() }

func (s *synchronousOutput) interrupt() {
	for {
		s.mu.Lock()
		s.closed = true
		if s.thread == 0 {
			s.mu.Unlock()
			return
		}
		pending := s.pending
		// Retain the handle under the lock so it cannot close/be reused during this
		// call. Recheck until join to cover cancellation before WriteFile is entered.
		s.cancelIO.Call(uintptr(s.thread))
		s.mu.Unlock()
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-pending:
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-timer.C:
		}
	}
}
func (s *synchronousOutput) Write(p []byte) (int, error) { return s.operate(p, false) }
func (s *synchronousOutput) operate(p []byte, read bool) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	thread, e := windows.OpenThread(windows.THREAD_TERMINATE, false, windows.GetCurrentThreadId())
	if e != nil {
		return 0, ErrPrivate
	}
	s.mu.Lock()
	if s.closed || s.ctx.Err() != nil {
		s.mu.Unlock()
		windows.CloseHandle(thread)
		return 0, io.ErrClosedPipe
	}
	s.thread = thread
	s.pending = make(chan struct{})
	done := s.pending
	s.mu.Unlock()
	var n uint32
	if read {
		e = windows.ReadFile(s.handle, p, &n, nil)
	} else {
		e = windows.WriteFile(s.handle, p, &n, nil)
	}
	s.mu.Lock()
	s.thread = 0
	close(done)
	windows.CloseHandle(thread)
	s.mu.Unlock()
	if read && (e == windows.ERROR_BROKEN_PIPE || n == 0 && e == nil) {
		e = io.EOF
	}
	return int(n), e
}

// ContextInput interrupts inherited synchronous stdin even when remote completion
// occurs before local input EOF. Close joins cancellation before returning and
// leaves the original file's ownership with its caller.
func ContextInput(ctx context.Context, f *os.File) (io.ReadCloser, error) {
	s := &synchronousOutput{ctx: ctx, handle: windows.Handle(f.Fd()), cancelIO: windows.NewLazySystemDLL("kernel32.dll").NewProc("CancelSynchronousIo")}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); s.interrupt() })
	return &windowsInput{state: s, close: func() {
		s.interrupt()
		if !stop() {
			<-done
		}
		runtime.KeepAlive(f)
	}}, nil
}

type windowsInput struct {
	state *synchronousOutput
	once  sync.Once
	close func()
}

func (r *windowsInput) Read(p []byte) (int, error) { return r.state.operate(p, true) }
func (r *windowsInput) Close() error               { r.once.Do(r.close); return nil }
