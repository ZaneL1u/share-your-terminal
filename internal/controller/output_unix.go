//go:build !windows

package controller

import (
	"context"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"sync"
)

type unixOutput struct{ *os.File }

func (w *unixOutput) Interrupt() { _ = w.File.Close() }

// ContextOutput gives a CLI-owned file/pipe a cancellable, bounded OS write path.
// The caller must join its stream pumps before calling close. Arbitrary writers
// retain their own cancellation contract. The original descriptor remains owned
// by the caller; no remote bytes are buffered or copied to another destination.
func ContextOutput(ctx context.Context, w io.Writer) (io.Writer, func(), error) {
	original, ok := w.(*os.File)
	if !ok {
		return w, func() {}, nil
	}
	baseFD := int(original.Fd())
	flags, e := unix.FcntlInt(uintptr(baseFD), unix.F_GETFL, 0)
	if e != nil {
		return nil, nil, ErrPrivate
	}
	fd, e := unix.FcntlInt(uintptr(baseFD), unix.F_DUPFD_CLOEXEC, 0)
	if e != nil {
		return nil, nil, ErrPrivate
	}
	if unix.SetNonblock(fd, true) != nil {
		unix.Close(fd)
		return nil, nil, ErrPrivate
	}
	f := os.NewFile(uintptr(fd), "syt-output")
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); f.Close() })
	return &unixOutput{f}, func() {
		if !stop() {
			<-done
		}
		f.Close()
		_ = unix.SetNonblock(baseFD, flags&unix.O_NONBLOCK != 0)
	}, nil
}

// ContextInput makes an owned OS file/pipe read interruptible on cancellation or
// remote completion. The original file remains the caller's cleanup responsibility.
func ContextInput(ctx context.Context, original *os.File) (io.ReadCloser, error) {
	baseFD := int(original.Fd())
	flags, e := unix.FcntlInt(uintptr(baseFD), unix.F_GETFL, 0)
	if e != nil {
		return nil, ErrPrivate
	}
	fd, e := unix.FcntlInt(uintptr(baseFD), unix.F_DUPFD_CLOEXEC, 0)
	if e != nil {
		return nil, ErrPrivate
	}
	if unix.SetNonblock(fd, true) != nil {
		unix.Close(fd)
		return nil, ErrPrivate
	}
	f := os.NewFile(uintptr(fd), "syt-input")
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); f.Close() })
	return &unixInput{File: f, close: func() {
		f.Close()
		if !stop() {
			<-done
		}
		_ = unix.SetNonblock(baseFD, flags&unix.O_NONBLOCK != 0)
	}}, nil
}

type unixInput struct {
	*os.File
	once  sync.Once
	close func()
}

func (r *unixInput) Close() error { r.once.Do(r.close); return nil }
