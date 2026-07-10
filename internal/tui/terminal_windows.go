package tui

import (
	"context"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"runtime"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

type platformMode struct {
	output      uint32
	pending     [32]byte
	n           int
	surrogate   uint16
	repeat      uint16
	repeated    [32]byte
	repeatedLen int
}

func openTerminalFile(path string) (*os.File, error) { return os.OpenFile(path, os.O_RDWR, 0) }
func openHandles() (*os.File, *os.File, error) {
	in, e := openTerminalFile("CONIN$")
	if e != nil {
		return nil, nil, e
	}
	// Read access is necessary for Go's Unicode console writer detection.
	out, e := openTerminalFile("CONOUT$")
	if e != nil {
		in.Close()
		return nil, nil, e
	}
	return in, out, nil
}
func setupPlatform(in, out *os.File) (platformMode, error) {
	var mode platformMode
	err := windows.GetConsoleMode(windows.Handle(out.Fd()), &mode.output)
	if err != nil {
		return mode, err
	}
	if err = windows.SetConsoleMode(windows.Handle(out.Fd()), mode.output|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
		return mode, err
	}
	var input uint32
	err = windows.GetConsoleMode(windows.Handle(in.Fd()), &input)
	if err == nil {
		err = windows.SetConsoleMode(windows.Handle(in.Fd()), (input|windows.ENABLE_WINDOW_INPUT|windows.ENABLE_MOUSE_INPUT|windows.ENABLE_EXTENDED_FLAGS)&^windows.ENABLE_QUICK_EDIT_MODE)
	}
	if err != nil {
		windows.SetConsoleMode(windows.Handle(out.Fd()), mode.output)
	}
	return mode, err
}
func restorePlatform(out *os.File, m platformMode) error {
	return windows.SetConsoleMode(windows.Handle(out.Fd()), m.output)
}
func readHandle(ctx context.Context, f *os.File, p []byte, m *platformMode) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if m.n == 0 && m.repeat > 0 {
		m.n = copy(m.pending[:], m.repeated[:m.repeatedLen])
		m.repeat--
	}
	if m.n > 0 {
		n := copy(p, m.pending[:m.n])
		copy(m.pending[:], m.pending[n:m.n])
		m.n -= n
		return n, nil
	}
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("ReadConsoleInputW")
	type record struct {
		kind, pad uint16
		data      [16]byte
	}
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		h := windows.Handle(f.Fd())
		status, err := windows.WaitForSingleObject(h, 50)
		if err != nil {
			return 0, err
		}
		if status == uint32(windows.WAIT_TIMEOUT) {
			continue
		}
		if status != windows.WAIT_OBJECT_0 {
			return 0, ErrNoTerminal
		}
		var rec record
		var got uint32
		ok, _, err := proc.Call(uintptr(h), uintptr(unsafe.Pointer(&rec)), 1, uintptr(unsafe.Pointer(&got)))
		if ok == 0 || got != 1 {
			return 0, err
		}
		var sequence string
		repetitions := uint16(1)
		if rec.kind == 1 {
			type key struct {
				down                     int32
				repeat, vkey, scan, char uint16
				control                  uint32
			}
			k := (*key)(unsafe.Pointer(&rec.data[0]))
			repetitions = max(1, k.repeat)
			if k.down == 0 {
				continue
			}
			keys := map[uint16]string{0x26: "\x1b[A", 0x28: "\x1b[B", 0x27: "\x1b[C", 0x25: "\x1b[D", 0x21: "\x1b[5~", 0x22: "\x1b[6~", 0x23: "\x1b[F", 0x24: "\x1b[H", 0x79: "\x1b[21~"}
			sequence = keys[k.vkey]
			if sequence == "" && k.char != 0 {
				r := rune(k.char)
				if k.char >= 0xd800 && k.char <= 0xdbff {
					m.surrogate = k.char
					continue
				}
				if k.char >= 0xdc00 && k.char <= 0xdfff {
					if m.surrogate == 0 {
						continue
					}
					r = utf16.DecodeRune(rune(m.surrogate), r)
				}
				m.surrogate = 0
				if r != utf8.RuneError {
					sequence = string(r)
				}
			}
		} else if rec.kind == 2 {
			type mouse struct {
				x, y                    int16
				buttons, control, flags uint32
			}
			v := (*mouse)(unsafe.Pointer(&rec.data[0]))
			button := 0
			if v.flags == 4 {
				button = 65
				if int16(v.buttons>>16) > 0 {
					button = 64
				}
			} else if v.flags != 0 || v.buttons&1 == 0 {
				continue
			}
			sequence = fmt.Sprintf("\x1b[<%d;%d;%dM", button, int(v.x)+1, int(v.y)+1)
		}
		if sequence == "" {
			continue
		}
		m.n = copy(m.pending[:], sequence)
		m.repeatedLen = copy(m.repeated[:], sequence)
		m.repeat = repetitions - 1
		n := copy(p, m.pending[:m.n])
		copy(m.pending[:], m.pending[n:m.n])
		m.n -= n
		return n, nil
	}
}

// writeHandle retains a thread handle until the Unicode console write joins.
// CancelSynchronousIo is retried to cover cancellation just before WriteConsole.
func writeHandle(ctx context.Context, f *os.File, p []byte) (total int, result error) {
	if e := ctx.Err(); e != nil {
		return 0, e
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	thread, e := windows.OpenThread(windows.THREAD_TERMINATE, false, windows.GetCurrentThreadId())
	if e != nil {
		return 0, e
	}
	defer windows.CloseHandle(thread)
	operationDone := make(chan struct{})
	cancelDone := make(chan struct{})
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("CancelSynchronousIo")
	stop := context.AfterFunc(ctx, func() {
		defer close(cancelDone)
		timer := time.NewTicker(10 * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case <-operationDone:
				return
			default:
			}
			proc.Call(uintptr(thread))
			select {
			case <-operationDone:
				return
			case <-timer.C:
			}
		}
	})
	defer func() {
		close(operationDone)
		if !stop() {
			<-cancelDone
		}
	}()
	for len(p) > 0 {
		if e := ctx.Err(); e != nil {
			return total, e
		}
		n := min(4096, len(p))
		written, e := f.Write(p[:n])
		total += written
		if e != nil {
			return total, e
		}
		if written != n {
			return total, ErrNoTerminal
		}
		p = p[n:]
	}
	return total, nil
}
