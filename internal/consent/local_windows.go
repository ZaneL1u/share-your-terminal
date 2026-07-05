package consent

import (
	"context"
	"golang.org/x/sys/windows"
	"golang.org/x/term"
	"os"
	"time"
	"unsafe"
)

func openTerminal() (*os.File, error) { return os.OpenFile("CONIN$", os.O_RDWR, 0) }

// GetConsoleMode requires read access. Go uses that detection to select its
// Unicode console writer rather than writing UTF-8 through the legacy code page.
func openTerminalOutput() (*os.File, error) { return os.OpenFile("CONOUT$", os.O_RDWR, 0) }

func systemLocale() string {
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	var b [85]uint16
	// The display (UI) language is what the user reads; the user locale only
	// sets formats and is the fallback.
	if id, _, _ := kernel.NewProc("GetUserDefaultUILanguage").Call(); id != 0 {
		if n, _, _ := kernel.NewProc("LCIDToLocaleName").Call(id, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0); n != 0 {
			if v := normalizeLocale(windows.UTF16ToString(b[:])); v != "" {
				return v
			}
		}
	}
	if n, _, _ := kernel.NewProc("GetUserDefaultLocaleName").Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))); n != 0 {
		return normalizeLocale(windows.UTF16ToString(b[:]))
	}
	return ""
}

// Consume low-level input records after bounded console waits. Unlike ReadFile,
// non-key events do not start a cooked read which could wait indefinitely for a
// character. This process is the sole console-input reader during LocalInput.
func readTerminal(ctx context.Context, f *os.File, b []byte) (int, error) {
	if len(b) == 0 {
		return 0, refused()
	}
	getEvents := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetNumberOfConsoleInputEvents")
	readInput := windows.NewLazySystemDLL("kernel32.dll").NewProc("ReadConsoleInputW")
	type inputRecord struct {
		EventType  uint16
		Padding    uint16
		KeyDown    int32
		Repeat     uint16
		VirtualKey uint16
		Scan       uint16
		Character  uint16
		Control    uint32
	}
	for {
		if ctx.Err() != nil {
			return 0, refused()
		}
		h := windows.Handle(f.Fd())
		status, e := windows.WaitForSingleObject(h, 100)
		if e != nil {
			return 0, refused()
		}
		if status == uint32(windows.WAIT_TIMEOUT) {
			continue
		}
		if status != windows.WAIT_OBJECT_0 {
			return 0, refused()
		}
		var count uint32
		ok, _, _ := getEvents.Call(uintptr(h), uintptr(unsafe.Pointer(&count)))
		if ok == 0 {
			return 0, refused()
		}
		if count == 0 {
			continue
		}
		if ctx.Err() != nil {
			return 0, refused()
		}
		var record inputRecord
		var got uint32
		ok, _, _ = readInput.Call(uintptr(h), uintptr(unsafe.Pointer(&record)), 1, uintptr(unsafe.Pointer(&got)))
		if ok == 0 || got != 1 {
			return 0, refused()
		}
		if record.EventType != 1 || record.KeyDown == 0 || record.Character == 0 {
			// Avoid a busy spin when mouse/focus/window events are continually queued.
			timer := time.NewTimer(time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return 0, refused()
			case <-timer.C:
			}
			continue
		}
		if record.Character > 127 || record.Repeat > 1 {
			return 0, refused()
		}
		b[0] = byte(record.Character)
		return 1, nil
	}
}

// enterRaw requests raw console input with virtual-terminal input, so arrows
// arrive as ESC [ C / ESC [ D. Consoles without VT input fall back to plain
// raw input; readSelector then translates arrow virtual keys itself. The saved
// state is the unmodified mode either way.
func enterRaw(fd int) (*term.State, error) {
	if state, e := term.MakeRaw(fd); e == nil {
		return state, nil
	}
	state, e := term.GetState(fd)
	if e != nil {
		return nil, e
	}
	h := windows.Handle(fd)
	var mode uint32
	if e = windows.GetConsoleMode(h, &mode); e != nil {
		return nil, e
	}
	raw := mode &^ (windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_LINE_INPUT)
	if e = windows.SetConsoleMode(h, raw); e != nil {
		return nil, e
	}
	return state, nil
}

// readSelector consumes console key records after bounded waits. ASCII key
// characters (including VT-input escape bytes) pass through; arrow keys that
// arrive as virtual keys without characters are translated to VT sequences.
// Other records, repeats beyond the first and non-ASCII characters are skipped.
func readSelector(ctx context.Context, f *os.File, b []byte) (int, error) {
	if len(b) < 3 {
		return 0, refused()
	}
	getEvents := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetNumberOfConsoleInputEvents")
	readInput := windows.NewLazySystemDLL("kernel32.dll").NewProc("ReadConsoleInputW")
	type inputRecord struct {
		EventType  uint16
		Padding    uint16
		KeyDown    int32
		Repeat     uint16
		VirtualKey uint16
		Scan       uint16
		Character  uint16
		Control    uint32
	}
	for {
		if ctx.Err() != nil {
			return 0, refused()
		}
		h := windows.Handle(f.Fd())
		status, e := windows.WaitForSingleObject(h, 50)
		if e != nil {
			return 0, refused()
		}
		if status == uint32(windows.WAIT_TIMEOUT) {
			continue
		}
		if status != windows.WAIT_OBJECT_0 {
			return 0, refused()
		}
		var count uint32
		ok, _, _ := getEvents.Call(uintptr(h), uintptr(unsafe.Pointer(&count)))
		if ok == 0 {
			return 0, refused()
		}
		if count == 0 {
			continue
		}
		if ctx.Err() != nil {
			return 0, refused()
		}
		var record inputRecord
		var got uint32
		ok, _, _ = readInput.Call(uintptr(h), uintptr(unsafe.Pointer(&record)), 1, uintptr(unsafe.Pointer(&got)))
		if ok == 0 || got != 1 {
			return 0, refused()
		}
		if record.EventType == 1 && record.KeyDown != 0 {
			switch {
			case record.Character > 0 && record.Character < 128:
				b[0] = byte(record.Character)
				return 1, nil
			case record.Character == 0 && record.VirtualKey == windows.VK_LEFT:
				return copy(b, "\x1b[D"), nil
			case record.Character == 0 && record.VirtualKey == windows.VK_RIGHT:
				return copy(b, "\x1b[C"), nil
			}
		}
		// Avoid a busy spin when non-key events are continually queued.
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, refused()
		case <-timer.C:
		}
	}
}

// enableVirtualTerminalOutput turns on VT processing for the owned console
// output handle so the highlight renders; the previous mode is restored.
func enableVirtualTerminalOutput(f *os.File) (bool, func()) {
	h := windows.Handle(f.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return false, func() {}
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return true, func() {}
	}
	if windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) != nil {
		return false, func() {}
	}
	return true, func() { _ = windows.SetConsoleMode(h, mode) }
}

// discardTypeahead drops console input queued before the selector was shown.
func discardTypeahead(f *os.File) { _ = windows.FlushConsoleInputBuffer(windows.Handle(f.Fd())) }
