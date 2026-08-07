package consent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

// Each helper owns a new console. Neither the caller's console nor its input
// queue is altered, including when these tests run from an interactive shell.
func TestWindowsLocalConsole(t *testing.T) {
	if os.Getenv("SYT_CONSENT_OWNED_CONSOLE_TEST") != "1" {
		marker := openWindowsConsentStage(filepath.Join(t.TempDir(), "console-stage"), true)
		if marker != nil {
			defer marker.file.Close()
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWindowsLocalConsole$", "-test.timeout=15s")
		cmd.Env = append(os.Environ(), "SYT_CONSENT_OWNED_CONSOLE_TEST=1")
		if marker != nil {
			cmd.Env = append(cmd.Env, "SYT_CONSENT_STAGE_MARKER="+marker.path)
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		// Explicit pipes remain valid while the helper uses separately owned handles.
		cmd.Stdin = strings.NewReader("forged-pipe-yes\n")
		var streamOut, streamErr bytes.Buffer
		cmd.Stdout = &streamOut
		cmd.Stderr = &streamErr
		if err := cmd.Run(); err != nil {
			if probe, ok := marker.allocationProbe(); ok {
				t.Logf("P05_CONSOLE_PROBE attached=%s membership=%s alloc=%s alloc_error=%s detach=%s retry=%s retry_membership=%s control_closed=%s", windowsConsentProbeFlag(probe[0]), windowsConsentProbeMembership(probe[1]), windowsConsentProbeFlag(probe[2]), windowsConsentProbeError(probe[3]), windowsConsentProbeFlag(probe[4]), windowsConsentProbeFlag(probe[5]), windowsConsentProbeMembership(probe[6]), windowsConsentProbeFlag(probe[7]))
			}
			if probe, ok := marker.unicodeProbe(); ok {
				t.Logf("P05_UNICODE_PROBE write_ok=%s read_ok=%s read_count=%s read_class=%s cursor=%s font=%s cells_ok=%s cell0_class=%s cell0_leading=%s cell0_trailing=%s cell1_class=%s cell1_leading=%s cell1_trailing=%s", windowsConsentProbeFlag(probe[0]), windowsConsentProbeFlag(probe[1]), windowsConsentReadCount(probe[2]), windowsConsentCellClassName(probe[3]), windowsConsentCursorClass(probe[4]), windowsConsentFontClass(probe[5]), windowsConsentProbeFlag(probe[6]), windowsConsentCellClassName(probe[7]), windowsConsentProbeFlag(probe[8]), windowsConsentProbeFlag(probe[9]), windowsConsentCellClassName(probe[10]), windowsConsentProbeFlag(probe[11]), windowsConsentProbeFlag(probe[12]))
			}
			t.Fatalf("owned console regression failed last_stage=%s", marker.lastStage())
		}
		if streamOut.String() != "STDOUT-MARKERPASS\n" || streamErr.String() != "STDERR-MARKER" {
			t.Fatal("redirected console exact streams failed")
		}
		writeWindowsRedirectUnitProof(t, "console", windowsRedirectCases())
		return
	}
	marker := openWindowsConsentStage(os.Getenv("SYT_CONSENT_STAGE_MARKER"), false)
	if marker != nil {
		defer marker.file.Close()
	}
	marker.mark(1)
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	// Observe the exact existing child context before allocation. Membership
	// comparisons use process IDs internally but never persist those IDs.
	cp, _, _ := kernel.NewProc("GetConsoleCP").Call()
	probe := [8]byte{'0', windowsConsentConsoleMembership(kernel), 'u', 'u', 'u', 'u', 'u', 'u'}
	if cp != 0 {
		probe[0] = '1'
		// The race-built CREATE_NO_WINDOW child already owns a private console
		// on this Windows host. Detach only after proving exclusive membership;
		// never change a caller's or shared console to prepare this fixture.
		if probe[1] != 'o' {
			t.Fatal("initial console membership is not exclusively owned")
		}
		detached, _, _ := kernel.NewProc("FreeConsole").Call()
		if detached == 0 {
			t.Fatal("owned initial console detach failed")
		}
	}
	allocated, _, allocErr := kernel.NewProc("AllocConsole").Call()
	// Capture and classify Call's errno before any subsequent Windows API call.
	probe[2] = '1'
	probe[3] = 'n'
	if allocated == 0 {
		probe[2] = '0'
		probe[3] = 'o'
		if allocErr == windows.ERROR_ACCESS_DENIED {
			probe[3] = 'a'
		} else if allocErr == syscall.Errno(0) {
			probe[3] = 'n'
		}
		// Control changes only this probe child's attachment, never the parent
		// console, its input, or any signal policy. Original failure stays FAIL.
		if cp != 0 {
			detached, _, _ := kernel.NewProc("FreeConsole").Call()
			probe[4] = '0'
			if detached != 0 {
				probe[4] = '1'
			}
		}
		retried, _, _ := kernel.NewProc("AllocConsole").Call()
		probe[5] = '0'
		if retried != 0 {
			probe[5] = '1'
			probe[6] = windowsConsentConsoleMembership(kernel)
			closed, _, _ := kernel.NewProc("FreeConsole").Call()
			probe[7] = '0'
			if closed != 0 {
				remaining, _, _ := kernel.NewProc("GetConsoleCP").Call()
				if remaining == 0 {
					probe[7] = '1'
				}
			}
		}
		marker.noteAllocation(probe)
		if retried != 0 && (probe[6] != 'o' || probe[7] != '1') {
			t.Fatal("allocation control ownership or cleanup unavailable")
		}
		t.Fatal("allocate owned console")
	}
	defer kernel.NewProc("FreeConsole").Call()
	if windowsConsentConsoleMembership(kernel) != 'o' {
		t.Fatal("fresh console membership is not exclusively owned")
	}
	originalIn, originalOut := os.Stdin, os.Stdout
	marker.mark(2)
	in, err := openTerminal()
	if err != nil {
		t.Fatal("open owned console input")
	}
	defer in.Close()
	marker.mark(3)
	out, err := openTerminalOutput()
	if err != nil {
		t.Fatal("open owned console output")
	}
	defer out.Close()
	// Keep actual redirected process streams untouched; owned console handles are independent.
	ih, oh := windows.Handle(in.Fd()), windows.Handle(out.Fd())
	var inputMode, outputMode uint32
	marker.mark(4)
	if windows.GetConsoleMode(ih, &inputMode) != nil || windows.GetConsoleMode(oh, &outputMode) != nil {
		t.Fatal("owned handles must support GetConsoleMode")
	}

	completed := []string{}
	run := func(name string, fn func(*testing.T)) {
		asserted := false
		if t.Run(name, func(t *testing.T) { fn(t); asserted = true }) && asserted {
			completed = append(completed, name)
		}
	}
	run("Unicode-output-and-owned-close", func(t *testing.T) {
		defer marker.freezeFailure(t)
		marker.mark(10)
		f, e := openTerminalOutput()
		if e != nil {
			t.Fatal("open output")
		}
		h := windows.Handle(f.Fd())
		var mode uint32
		marker.mark(11)
		if windows.GetConsoleMode(h, &mode) != nil {
			f.Close()
			t.Fatal("output console detection")
		}
		marker.mark(12)
		if e = f.Close(); e != nil {
			t.Fatal("close output")
		}
		marker.mark(13)
		if windows.GetConsoleMode(h, &mode) == nil {
			t.Fatal("owned output handle remains open")
		}
		// Check the leading cell at independent known positions. Wide CJK
		// trailing cells and surrogate glyph layout are not byte encodings.
		for row, char := range []rune{'A', '中', '雪', 'Ω'} {
			marker.mark(14 + row*3)
			coord := uintptr(row << 16)
			if ok, _, _ := kernel.NewProc("SetConsoleCursorPosition").Call(uintptr(oh), coord); ok == 0 {
				t.Fatal("position console cursor")
			}
			// Classify the actual cursor immediately after SetCursor, before
			// writing; expected means the known requested starting coordinate.
			cursor := byte('u')
			var screen windows.ConsoleScreenBufferInfo
			if windows.GetConsoleScreenBufferInfo(oh, &screen) == nil {
				if screen.CursorPosition.X == 0 && screen.CursorPosition.Y == int16(row) {
					cursor = 'e'
				} else if screen.CursorPosition.X >= 0 && screen.CursorPosition.Y >= 0 && screen.CursorPosition.X < screen.Size.X && screen.CursorPosition.Y < screen.Size.Y {
					cursor = 'w'
				}
			}
			marker.mark(15 + row*3)
			writeOK := windowsObservedWriteLocal(t, t.Context(), []byte(string(char))) == nil
			if !writeOK {
				t.Fatal("write Unicode to local console")
			}
			marker.mark(16 + row*3)
			var got uint16
			var n uint32
			ok, _, _ := kernel.NewProc("ReadConsoleOutputCharacterW").Call(uintptr(oh), uintptr(unsafe.Pointer(&got)), 1, coord, uintptr(unsafe.Pointer(&n)))
			// CJK glyphs occupy a leading/trailing cell pair. A one-cell
			// ReadConsoleOutputCharacterW request returns a blank on the tested
			// Windows console even though both CHAR_INFO cells contain the
			// exact Unicode character. Validate the entire pair and attributes.
			probe := windowsConsentReadbackProbe(kernel, oh, row, char, writeOK, ok != 0, n, got, cursor)
			if !windowsConsentGlyphReadbackMatches(probe, char) {
				marker.noteUnicode(16+row*3, probe)
				t.Fatal("Unicode screen cells or attributes differ")
			}
			windowsConsentReadbackNegative(t, probe, char)
		}
		marker.mark(26)
		if windows.GetConsoleMode(oh, &mode) != nil || mode != outputMode {
			t.Fatal("output mode changed")
		}
	})

	for index, tc := range []struct {
		name, input, want string
		max               int
		refused           bool
	}{
		{"bounded-ASCII", "yes\r", "yes", 3, false},
		{"empty-default-No", "\r", "", 8, false},
		{"explicit-No", "n\r", "n", 8, false},
		{"backspace", "yx\by\r", "yy", 8, false},
		{"cancel", "\x03", "", 8, true},
		{"EOF", "\x04", "", 8, true},
		{"escape", "\x1b", "", 8, true},
		{"unsupported-Unicode", "雪", "", 8, true},
		{"control-input", "\x01", "", 8, true},
		{"input-bound", "yesx", "", 3, true},
	} {
		run(tc.name, func(t *testing.T) {
			defer marker.freezeFailure(t)
			marker.mark(40 + index*3)
			queueWindowsConsentInput(t, ih, tc.input, false)
			marker.mark(41 + index*3)
			b, e := windowsObservedLocalInput(t, t.Context(), "中文 ASCII Ω [y/N] ", true, tc.max)
			if (e != nil) != tc.refused || string(b) != tc.want {
				t.Fatal("bounded input result")
			}
			marker.mark(42 + index*3)
			assertWindowsConsentMode(t, ih, inputMode)
			if os.Stdin != originalIn || os.Stdout != originalOut {
				t.Fatal("process stdin replaced")
			}
		})
	}
	run("non-key-context-cancel", func(t *testing.T) {
		defer marker.freezeFailure(t)
		marker.mark(70)
		queueWindowsConsentInput(t, ih, "", true)
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		marker.mark(71)
		if _, e := windowsObservedLocalInput(t, ctx, "中文 cancel [y/N] ", false, 8); e == nil {
			t.Fatal("pending non-key input accepted")
		}
		marker.mark(72)
		assertWindowsConsentMode(t, ih, inputMode)
	})
	run("repeated-operations-close-owned-handles", func(t *testing.T) {
		defer marker.freezeFailure(t)
		marker.mark(73)
		// Observe the exact input/output/restore resources for every real call.
		// Process-wide counts include runtime events and are not an ownership proof.
		queueWindowsConsentInput(t, ih, "\r", false)
		if _, e := windowsObservedLocalInput(t, t.Context(), "warmup", false, 8); e != nil {
			t.Fatal("warmup input")
		}
		marker.mark(74)
		for i := 0; i < 32; i++ {
			marker.mark(75)
			queueWindowsConsentInput(t, ih, "\r", false)
			marker.mark(76)
			if _, e := windowsObservedLocalInput(t, t.Context(), "中文 cleanup", false, 8); e != nil {
				t.Fatal("repeated local input")
			}
			marker.mark(77)
			if windowsObservedWriteLocal(t, t.Context(), []byte("ASCII 中文")) != nil {
				t.Fatal("repeated local output")
			}
		}
		marker.mark(78)
		marker.mark(79)
		assertWindowsConsentMode(t, ih, inputMode)
	})
	run("invalid-and-nonTTY-preserve-stdin", func(t *testing.T) {
		defer marker.freezeFailure(t)
		marker.mark(80)
		for _, max := range []int{0, -1, 65537} {
			if _, e := windowsObservedLocalInput(t, t.Context(), "invalid", false, max); e == nil {
				t.Fatal("invalid bound accepted")
			}
		}
		marker.mark(81)
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		if _, e := windowsObservedLocalInput(t, canceled, "cancel", false, 8); e == nil {
			t.Fatal("canceled read accepted")
		}
		marker.mark(82)
		if windowsObservedWriteLocal(t, canceled, []byte("cancel")) == nil || windowsObservedWriteLocal(t, t.Context(), make([]byte, 65537)) == nil {
			t.Fatal("invalid write accepted")
		}
		marker.mark(85)
		if _, e := originalIn.Stat(); e != nil {
			t.Fatal("original process stdin closed")
		}
		marker.mark(86)
		assertWindowsConsentMode(t, ih, inputMode)
	})
	run("owned-input-output-restore-close-all-paths", func(t *testing.T) {
		// Calibrate the assertion with a genuinely open owned console handle.
		f, err := openTerminal()
		if err != nil {
			t.Fatal("owned closure negative control open failed")
		}
		record := windowsConsentOwnedFile{f, windows.Handle(f.Fd())}
		if windowsConsentOwnedClosed(record) {
			f.Close()
			t.Fatal("open owned handle incorrectly counted closed")
		}
		if f.Close() != nil || !windowsConsentOwnedClosed(record) {
			t.Fatal("owned closure negative control close failed")
		}
		for _, tc := range []struct {
			input, want string
			refused     bool
		}{
			{"yes\r", "yes", false}, {"\r", "", false}, {"\x04", "", true},
		} {
			queueWindowsConsentInput(t, ih, tc.input, false)
			access, owned := windowsConsentObservedAccess()
			raw, err := localInput(t.Context(), "owned closure", true, 8, access)
			if (err != nil) != tc.refused || string(raw) != tc.want || len(*owned) != 3 {
				t.Fatal("owned closure decision/input/output/restore topology failed")
			}
			assertWindowsConsentOwnedClosed(t, *owned)
			assertWindowsConsentMode(t, ih, inputMode)
		}
		queueWindowsConsentInput(t, ih, "", true)
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		access, owned := windowsConsentObservedAccess()
		raw, err := localInput(ctx, "owned cancellation", false, 8, access)
		cancel()
		if err == nil || raw != nil || len(*owned) != 3 {
			t.Fatal("owned cancellation did not refuse with all real handles")
		}
		assertWindowsConsentOwnedClosed(t, *owned)
		assertWindowsConsentMode(t, ih, inputMode)
		queueWindowsConsentInput(t, ih, "yes\r", false)
		access, owned = windowsConsentObservedAccess()
		access.restore = func(fd int, state *term.State) error {
			if err := term.Restore(fd, state); err != nil {
				return err
			}
			return errors.New("synthetic restore completion failure")
		}
		raw, err = localInput(t.Context(), "restore refusal", false, 8, access)
		if err == nil || raw != nil || len(*owned) != 3 {
			t.Fatal("restore failure did not refuse and close all owned handles")
		}
		assertWindowsConsentOwnedClosed(t, *owned)
		assertWindowsConsentMode(t, ih, inputMode)
		for _, restoreOpenFailure := range []bool{false, true} {
			access, owned = windowsConsentObservedAccess()
			if restoreOpenFailure {
				open := access.input
				calls := 0
				access.input = func() (*os.File, error) {
					calls++
					if calls == 2 {
						return nil, errors.New("synthetic restore open failure")
					}
					return open()
				}
			} else {
				access.output = func() (*os.File, error) { return nil, errors.New("synthetic output open failure") }
			}
			raw, err = localInput(t.Context(), "open refusal", false, 8, access)
			want := 1
			if restoreOpenFailure {
				want = 2
			}
			if err == nil || raw != nil || len(*owned) != want {
				t.Fatal("partial open did not refuse/close exact owned handles")
			}
			assertWindowsConsentOwnedClosed(t, *owned)
			assertWindowsConsentMode(t, ih, inputMode)
		}
	})
	if strings.Join(completed, "\x00") != strings.Join(windowsRedirectCases(), "\x00") {
		t.Fatal("required console assertions missing/skipped")
	}
	for _, f := range []*os.File{originalIn, originalOut, os.Stderr} {
		if _, e := f.Stat(); e != nil {
			t.Fatal("standard stream closed")
		}
	}
	raw, e := io.ReadAll(io.LimitReader(originalIn, 64))
	if e != nil || string(raw) != "forged-pipe-yes\n" {
		t.Fatal("authorization consumed forged stdin")
	}
	fmt.Fprint(originalOut, "STDOUT-MARKER")
	fmt.Fprint(os.Stderr, "STDERR-MARKER")

}

func assertWindowsConsentMode(t *testing.T, h windows.Handle, want uint32) {
	t.Helper()
	var got uint32
	if windows.GetConsoleMode(h, &got) != nil || got != want {
		t.Fatal("input mode not restored or stdin closed")
	}
}

func queueWindowsConsentInput(t *testing.T, h windows.Handle, input string, nonKey bool) {
	t.Helper()
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	if ok, _, _ := kernel.NewProc("FlushConsoleInputBuffer").Call(uintptr(h)); ok == 0 {
		t.Fatal("flush owned input")
	}
	type record struct {
		event, padding          uint16
		down                    int32
		repeat, key, scan, char uint16
		control                 uint32
	}
	records := []record{}
	for _, r := range input {
		records = append(records, record{event: 1, down: 1, repeat: 1, char: uint16(r)})
	}
	if nonKey {
		records = append(records, record{event: 0x10, down: 1})
	}
	if len(records) == 0 {
		return
	}
	var n uint32
	ok, _, _ := kernel.NewProc("WriteConsoleInputW").Call(uintptr(h), uintptr(unsafe.Pointer(&records[0])), uintptr(len(records)), uintptr(unsafe.Pointer(&n)))
	if ok == 0 || n != uint32(len(records)) {
		t.Fatal("queue owned console input")
	}
}

// The marker contains one fixed stage plus eight allocation diagnostic enums, never console output,
// input, errors or process IDs. Parent retains a no-delete-share handle; child
// updates that same private object. Marker availability never changes child exit.
type windowsConsentStage struct {
	file       *os.File
	path       string
	frozen     bool
	allocation [8]byte
	unicode    [13]byte
}

func openWindowsConsentStage(path string, create bool) *windowsConsentStage {
	if path == "" {
		return nil
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return nil
	}
	sd, e := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if e != nil {
		return nil
	}
	name, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return nil
	}
	disposition := uint32(windows.OPEN_EXISTING)
	if create {
		disposition = windows.CREATE_NEW
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, e := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, &sa, disposition, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return nil
	}
	f := os.NewFile(uintptr(h), "consent-stage")
	marker := &windowsConsentStage{file: f, path: path, allocation: [8]byte{'u', 'u', 'u', 'u', 'u', 'u', 'u', 'u'}, unicode: [13]byte{'u', 'u', 'u', 'u', 'u', 'u', 'u', 'u', 'u', 'u', 'u', 'u', 'u'}}
	if !marker.safe() {
		f.Close()
		return nil
	}
	if create {
		if n, e := f.WriteAt([]byte("000|uuuuuuuu|uuuuuuuuuuuuu"), 0); e != nil || n != 26 {
			f.Close()
			return nil
		}
	}
	return marker
}
func (m *windowsConsentStage) safe() bool {
	if m == nil || m.file == nil {
		return false
	}
	opened, e := m.file.Stat()
	if e != nil || !opened.Mode().IsRegular() {
		return false
	}
	named, e := os.Lstat(m.path)
	if e != nil || !named.Mode().IsRegular() || !os.SameFile(opened, named) {
		return false
	}
	h := windows.Handle(m.file.Fd())
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	sd, e := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return false
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return false
	}
	owner, _, e := sd.Owner()
	if e != nil || !owner.Equals(user.User.Sid) {
		return false
	}
	control, _, e := sd.Control()
	if e != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount != 1 {
		return false
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if windows.GetAce(acl, 0, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 {
		return false
	}
	return (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(user.User.Sid)
}
func (m *windowsConsentStage) mark(stage int) {
	if m == nil || m.frozen || !m.safe() {
		return
	}
	if windowsConsentStageName(stage) == "unavailable" {
		return
	}
	if n, e := m.file.WriteAt([]byte(fmt.Sprintf("%03d|%s|%s", stage, string(m.allocation[:]), string(m.unicode[:]))), 0); e != nil || n != 26 {
		_ = m.file.Truncate(0)
		m.frozen = true
	}
}
func (m *windowsConsentStage) freezeFailure(t *testing.T) {
	if m != nil && t.Failed() {
		m.frozen = true
	}
}
func (m *windowsConsentStage) lastStage() string {
	if !m.safe() {
		return "unavailable"
	}
	var raw [27]byte
	n, e := m.file.ReadAt(raw[:], 0)
	if n != 26 || e != io.EOF || raw[3] != '|' || raw[12] != '|' || !windowsConsentUnicodeProbeValid(raw[13:26]) || !windowsConsentProbeValid(raw[4:12]) {
		return "unavailable"
	}
	for _, c := range raw[:3] {
		if c < '0' || c > '9' {
			return "unavailable"
		}
	}
	code, e := strconv.Atoi(string(raw[:3]))
	if e != nil {
		return "unavailable"
	}
	return windowsConsentStageName(code)
}
func windowsConsentStageName(code int) string {
	fixed := map[int]string{
		1: "allocate-console", 2: "open-input", 3: "open-output", 4: "get-handle-modes",
		10: "unicode-open-output", 11: "unicode-console-mode", 12: "unicode-close-output", 13: "unicode-owned-close", 26: "unicode-output-mode",
		70: "non-key-queue", 71: "non-key-cancel", 72: "non-key-restore",
		73: "cleanup-warmup", 74: "cleanup-baseline", 75: "cleanup-queue", 76: "cleanup-input", 77: "cleanup-output", 78: "cleanup-handle-count", 79: "cleanup-restore",
		80: "invalid-bound", 81: "invalid-cancel", 82: "invalid-output", 83: "nonTTY-input", 84: "nonTTY-output", 85: "stdin-open", 86: "invalid-restore",
	}
	if name, ok := fixed[code]; ok {
		return name
	}
	if code >= 14 && code <= 25 {
		chars := []string{"ASCII", "Chinese", "snow", "Greek"}
		steps := []string{"cursor", "write", "readback"}
		return "unicode-" + chars[(code-14)/3] + "-" + steps[(code-14)%3]
	}
	if code >= 40 && code <= 69 {
		cases := []string{"bounded-ASCII", "empty-default-No", "explicit-No", "backspace", "cancel", "EOF", "escape", "unsupported-Unicode", "control-input", "input-bound"}
		steps := []string{"queue", "input", "restore"}
		return cases[(code-40)/3] + "-" + steps[(code-40)%3]
	}
	return "unavailable"
}

func windowsConsentConsoleMembership(kernel *windows.LazyDLL) byte {
	var members [64]uint32
	n, _, _ := kernel.NewProc("GetConsoleProcessList").Call(uintptr(unsafe.Pointer(&members[0])), uintptr(len(members)))
	if n == 1 && members[0] == windows.GetCurrentProcessId() {
		return 'o'
	}
	if n > 1 {
		return 's'
	}
	return 'u'
}
func (m *windowsConsentStage) noteAllocation(probe [8]byte) {
	if m == nil || !windowsConsentProbeValid(probe[:]) {
		return
	}
	m.allocation = probe
	m.mark(1)
}
func (m *windowsConsentStage) allocationProbe() ([8]byte, bool) {
	var probe [8]byte
	if m.lastStage() != "allocate-console" {
		return probe, false
	}
	var raw [27]byte
	n, e := m.file.ReadAt(raw[:], 0)
	if n != 26 || e != io.EOF || raw[3] != '|' || raw[12] != '|' || !windowsConsentUnicodeProbeValid(raw[13:26]) || !windowsConsentProbeValid(raw[4:12]) || raw[6] != '0' {
		return probe, false
	}
	copy(probe[:], raw[4:12])
	return probe, true
}
func windowsConsentProbeValid(raw []byte) bool {
	if len(raw) != 8 {
		return false
	}
	for i, c := range raw {
		allowed := "01u"
		if i == 1 || i == 6 {
			allowed = "osu"
		}
		if i == 3 {
			allowed = "naou"
		}
		if !strings.ContainsRune(allowed, rune(c)) {
			return false
		}
	}
	return true
}
func windowsConsentProbeFlag(value byte) string {
	if value == '1' {
		return "true"
	}
	if value == '0' {
		return "false"
	}
	return "unavailable"
}
func windowsConsentProbeMembership(value byte) string {
	if value == 'o' {
		return "own-only"
	}
	if value == 's' {
		return "shared"
	}
	return "unavailable"
}
func windowsConsentProbeError(value byte) string {
	if value == 'n' {
		return "none"
	}
	if value == 'a' {
		return "access-denied"
	}
	if value == 'o' {
		return "other"
	}
	return "unavailable"
}

// Readback controls diagnose the failed original assertion; they cannot turn
// its failure into success. Raw characters, attributes, positions and font names
// remain in this private child and only fixed classes enter the marker.
func windowsConsentReadbackProbe(kernel *windows.LazyDLL, h windows.Handle, row int, want rune, writeOK, readOK bool, count uint32, got uint16, cursor byte) [13]byte {
	probe := [13]byte{'0', '0', 'o', 'u', cursor, 'u', '0', 'u', 'u', 'u', 'u', 'u', 'u'}
	if writeOK {
		probe[0] = '1'
	}
	if readOK {
		probe[1] = '1'
		probe[3] = windowsConsentCellClass(got, want)
	}
	if count == 0 {
		probe[2] = '0'
	} else if count == 1 {
		probe[2] = '1'
	}
	type fontInfo struct {
		size, index    uint32
		x, y           int16
		family, weight uint32
		name           [32]uint16
	}
	font := fontInfo{}
	font.size = uint32(unsafe.Sizeof(font))
	if ok, _, _ := kernel.NewProc("GetCurrentConsoleFontEx").Call(uintptr(h), 0, uintptr(unsafe.Pointer(&font))); ok != 0 {
		probe[5] = 'r'
		if font.family&4 != 0 {
			probe[5] = 't'
		}
	}
	type cell struct{ character, attributes uint16 }
	cells := [2]cell{}
	region := windows.SmallRect{Left: 0, Top: int16(row), Right: 1, Bottom: int16(row)}
	ok, _, _ := kernel.NewProc("ReadConsoleOutputW").Call(uintptr(h), uintptr(unsafe.Pointer(&cells[0])), uintptr(1<<16|2), 0, uintptr(unsafe.Pointer(&region)))
	if ok != 0 && region.Left == 0 && region.Top == int16(row) && region.Right == 1 && region.Bottom == int16(row) {
		probe[6] = '1'
		for i, c := range cells {
			index := 7 + i*3
			probe[index] = windowsConsentCellClass(c.character, want)
			probe[index+1] = '0'
			probe[index+2] = '0'
			if c.attributes&0x0100 != 0 {
				probe[index+1] = '1'
			}
			if c.attributes&0x0200 != 0 {
				probe[index+2] = '1'
			}
		}
	}
	return probe
}
func windowsConsentCellClass(value uint16, want rune) byte {
	if value == uint16(want) {
		return 'e'
	}
	if value == 0 || value == ' ' {
		return 'b'
	}
	if value == '?' {
		return 'q'
	}
	if value == 0xfffd {
		return 'r'
	}
	return 'o'
}
func (m *windowsConsentStage) noteUnicode(stage int, probe [13]byte) {
	if m == nil || m.frozen || !windowsConsentUnicodeProbeValid(probe[:]) {
		return
	}
	m.unicode = probe
	m.mark(stage)
}
func (m *windowsConsentStage) unicodeProbe() ([13]byte, bool) {
	var probe [13]byte
	stage := m.lastStage()
	if stage != "unicode-ASCII-readback" && stage != "unicode-Chinese-readback" && stage != "unicode-snow-readback" && stage != "unicode-Greek-readback" {
		return probe, false
	}
	var raw [27]byte
	n, e := m.file.ReadAt(raw[:], 0)
	if n != 26 || e != io.EOF || raw[12] != '|' || !windowsConsentUnicodeProbeValid(raw[13:26]) || raw[13] == 'u' {
		return probe, false
	}
	copy(probe[:], raw[13:26])
	return probe, true
}
func windowsConsentUnicodeProbeValid(raw []byte) bool {
	if len(raw) != 13 {
		return false
	}
	for i, c := range raw {
		allowed := "01u"
		if i == 2 {
			allowed = "01ou"
		}
		if i == 3 || i == 7 || i == 10 {
			allowed = "ebqrou"
		}
		if i == 4 {
			allowed = "ewu"
		}
		if i == 5 {
			allowed = "tru"
		}
		if !strings.ContainsRune(allowed, rune(c)) {
			return false
		}
	}
	return true
}
func windowsConsentReadCount(value byte) string {
	if value == '0' {
		return "zero"
	}
	if value == '1' {
		return "one"
	}
	if value == 'o' {
		return "other"
	}
	return "unavailable"
}
func windowsConsentCellClassName(value byte) string {
	switch value {
	case 'e':
		return "expected"
	case 'b':
		return "blank"
	case 'q':
		return "question"
	case 'r':
		return "replacement"
	case 'o':
		return "other"
	}
	return "unavailable"
}
func windowsConsentCursorClass(value byte) string {
	if value == 'e' {
		return "expected"
	}
	if value == 'w' {
		return "within"
	}
	return "unavailable"
}
func windowsConsentFontClass(value byte) string {
	if value == 't' {
		return "truetype"
	}
	if value == 'r' {
		return "raster"
	}
	return "unavailable"
}

// The measured wide representation must contain the exact expected Unicode
// code unit in both cells, with one leading and one trailing flag. Narrow ASCII
// and Greek cells retain exact character reads and an untouched adjacent cell.
func windowsConsentReadbackMatches(probe [13]byte, wide bool) bool {
	if probe[0] != '1' || probe[1] != '1' || probe[2] != '1' || probe[4] != 'e' || probe[6] != '1' || probe[7] != 'e' {
		return false
	}
	if wide {
		return (probe[3] == 'b' || probe[3] == 'e') && probe[8] == '1' && probe[9] == '0' && probe[10] == 'e' && probe[11] == '0' && probe[12] == '1'
	}
	return probe[3] == 'e' && probe[8] == '0' && probe[9] == '0' && probe[10] == 'b' && probe[11] == '0' && probe[12] == '0'
}

// Omega may occupy one or two cells on the actual Windows console. Both
// accepted forms still require the exact glyph and complete cell flags.
func windowsConsentGlyphReadbackMatches(probe [13]byte, glyph rune) bool {
	if glyph == 'Ω' {
		return windowsConsentReadbackMatches(probe, probe[8] == '1')
	}
	return windowsConsentReadbackMatches(probe, glyph == '中' || glyph == '雪')
}
func windowsConsentReadbackNegative(t *testing.T, actual [13]byte, glyph rune) {
	t.Helper()
	forms := [][13]byte{actual}
	if glyph == 'Ω' {
		alternate := actual
		if actual[8] == '1' {
			alternate[3] = 'e'
			alternate[8] = '0'
			alternate[9] = '0'
			alternate[10] = 'b'
			alternate[11] = '0'
			alternate[12] = '0'
		} else {
			alternate[3] = 'b'
			alternate[8] = '1'
			alternate[9] = '0'
			alternate[10] = 'e'
			alternate[11] = '0'
			alternate[12] = '1'
		}
		if !windowsConsentGlyphReadbackMatches(alternate, glyph) {
			t.Fatal("valid Omega cell form rejected")
		}
		forms = append(forms, alternate)
	}
	for _, actual := range forms {
		for _, mutation := range []struct {
			index int
			value byte
		}{
			{0, '0'}, {1, '0'}, {2, 'o'}, {3, 'q'}, {3, 'r'}, {4, 'w'}, {6, '0'}, {7, 'q'}, {7, 'r'},
		} {
			changed := actual
			changed[mutation.index] = mutation.value
			if windowsConsentGlyphReadbackMatches(changed, glyph) {
				t.Fatal("corrupt Unicode readback accepted")
			}
		}
		// Mutate every cell-layout field individually, keeping all other observed
		// fields intact, so a correct glyph cannot hide a wrong width or flag pair.
		for _, index := range []int{8, 9, 11, 12} {
			changed := actual
			changed[index] = '1'
			if actual[index] == '1' {
				changed[index] = '0'
			}
			if windowsConsentGlyphReadbackMatches(changed, glyph) {
				t.Fatal("corrupt Unicode cell flags accepted")
			}
		}
		changed := actual
		changed[10] = 'q'
		if windowsConsentGlyphReadbackMatches(changed, glyph) {
			t.Fatal("corrupt adjacent Unicode cell accepted")
		}
	}
}

type windowsConsentOwnedFile struct {
	file   *os.File
	handle windows.Handle
}

func windowsConsentObservedAccess() (localTerminalAccess, *[]windowsConsentOwnedFile) {
	owned := []windowsConsentOwnedFile{}
	observe := func(open func() (*os.File, error)) func() (*os.File, error) {
		return func() (*os.File, error) {
			f, err := open()
			if err == nil {
				owned = append(owned, windowsConsentOwnedFile{f, windows.Handle(f.Fd())})
			}
			return f, err
		}
	}
	return localTerminalAccess{observe(openTerminal), observe(openTerminalOutput), term.Restore}, &owned
}

func windowsConsentOwnedClosed(record windowsConsentOwnedFile) bool {
	_, err := record.file.Stat()
	// Go's Windows File.Stat calls the native handle directly and can return
	// ERROR_INVALID_HANDLE; it does not normalize that result to os.ErrClosed.
	if !errors.Is(err, os.ErrClosed) && !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
		return false
	}
	var flags uint32
	ok, _, handleErr := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation").Call(uintptr(record.handle), uintptr(unsafe.Pointer(&flags)))
	var mode uint32
	modeErr := windows.GetConsoleMode(record.handle, &mode)
	return ok == 0 && errors.Is(handleErr, windows.ERROR_INVALID_HANDLE) && errors.Is(modeErr, windows.ERROR_INVALID_HANDLE)
}

func assertWindowsConsentOwnedClosed(t *testing.T, owned []windowsConsentOwnedFile) {
	t.Helper()
	for _, record := range owned {
		if !windowsConsentOwnedClosed(record) {
			t.Fatal("exact owned terminal handle remains valid after call")
		}
	}
	for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		if _, err := f.Stat(); err != nil {
			t.Fatal("owned cleanup closed a process standard stream")
		}
	}
}

func windowsObservedLocalInput(t *testing.T, ctx context.Context, message string, secret bool, max int) ([]byte, error) {
	t.Helper()
	standard := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	access, owned := windowsConsentObservedAccess()
	raw, err := localInput(ctx, message, secret, max, access)
	assertWindowsConsentOwnedClosed(t, *owned)
	if os.Stdin != standard[0] || os.Stdout != standard[1] || os.Stderr != standard[2] {
		t.Fatal("local input replaced a process standard stream")
	}
	return raw, err
}

func windowsObservedWriteLocal(t *testing.T, ctx context.Context, data []byte) error {
	t.Helper()
	standard := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	access, owned := windowsConsentObservedAccess()
	err := writeLocal(ctx, data, access.output)
	assertWindowsConsentOwnedClosed(t, *owned)
	if os.Stdin != standard[0] || os.Stdout != standard[1] || os.Stderr != standard[2] {
		t.Fatal("local output replaced a process standard stream")
	}
	return err
}
