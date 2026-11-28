package native_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"golang.org/x/term"
)

type consentReadyWriter struct {
	mu    sync.Mutex
	b     bytes.Buffer
	ready chan struct{}
	once  sync.Once
}

func (w *consentReadyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, _ := w.b.Write(p)
	if consentPromptReady(w.b.String()) {
		w.once.Do(func() { close(w.ready) })
	}
	return n, nil
}

// consentPromptReady reports that the arrow-key selector has drawn its
// prompt: the plain text prompt's hint, or the footer of the rich mascot card
// a sized VT terminal gets. Raw mode and type-ahead discard precede this
// output, so keys written afterwards reach the selector.
func consentPromptReady(text string) bool {
	return strings.Contains(text, "Enter to confirm)") || strings.Contains(text, "Enter confirm") || strings.Contains(text, "回车确认")
}

// Selector key sequences: Right/Left arrows (CSI C/D), Tab and h/l toggle,
// Enter submits the current choice, Esc/q/Ctrl-C/EOF refuse.
const (
	consentRight = "\x1b[C"
	consentLeft  = "\x1b[D"
)

func (w *consentReadyWriter) String() string { w.mu.Lock(); defer w.mu.Unlock(); return w.b.String() }
func nativeSelfCommand(t *testing.T, test string) string {
	t.Helper()
	p, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	arg := "-test.run=^" + test + "$"
	if runtime.GOOS == "windows" {
		return "& '" + strings.ReplaceAll(p, "'", "''") + "' '" + arg + "';exit $LASTEXITCODE"
	}
	return "exec '" + strings.ReplaceAll(p, "'", "'\\''") + "' '" + arg + "'"
}
func TestP05NativeConsent(t *testing.T) {
	if p05NoTTYConsoleDiagnostic(t) {
		return
	}
	if p05RedirectAbsentChild(t) || p05RedirectHelper(t) {
		return
	}

	if os.Getenv("SYT_P05_NATIVE_CONSENT_HELPER") == "1" {
		ctx := context.Background()
		if os.Getenv("SYT_P05_NATIVE_CANCEL_WAIT") == "1" {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
			defer cancel()
			if e := queueNativeNonKeyEvent(); e != nil {
				fmt.Print("EVENT_FAILED")
				os.Exit(1)
			}
		}
		var before *term.State
		var pendingBefore bool
		if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
			var err error
			before, err = term.GetState(int(os.Stdin.Fd()))
			if err == nil && runtime.GOOS == "darwin" {
				// XNU tty.c sets PENDIN when ICANON is restored by TIOCSETA.
				// Measure that independent transition before LocalInput and
				// then compare the entire post-consent state exactly.
				// https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/tty.c
				initial := before
				pendingBefore = nativeDarwinLflag(initial)&0x20000000 != 0
				var raw *term.State
				raw, err = term.MakeRaw(int(os.Stdin.Fd()))
				if err == nil {
					rawNow, e := term.GetState(int(os.Stdin.Fd()))
					if e != nil || nativeDarwinCanonicalRestored(initial, rawNow) {
						fmt.Print("ROUNDTRIP_FAILED")
						os.Exit(1)
					}
					err = term.Restore(int(os.Stdin.Fd()), raw)
				}
				if err == nil {
					before, err = term.GetState(int(os.Stdin.Fd()))
				}
				if err == nil && (!nativeDarwinCanonicalRestored(initial, before) || !nativeDarwinRejectsModeMutation(initial, before)) {
					fmt.Print("ROUNDTRIP_FAILED")
					os.Exit(1)
				}
			}
			if err != nil || consent.WriteLocal(ctx, []byte("ASCII 中文 雪 Ω\r\n")) != nil {
				fmt.Print("OUTPUT_FAILED")
				os.Exit(1)
			}
		}
		d, e := consent.PromptFor(os.Getenv("SYT_P05_NATIVE_LANGUAGE"))(ctx)
		if before != nil {
			after, err := term.GetState(int(os.Stdin.Fd()))
			if err != nil || !reflect.DeepEqual(before, after) {
				fmt.Print("MODE_FAILED")
				os.Exit(1)
			}
			if runtime.GOOS == "darwin" {
				fmt.Printf("MODE_PENDING baseline=%t roundtrip=%t final=%t\r\n", pendingBefore, nativeDarwinLflag(before)&0x20000000 != 0, nativeDarwinLflag(after)&0x20000000 != 0)
			}
			if _, err := os.Stdin.Stat(); err != nil {
				fmt.Print("STDIN_FAILED")
				os.Exit(1)
			}
		}
		if e != nil || d != consent.Yes {
			fmt.Print("DENIED")
			os.Exit(3)
		}
		fmt.Print("APPROVED")
		os.Exit(0)
	}
	for _, tc := range []struct {
		name, lang, input string
		yes               bool
	}{
		// Enter on the initial selection is YES (user decision 2026-12-04).
		{"empty-default-YES", "en", "\r", true},
		{"EOF", "en", "\x04", false},
		{"cancel", "zh-CN", "\x03", false},
		// One toggle selects NO; text keys are not choices.
		{"No", "zh-CN", consentRight + "n\r", false},
		{"Yes", "en", consentRight + consentLeft + "\r", true},
		{"Chinese-Yes", "zh-CN", "ll\r", true},
		{"non-key-pending-context-cancel", "en", "", false},
		{"unsupported-Unicode-ignored-enter-keeps-YES", "zh-CN", "雪\r", true},
		// Typed words are ignored, and q still refuses.
		{"typed-words-ignored-q-refuses", "en", "yyyyyyyyy yes q", false},
		{"escape", "zh-CN", "\x1b", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SYT_P05_NATIVE_CONSENT_HELPER", "1")
			t.Setenv("SYT_P05_NATIVE_LANGUAGE", tc.lang)
			if tc.name == "non-key-pending-context-cancel" {
				t.Setenv("SYT_P05_NATIVE_CANCEL_WAIT", "1")
			} else {
				t.Setenv("SYT_P05_NATIVE_CANCEL_WAIT", "")
			}
			r, e := process.New(options(t))
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			h, e := r.Start(ctx, process.Request{Command: nativeSelfCommand(t, "TestP05NativeConsent"), Terminal: &process.Terminal{Name: "xterm", Columns: 120, Rows: 24}})
			if e != nil {
				t.Fatal(e)
			}
			defer func() {
				closed := h.Close()
				if closed.CleanupErr != nil {
					t.Error("owned console helper cleanup failed")
				}
			}()
			input, out := io.Pipe()
			defer input.Close()
			defer out.Close()
			w := &consentReadyWriter{ready: make(chan struct{})}
			done := make(chan process.Result, 1)
			go func() {
				done <- h.RunStreams(input, w, io.Discard, func() { input.Close(); out.Close() }, func(process.Result) { input.Close(); out.Close() })
			}()
			select {
			case <-w.ready:
			case <-ctx.Done():
				t.Fatal("real terminal prompt absent")
			case result := <-done:
				_ = result
				t.Fatal("helper ended before real prompt")
			}
			if _, e = io.WriteString(out, tc.input); e != nil {
				t.Fatal(e)
			}
			select {
			case result := <-done:
				if result.Err != nil || result.CleanupErr != nil {
					t.Fatal("console helper stream or cleanup failed")
				}
				text := w.String()
				if !strings.Contains(text, "ASCII 中文 雪 Ω") {
					t.Fatal("local Unicode output absent")
				}
				if runtime.GOOS == "darwin" {
					if !strings.Contains(text, "roundtrip=true final=true") {
						t.Fatal("independent canonical pending transition absent")
					}
					if tc.name == "empty" {
						t.Logf("P05_MODE pending_baseline=%t pending_roundtrip=true pending_final=true", strings.Contains(text, "baseline=true"))
					}
				}
				if tc.yes {
					if !result.HasExit || result.Exit != 0 || !strings.Contains(text, "APPROVED") {
						t.Fatalf("explicit Yes result mismatch has_exit=%t exit=%d approved=%t mode_failed=%t stdin_failed=%t", result.HasExit, result.Exit, strings.Contains(text, "APPROVED"), strings.Contains(text, "MODE_FAILED"), strings.Contains(text, "STDIN_FAILED"))
					}
				} else if !result.HasExit || result.Exit != 3 || strings.Contains(text, "APPROVED") || !strings.Contains(text, "DENIED") {
					t.Fatalf("default/refused result mismatch has_exit=%t exit=%d denied=%t mode_failed=%t stdin_failed=%t", result.HasExit, result.Exit, strings.Contains(text, "DENIED"), strings.Contains(text, "MODE_FAILED"), strings.Contains(text, "STDIN_FAILED"))
				}
				if tc.lang == "zh-CN" && !strings.Contains(text, "允许远程协助") {
					t.Fatal("Chinese prompt missing")
				}
			case <-ctx.Done():
				t.Fatal("terminal decision did not join")
			}
		})
	}
	t.Run("nonTTY-denied", p05RedirectAbsent)
	p05RedirectTests(t)
}

func nativeDarwinTermios(state *term.State) reflect.Value {
	v := reflect.ValueOf(state).Elem()
	for v.Kind() == reflect.Struct && v.NumField() == 1 {
		v = v.Field(0)
	}
	return v
}
func nativeDarwinLflag(state *term.State) uint64 {
	return nativeDarwinTermios(state).FieldByName("Lflag").Uint()
}

// Only the independently measured canonical restore transition may add PENDIN;
// raw mode, echo/signal changes, and all other terminal fields are rejected.
func nativeDarwinCanonicalRestored(initial, restored *term.State) bool {
	if initial == nil || restored == nil {
		return false
	}
	a, b := nativeDarwinTermios(initial), nativeDarwinTermios(restored)
	for i := 0; i < a.NumField(); i++ {
		if a.Type().Field(i).Name == "Lflag" {
			if b.Field(i).Uint() != a.Field(i).Uint()|uint64(0x20000000) {
				return false
			}
		} else if !a.Field(i).Equal(b.Field(i)) {
			return false
		}
	}
	return true
}

// Deliberately corrupt copies of the opaque term.State fixture, never OS state.
// Individual echo/signal/canonical/control-character changes and missing PENDIN
// must not be hidden by the independent canonical-transition comparison.
func nativeDarwinRejectsModeMutation(initial, restored *term.State) bool {
	for _, mutation := range []struct {
		field string
		bit   uint64
	}{
		{"Lflag", 0x8}, {"Lflag", 0x80}, {"Lflag", 0x100}, {"Lflag", 0x20000000}, {"Cc", 1},
	} {
		changed := *restored
		field := nativeDarwinTermios(&changed).FieldByName(mutation.field)
		if mutation.field == "Cc" {
			field = field.Index(0)
		}
		writable := reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
		writable.SetUint(field.Uint() ^ mutation.bit)
		if nativeDarwinCanonicalRestored(initial, &changed) {
			return false
		}
	}
	return true
}
