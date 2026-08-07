//go:build !windows

package consent_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/creack/pty"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func redirectFDCount() int {
	n := 0
	for fd := 0; fd < 1024; fd++ {
		if _, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); e == nil {
			n++
		}
	}
	return n
}

func TestLocalRedirectedTerminal(t *testing.T) {
	if os.Getenv("SYT_CONSENT_REDIRECT_CHILD") == "1" {
		in, out, errout := os.Stdin, os.Stdout, os.Stderr
		if term.IsTerminal(int(in.Fd())) || term.IsTerminal(int(out.Fd())) || term.IsTerminal(int(errout.Fd())) {
			os.Exit(90)
		}
		tty, e := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if e != nil || !term.IsTerminal(int(tty.Fd())) {
			os.Exit(91)
		}
		before, e := term.GetState(int(tty.Fd()))
		if e != nil {
			os.Exit(92)
		}
		name := os.Getenv("SYT_CONSENT_REDIRECT_CASE")
		parent := context.Background()
		if name == "signal" {
			// Like syt, a shutdown signal cancels the context; the selector
			// must restore the terminal before the process exits.
			var stop context.CancelFunc
			parent, stop = signal.NotifyContext(parent, syscall.SIGTERM)
			defer stop()
		}
		count := redirectFDCount()
		ctx, cancel := context.WithTimeout(parent, 2*time.Second)
		defer cancel()
		var accepted bool
		switch name {
		case "output":
			e = consent.WriteLocal(ctx, []byte("LOCAL-ONLY ASCII 中文 雪 Ω"))
		case "hidden":
			var b []byte
			b, e = consent.LocalInput(ctx, "HIDDEN-READY", true, 64)
			if string(b) != "synthetic-invitation" {
				os.Exit(93)
			}
		default:
			if name == "pending-context-cancel" {
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}

			var d consent.Decision
			d, e = consent.PromptFor(os.Getenv("SYT_CONSENT_REDIRECT_LANGUAGE"))(ctx)
			accepted = e == nil && d == consent.Yes
		}
		wanted := strings.HasSuffix(name, "Yes")
		negativeError := name == "EOF" || name == "cancel" || name == "escape" || name == "input-bound" || name == "pending-context-cancel" || name == "q" || name == "signal"
		if name != "hidden" && name != "output" && (e != nil) != negativeError {
			os.Exit(99)
		}
		if accepted != wanted || ((name == "output" || name == "hidden") && e != nil) {
			os.Exit(94)
		}
		after, e := term.GetState(int(tty.Fd()))
		if e != nil || !reflect.DeepEqual(before, after) {
			os.Exit(95)
		}
		if redirectFDCount() != count || os.Stdin != in || os.Stdout != out || os.Stderr != errout {
			os.Exit(96)
		}
		raw, e := io.ReadAll(in)
		if e != nil || string(raw) != "forged-pipe-yes\n" {
			os.Exit(97)
		}
		for _, f := range []*os.File{in, out, errout} {
			if _, e := f.Stat(); e != nil {
				os.Exit(98)
			}
		}
		fmt.Fprint(out, "EXACT-OUT")
		fmt.Fprint(errout, "EXACT-ERR")
		os.Exit(19)
	}
	completed := []string{}
	for _, tc := range []struct{ name, lang, input string }{
		// Consent is key input: Enter commits the current choice (initially YES),
		// and typed y/yes is not consent.
		{"en-default-Yes", "en", "\r"}, {"zh-CN-default-Yes", "zh-CN", "\r"}, {"en-No", "en", "\x1b[C\r"}, {"zh-CN-No", "zh-CN", "l\r"}, {"en-Yes", "en", "\x1b[C\x1b[D\r"}, {"zh-CN-Yes", "zh-CN", "yes\r"},
		{"EOF", "en", "\x04"}, {"cancel", "en", "\x1b[C\x03"}, {"escape", "en", "\x1b[C\x1b"}, {"input-bound", "en", strings.Repeat("y", 4097)}, {"pending-context-cancel", "en", ""}, {"hidden", "en", "synthetic-invitation\r"}, {"output", "en", ""},
		{"q", "zh-CN", "\tq"}, {"signal", "en", ""},
	} {
		asserted := false
		if t.Run(tc.name, func(t *testing.T) {
			master, slave, e := pty.Open()
			if e != nil {
				t.Fatal(e)
			}
			defer master.Close()
			defer slave.Close()
			state, e := term.MakeRaw(int(slave.Fd()))
			if e != nil {
				t.Fatal(e)
			}
			if e = term.Restore(int(slave.Fd()), state); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLocalRedirectedTerminal$")
			cmd.Env = append(os.Environ(), "SYT_CONSENT_REDIRECT_CHILD=1", "SYT_CONSENT_REDIRECT_CASE="+tc.name, "SYT_CONSENT_REDIRECT_LANGUAGE="+tc.lang)
			cmd.Stdin = strings.NewReader("forged-pipe-yes\n")
			var out, errout bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &errout
			cmd.ExtraFiles = []*os.File{slave}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			finished := make(chan error, 1)
			childExited := make(chan struct{})
			go func() { e := cmd.Wait(); close(childExited); finished <- e }()
			// Read only bounded terminal bytes privately; no terminal input/output enters evidence.
			ready := make(chan struct{})
			type terminalResult struct {
				data  []byte
				valid bool
			}
			terminal := make(chan terminalResult, 1)
			stopRead := make(chan struct{})
			go func() {
				var all []byte
				signaled := false
				fd := int(master.Fd())
				if fd < 0 || fd >= 1024 {
					terminal <- terminalResult{}
					return
				}
				stopping := false
				for {
					var set unix.FdSet
					set.Set(fd)
					wait := unix.NsecToTimeval((20 * time.Millisecond).Nanoseconds())
					n, e := unix.Select(fd+1, &set, nil, nil, &wait)
					if e == unix.EINTR {
						continue
					}
					if e != nil {
						break
					}
					if n > 0 {
						b := make([]byte, 512)
						n, e := unix.Read(fd, b)
						if e == unix.EINTR || e == unix.EAGAIN {
							continue
						}
						if n == 0 && e == nil {
							terminal <- terminalResult{all, true}
							return
						}
						if n > 0 {
							if len(all)+n > 8192 {
								break
							}
							all = append(all, b[:n]...)
						}
						if e != nil {
							if e == unix.EIO {
								select {
								case <-childExited:
									terminal <- terminalResult{all, true}
									return
								case <-ctx.Done():
								}
							}
							break
						}
					}
					if stopping && n == 0 {
						terminal <- terminalResult{all, true}
						return
					}
					if !signaled && (bytes.Contains(all, []byte("YES ]")) || bytes.Contains(all, []byte("HIDDEN-READY")) || bytes.Contains(all, []byte("LOCAL-ONLY ASCII 中文 雪 Ω"))) {
						close(ready)
						signaled = true
					}
					select {
					case <-stopRead:
						stopping = true
					default:
					}
				}
				terminal <- terminalResult{all, false}
			}()
			select {
			case <-ready:
			case <-ctx.Done():
				t.Fatal("independent terminal prompt absent")
			}
			if tc.name == "signal" {
				if e = cmd.Process.Signal(syscall.SIGTERM); e != nil {
					t.Fatal(e)
				}
			} else if _, e = io.WriteString(master, tc.input); e != nil {
				t.Fatal(e)
			}
			select {
			case e = <-finished:
			case <-ctx.Done():
				_ = cmd.Process.Kill()
				select {
				case <-finished:
				case <-time.After(time.Second):
				}
				t.Fatal("child did not join")
			}
			close(stopRead)
			capture := <-terminal
			if !capture.valid {
				t.Fatal("terminal read failed or exceeded bound")
			}
			observed := capture.data
			exit, ok := e.(*exec.ExitError)
			if !ok || exit.ExitCode() != 19 || out.String() != "EXACT-OUT" || errout.String() != "EXACT-ERR" {
				t.Fatalf("redirected exact stream result mismatch exit=%v", e)
			}
			if tc.name == "hidden" && bytes.Contains(observed, []byte("synthetic-invitation")) {
				t.Fatal("hidden input echoed")
			}
			asserted = true
		}) && asserted && tc.name != "q" && tc.name != "signal" {
			// The native proof keeps its frozen case list; q and signal are
			// additional selector paths.
			completed = append(completed, tc.name)
		}
	}
	if !t.Failed() {
		writeUnixRedirectUnitProof(t, completed)
	}
}

func writeUnixRedirectUnitProof(t *testing.T, cases []string) {
	t.Helper()
	bin := os.Getenv("SYT_NATIVE_BIN_DIR")
	if bin == "" {
		return
	}
	type source struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}
	entries, e := os.ReadDir(".")
	if e != nil {
		t.Fatal("unit source absent")
	}
	files := []source{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		b, e := os.ReadFile(entry.Name())
		if e != nil {
			t.Fatal("unit source read failed")
		}
		hash := sha256.Sum256(b)
		files = append(files, source{"internal/consent/" + entry.Name(), hex.EncodeToString(hash[:])})
	}
	raw, e := json.Marshal(files)
	if e != nil {
		t.Fatal("unit source encoding failed")
	}
	hash := sha256.Sum256(raw)
	proof := struct {
		SchemaVersion int      `json:"schema_version"`
		OS            string   `json:"os"`
		SourceSHA256  string   `json:"source_sha256"`
		Cases         []string `json:"cases"`
		Completed     bool     `json:"completed"`
	}{1, runtime.GOOS, hex.EncodeToString(hash[:]), cases, true}
	raw, e = json.Marshal(proof)
	if e != nil || !filepath.IsAbs(bin) {
		t.Fatal("unit proof destination invalid")
	}
	f, e := os.OpenFile(filepath.Join(bin, "p05-consent-unix.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal("unit proof create failed")
	}
	n, e := f.Write(raw)
	closed := f.Close()
	if e != nil || n != len(raw) || closed != nil {
		t.Fatal("unit proof write failed")
	}
}
