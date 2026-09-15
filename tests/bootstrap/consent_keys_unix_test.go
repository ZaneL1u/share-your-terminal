//go:build !windows

package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/creack/pty"
	"golang.org/x/term"
)

// TestP09PipedLaunchConsentKeys models `curl ... | sh`: stdin is a pipe that
// already holds a forged "yes" and then EOF, while the user answers with keys
// on the controlling terminal. Only the terminal keys decide; stdin is never
// read, and the terminal mode is restored on every path.
func TestP09PipedLaunchConsentKeys(t *testing.T) {
	if lang := os.Getenv("SYT_P09_CONSENT_KEYS_CHILD"); lang != "" {
		os.Exit(p09ConsentKeysChild(lang))
	}
	for _, tc := range []struct {
		name, lang, keys string
		want             string
	}{
		{"enter-keeps-default-Yes", "en", "\r", "GRANTED"},
		{"zh-CN-enter-keeps-default-Yes", "zh-CN", "\r", "GRANTED"},
		{"right-enter-denies", "en", "\x1b[C\r", "DENIED"},
		{"zh-CN-tab-enter-denies", "zh-CN", "\t\r", "DENIED"},
		{"typed-yes-ignored-enter-grants", "en", "yes\r", "GRANTED"},
		{"escape-denies", "en", "\x1b[C\x1b", "DENIED"},
		{"q-denies", "en", "\x1b[Cq", "DENIED"},
		{"ctrl-c-denies", "en", "\x1b[C\x03", "DENIED"},
		{"ctrl-d-denies", "en", "\x1b[C\x04", "DENIED"},
		{"q-without-change-denies", "en", "q", "DENIED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, slave, err := pty.Open()
			if err != nil {
				t.Skip("pseudo-terminal unavailable:", err)
			}
			defer master.Close()
			defer slave.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestP09PipedLaunchConsentKeys$")
			cmd.WaitDelay = 2 * time.Second
			cmd.Env = append(os.Environ(), "SYT_P09_CONSENT_KEYS_CHILD="+tc.lang)
			cmd.Stdin = strings.NewReader("yes\n")
			var stdout, stderr p05ConsentBoundedOutput
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			cmd.ExtraFiles = []*os.File{slave}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var shown bytes.Buffer
			go func() {
				b := make([]byte, 512)
				for {
					n, e := master.Read(b)
					mu.Lock()
					shown.Write(b[:n])
					mu.Unlock()
					if e != nil {
						return
					}
				}
			}()
			ready := func() bool {
				mu.Lock()
				defer mu.Unlock()
				return bytes.Contains(shown.Bytes(), []byte("YES ]"))
			}
			for !ready() {
				if ctx.Err() != nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					t.Fatal("selector never appeared on the terminal")
				}
				time.Sleep(5 * time.Millisecond)
			}
			if _, err = io.WriteString(master, tc.keys); err != nil {
				t.Fatal(err)
			}
			err = cmd.Wait()
			var exit *exec.ExitError
			if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 3 || stdout.String() != tc.want+"\n" || stderr.Len() != 0 {
				t.Fatalf("piped launch consent: err=%v stdout=%q stderr=%q", err, stdout.String(), stderr.String())
			}
		})
	}
}

func p09ConsentKeysChild(lang string) int {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return 91
	}
	defer tty.Close()
	before, err := term.GetState(int(tty.Fd()))
	if err != nil {
		return 92
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	grant, err := consent.Request(ctx, false, consent.PromptFor(lang))
	result := "DENIED"
	if err == nil && grant.Check() == nil {
		result = "GRANTED"
	}
	grant.Revoke()
	if ctx.Err() != nil {
		return 93
	}
	after, err := term.GetState(int(tty.Fd()))
	if err != nil || !reflect.DeepEqual(before, after) {
		return 94
	}
	// The forged pipe stays unread: consent never consumed process stdin.
	forged, err := io.ReadAll(io.LimitReader(os.Stdin, 16))
	if err != nil || string(forged) != "yes\n" {
		return 95
	}
	_, _ = io.WriteString(os.Stdout, result+"\n")
	return 3
}
