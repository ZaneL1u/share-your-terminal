//go:build darwin || linux

package contract_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/creack/pty"
)

// TestP09ConsentKeySelector is the public contract of the local selector
// (FR-005/FR-006): initial No, Enter commits the current choice, toggles move
// it, and Esc/q/Ctrl-C/Ctrl-D refuse. Only a terminal Yes admits a session.
func TestP09ConsentKeySelector(t *testing.T) {
	if os.Getenv("SYT_P09_CONTRACT_KEYS_CHILD") == "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		grant, err := consent.Request(ctx, false, consent.PromptFor("en"))
		admitted := false
		if s, e := lifecycle.Admit(ctx, grant); e == nil {
			admitted = true
			s.Stop()
		}
		grant.Revoke()
		if (err == nil) != admitted || ctx.Err() != nil {
			os.Exit(90)
		}
		if admitted {
			_, _ = io.WriteString(os.Stdout, "ADMITTED\n")
		} else {
			_, _ = io.WriteString(os.Stdout, "REFUSED\n")
		}
		os.Exit(0)
	}
	for _, tc := range []struct{ name, keys, want string }{
		// YES is the initial choice (user decision 2026-12-04): Enter alone admits,
		// one toggle refuses, and every refusal key still refuses.
		{"enter-without-change", "\r", "ADMITTED"},
		{"right-enter", "\x1b[C\r", "REFUSED"},
		{"left-enter", "\x1b[D\r", "REFUSED"},
		{"h-enter", "h\r", "REFUSED"},
		{"l-enter", "l\r", "REFUSED"},
		{"tab-enter", "\t\r", "REFUSED"},
		{"toggle-twice-enter", "l\t\r", "ADMITTED"},
		{"esc", "l\x1b", "REFUSED"},
		{"q", "lq", "REFUSED"},
		{"ctrl-c", "l\x03", "REFUSED"},
		{"ctrl-d", "l\x04", "REFUSED"},
		{"typed-y-ignored-enter-keeps-default", "y\r", "ADMITTED"},
		{"esc-without-change", "\x1b", "REFUSED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := runConsentKeysChild(t, tc.keys); got != tc.want+"\n" {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("no-terminal", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestP09ConsentKeySelector$")
		cmd.Env = append(os.Environ(), "SYT_P09_CONTRACT_KEYS_CHILD=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.Stdin = strings.NewReader("yes\n")
		out, err := cmd.Output()
		if err != nil || string(out) != "REFUSED\n" || ctx.Err() != nil {
			t.Fatalf("no terminal: %v %q", err, out)
		}
	})
}

func runConsentKeysChild(t *testing.T, keys string) string {
	t.Helper()
	master, slave, err := pty.Open()
	if err != nil {
		t.Skip("pseudo-terminal unavailable:", err)
	}
	defer master.Close()
	defer slave.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestP09ConsentKeySelector$")
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = append(os.Environ(), "SYT_P09_CONTRACT_KEYS_CHILD=1")
	cmd.Stdin = strings.NewReader("yes\n")
	var stdout, stderr bytes.Buffer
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
	for {
		mu.Lock()
		ready := bytes.Contains(shown.Bytes(), []byte("[ YES ]"))
		mu.Unlock()
		if ready {
			break
		}
		if ctx.Err() != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatal("selector never appeared")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err = io.WriteString(master, keys); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) || err != nil || stderr.Len() != 0 {
		t.Fatalf("child: %v %q", err, stderr.String())
	}
	return stdout.String()
}
