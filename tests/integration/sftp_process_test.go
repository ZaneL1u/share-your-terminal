package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

const p04ProcessGuard = "SYT_INTERNAL_P04_CHILD"
const p04ProcessMode = "SYT_INTERNAL_P04_MODE"
const p04ProcessLimit = 1 << 20
const p04LargeSelector = "^TestP04SFTPTransfer$/^real-0-and-1GiB-two-way$"

// The credential is registered first and therefore runs after the original
// body's LIFO cleanup stack. It cannot certify a failed or skipped body.
func p04Child(t *testing.T, mode string) bool {
	t.Helper()
	token, present := os.LookupEnv(p04ProcessGuard)
	childMode, modePresent := os.LookupEnv(p04ProcessMode)
	if !present && !modePresent {
		return false
	}
	if !present || !modePresent || len(token) != 64 || childMode != mode {
		t.Fatal("invalid inherited large-transfer guard")
	}
	if raw, e := hex.DecodeString(token); e != nil || len(raw) != 32 {
		t.Fatal("invalid child credential")
	}
	challenge, e := io.ReadAll(io.LimitReader(os.Stdin, 65))
	if e != nil || string(challenge) != token {
		t.Fatal("stale child guard")
	}
	t.Cleanup(func() {
		if !t.Failed() && !t.Skipped() {
			fmt.Printf("\nP04-CLOSED:%s\n", token)
		}
	})
	return true
}

type p04ProcessOutput struct {
	sync.Mutex
	data          bytes.Buffer
	overflow      bool
	cancel        context.CancelFunc
	cancelOnReady bool
}

func (w *p04ProcessOutput) Write(b []byte) (int, error) {
	w.Lock()
	defer w.Unlock()
	if len(b) > p04ProcessLimit-w.data.Len() {
		w.overflow = true
		w.cancel()
		return 0, errors.New("large-transfer output bound")
	}
	n, e := w.data.Write(b)
	if w.cancelOnReady && strings.Contains(w.data.String(), "P04-BLOCKED\n") {
		w.cancel()
	}
	return n, e
}

func p04Process(ctx context.Context, executable, selector, mode string) error {
	for _, key := range []string{p04ProcessGuard, p04ProcessMode} {
		if _, exists := os.LookupEnv(key); exists {
			return errors.New("inherited large-transfer guard")
		}
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) <= 0 {
		return errors.New("parent deadline unavailable")
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	token := hex.EncodeToString(nonce[:])
	// The testing watchdog itself inherits the remaining parent budget. Context
	// cancellation also stops the owned group/Job; neither creates a fresh 10m.
	cmd := exec.CommandContext(child, executable, "-test.run="+selector, "-test.timeout="+time.Until(deadline).String())
	cmd.Env = append(os.Environ(), p04ProcessGuard+"="+token, p04ProcessMode+"="+mode)
	cmd.Stdin = strings.NewReader(token)
	output := &p04ProcessOutput{cancel: cancel, cancelOnReady: mode == "cancel"}
	cmd.Stdout = output
	cmd.Stderr = output
	stop, wait, err := controller.StartOpenSSH(cmd)
	if err != nil {
		return errors.New("large-transfer child start failed")
	}
	err = errors.Join(wait(), stop(), child.Err())
	output.Lock()
	defer output.Unlock()
	raw := output.data.String()
	credential := "\nP04-CLOSED:" + token + "\n"
	if mode == "cleanup" && strings.Count(raw, "P04-CLEANED\n") != 1 {
		return errors.New("cleanup did not run")
	}
	if err != nil || output.overflow || strings.Count(raw, credential) != 1 || strings.Contains(raw, "--- SKIP:") || strings.Contains(raw, "--- FAIL:") || !strings.HasSuffix(raw, "PASS\n") {
		return errors.New("large-transfer child did not complete and join")
	}
	return nil
}

func p04ParentContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	deadline, ok := t.Deadline()
	if !ok {
		t.Fatal("large-transfer test requires parent deadline")
	}
	return context.WithDeadline(context.Background(), deadline)
}

func TestP04LargeTransferProcess(t *testing.T) {
	// These are actual executions of this same test binary, including negative
	// cases. No fake starter, replacement executable, or PASS-text fixture.
	if mode := os.Getenv(p04ProcessMode); mode != "" {
		if !p04Child(t, mode) {
			t.Fatal("missing child guard")
		}
		switch mode {
		case "normal":
		case "cleanup":
			t.Cleanup(func() { fmt.Print("P04-CLEANED\n") })
		case "cleanup-failure":
			t.Cleanup(func() { t.Error("intentional cleanup failure") })
		case "incomplete":
			fmt.Printf("\nP04-CLOSED:%s", os.Getenv(p04ProcessGuard))
			os.Exit(0)
		case "failure":
			t.Fatal("intentional child assertion failure")
		case "skip":
			t.Skip("intentional child skip")
		case "missing":
			os.Exit(0)
		case "duplicate":
			fmt.Printf("\nP04-CLOSED:%s\n", os.Getenv(p04ProcessGuard))
		case "overflow":
			_, _ = os.Stdout.Write(bytes.Repeat([]byte{'x'}, p04ProcessLimit+1))
		case "boundary":
			_, _ = os.Stdout.Write(bytes.Repeat([]byte{'x'}, p04ProcessLimit-82))
		case "cancel", "deadline":
			fmt.Print("P04-BLOCKED\n")
			// Block on an actual OS pipe, with no timing assumptions or busy loop.
			r, w, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			defer w.Close()
			_, _ = r.Read(make([]byte, 1))
		default:
			t.Fatal("unknown process fixture")
		}
		return
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"normal", "failure", "skip", "missing", "duplicate", "incomplete", "cleanup", "cleanup-failure", "overflow", "boundary", "zero-match", "start-failure", "cancel", "remaining-parent-deadline"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := p04ParentContext(t)
			defer cancel()
			selector := "^TestP04LargeTransferProcess$"
			program := exe
			childMode := mode
			if mode == "zero-match" {
				selector = "^TestP04DoesNotExist$"
			}
			if mode == "start-failure" {
				program = exe + "-missing"
			}
			if mode == "remaining-parent-deadline" {
				ctx, cancel = context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				childMode = "deadline"
			}

			err := p04Process(ctx, program, selector, childMode)
			wantPass := mode == "normal" || mode == "boundary" || mode == "cleanup"
			if (err == nil) != wantPass {
				t.Fatalf("process %s unexpected result: %v", mode, err)
			}
		})
	}
	t.Run("inherited-guard", func(t *testing.T) {
		t.Setenv(p04ProcessGuard, strings.Repeat("a", 64))
		ctx, cancel := p04ParentContext(t)
		defer cancel()
		if p04Process(ctx, exe, "^TestP04LargeTransferProcess$", "normal") == nil {
			t.Fatal("inherited guard accepted")
		}
	})
	t.Run("stale-guard", func(t *testing.T) {
		ctx, cancel := p04ParentContext(t)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestP04LargeTransferProcess$", "-test.timeout="+strconv.FormatInt(int64(time.Until(mustP04Deadline(t))), 10)+"ns")
		cmd.Env = append(os.Environ(), p04ProcessGuard+"="+strings.Repeat("a", 64), p04ProcessMode+"=normal")
		cmd.Stdin = strings.NewReader("stale")
		var b bytes.Buffer
		cmd.Stdout = &b
		cmd.Stderr = &b
		stop, wait, e := controller.StartOpenSSH(cmd)
		if e != nil {
			t.Fatal(e)
		}
		if e = errors.Join(wait(), stop()); e == nil || !strings.Contains(b.String(), "stale child guard") {
			t.Fatal("stale guard did not fail in actual child")
		}
	})
}
func mustP04Deadline(t *testing.T) time.Time {
	d, ok := t.Deadline()
	if !ok {
		t.Fatal("deadline missing")
	}
	return d
}
