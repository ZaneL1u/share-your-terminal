package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

func TestNativeFrameWindows(t *testing.T) {
	const marker = "FRAME-EXECUTED-ONCE"
	source := []byte("[Console]::Out.Write('" + marker + "');[Console]::Error.Write('FRAME-STDERR');exit 37")
	for _, name := range []string{"open-stdin-no-eof", "changed-bytes", "truncated-eof", "matching-digest-invalid-utf8"} {
		t.Run(name, func(t *testing.T) {
			payload := append([]byte(nil), source...)
			declared := source
			switch name {
			case "changed-bytes":
				payload[0] = '!'
			case "truncated-eof":
				payload = payload[:len(payload)-1]
			case "matching-digest-invalid-utf8":
				payload = append(payload, 255)
				declared = payload
			}
			wrapper, e := framedMetadata(len(declared), digest(declared))
			if e != nil {
				t.Fatal(e)
			}
			if len(wrapper) > 4096 {
				t.Fatal("argv metadata exceeded existing bound")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", wrapper)
			cmd.Env = environment()
			input, writer, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer input.Close()
			defer writer.Close()
			// A real inherited pipe, not an exec copy goroutine that would demand EOF.
			cmd.Stdin = input
			var out, stderr bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &stderr
			stop, wait, e := controller.StartOpenSSH(cmd)
			if e != nil {
				t.Fatal(e)
			}
			_ = input.Close()
			written, writeErr := writer.Write(payload)
			if name != "open-stdin-no-eof" {
				writeErr = errors.Join(writeErr, writer.Close())
			}
			waitErr := wait()
			stopErr := stop()
			if writeErr != nil || written != len(payload) || ctx.Err() != nil || stopErr != nil {
				t.Fatal("actual process/pipes/Job failed to join")
			}
			var exit *exec.ExitError
			if !errors.As(waitErr, &exit) {
				t.Fatalf("missing exact native exit: %v", waitErr)
			}
			if name == "open-stdin-no-eof" {
				if exit.ExitCode() != 37 || out.String() != marker || strings.Count(out.String(), marker) != 1 || stderr.String() != "FRAME-STDERR" {
					t.Fatal("complete frame did not execute once before EOF")
				}
			} else if exit.ExitCode() != 4 || strings.Count(out.String(), marker) != 0 || out.Len() != 0 || stderr.Len() != 0 {
				t.Fatal("invalid frame executed or lost rejection status")
			}
		})
	}
}

func TestNativePowerShellFrameRejection(t *testing.T) {
	script := []byte("[Console]::WriteLine('FRAME-EXECUTED');exit 0")
	for _, tc := range []struct {
		name  string
		input []byte
		size  int
		sha   string
	}{{"valid", script, len(script), digest(script)}, {"tampered", append([]byte("X"), script[1:]...), len(script), digest(script)}, {"truncated", script[:len(script)-1], len(script), digest(script)}, {"matching-hash-invalid-utf8", []byte{255}, 1, digest([]byte{255})}} {
		t.Run(tc.name, func(t *testing.T) {
			wrapper, e := framedMetadata(tc.size, tc.sha)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", wrapper)
			cmd.Env = environment()
			cmd.Stdin = bytes.NewReader(tc.input)
			raw, e := cmd.CombinedOutput()
			marker := strings.Contains(string(raw), "FRAME-EXECUTED")
			if tc.name == "valid" {
				if e != nil || !marker {
					t.Fatal("valid frame not executed")
				}
			} else {
				exit, ok := e.(*exec.ExitError)
				if !ok || exit.ExitCode() != 4 || marker {
					t.Fatal("invalid frame reached execution or wrong rejection")
				}
			}
		})
	}
}
