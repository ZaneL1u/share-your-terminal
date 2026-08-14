//go:build !windows

package controller

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestP02UnixOwnedGroupHasNoRunningDescendant(t *testing.T) {
	ps, e := exec.LookPath("ps")
	if e != nil {
		t.Fatal("required native process-status tool missing")
	}
	cmd := exec.Command("/bin/sh", "-c", `sleep 60 & printf '%s\n' "$!"; wait`)
	output, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	stop, start, e := subprocess(cmd)
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	if e = start(); e != nil {
		t.Fatal(e)
	}
	_ = output.(*os.File).SetReadDeadline(time.Now().Add(3 * time.Second))
	line, e := bufio.NewReader(output).ReadString('\n')
	if e != nil {
		_ = stop()
		_ = cmd.Wait()
		t.Fatal(e)
	}
	pid, e := strconv.Atoi(strings.TrimSpace(line))
	if e != nil || pid < 1 {
		_ = stop()
		_ = cmd.Wait()
		t.Fatal("invalid owned child pid")
	}
	if _, e = exec.Command(ps, "-o", "stat=", "-p", strconv.Itoa(pid)).Output(); e != nil {
		_ = stop()
		_ = cmd.Wait()
		t.Fatal("owned child status probe failed")
	}
	if e = stop(); e != nil {
		_ = cmd.Wait()
		t.Fatal(e)
	}
	_ = cmd.Wait()
	deadline := time.Now().Add(time.Second)
	for {
		raw, e := exec.Command(ps, "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
		state := strings.TrimSpace(string(raw))
		if e != nil && len(raw) == 0 {
			return
		}
		if strings.HasPrefix(state, "Z") {
			return
		} // terminated, not claimed reaped by us
		if time.Now().After(deadline) {
			t.Fatal("owned group descendant still running")
		}
		time.Sleep(time.Millisecond)
	}
}

// A normally exiting parent must not strand a child, and wait must preserve its
// status while holding the parent PID through group termination.
func TestP02UnixExitedLeaderCleanup(t *testing.T) {
	for trial := 0; trial < 20; trial++ {
		cmd := exec.Command("/bin/sh", "-c", `sleep 60 & printf '%s\n' "$!"; exit 23`)
		output, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		stop, wait, err := StartOpenSSH(cmd)
		if err != nil {
			t.Fatal(err)
		}
		line, readErr := bufio.NewReader(output).ReadString('\n')
		if readErr != nil {
			stop()
			wait()
			t.Fatal(readErr)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil || pid < 1 {
			stop()
			wait()
			t.Fatal("invalid owned child pid")
		}
		err = wait()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 23 {
			t.Fatalf("lost parent exit status: %v", err)
		}
		if err = stop(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for {
			raw, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
			if (err != nil && len(raw) == 0) || strings.HasPrefix(strings.TrimSpace(string(raw)), "Z") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("owned descendant still running after parent exit")
			}
			time.Sleep(time.Millisecond)
		}
	}
}

func TestP02UnixOwnedStartFailure(t *testing.T) {
	cmd := exec.Command("/nonexistent-syt-client")
	if _, _, err := StartOpenSSH(cmd); err == nil {
		t.Fatal("missing executable started")
	}
}
