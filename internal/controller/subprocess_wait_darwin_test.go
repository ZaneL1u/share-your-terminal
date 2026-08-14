package controller

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestP02DarwinZombieOnlyGroup(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "exit 23")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	joined := false
	defer func() {
		if !joined {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		p, err := unix.SysctlKinfoProc("kern.proc.pid", cmd.Process.Pid)
		if err != nil {
			t.Fatal(err)
		}
		if p.Proc.P_stat == 5 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("owned child did not reach zombie state")
		}
		time.Sleep(time.Millisecond)
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != syscall.EPERM {
		t.Fatalf("native zombie-only killpg result: %v; expected EPERM", err)
	}
	// Registration after exit must still observe our unreaped child. This also
	// verifies that cleanup leaves the original status available to Cmd.Wait.
	wait, err := prepareSubprocessWait(cmd, func() error { return terminateOwnedGroup(cmd.Process.Pid) })
	if err != nil {
		t.Fatal(err)
	}
	err = wait()
	joined = true
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 23 {
		t.Fatalf("lost original exit status: %v", err)
	}
}

func TestP02DarwinGroupCleanupFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		signal  error
		stopped bool
		inquiry error
		want    bool
	}{
		{"zombies", syscall.EPERM, true, nil, true},
		{"live-denied", syscall.EPERM, false, nil, false},
		{"inquiry-failed", syscall.EPERM, false, syscall.EACCES, false},
		{"successful-kill-inquiry-failed", nil, false, syscall.EIO, false},
		{"missing-but-inquiry-failed", syscall.ESRCH, false, syscall.EIO, false},
		{"other-signal-error", syscall.EINVAL, true, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := drainDarwinGroup(4321, func(pid int, sig syscall.Signal) error {
				if pid != -4321 || sig != syscall.SIGKILL {
					t.Fatal("signal escaped owned group")
				}
				return tc.signal
			}, func(pid int) (bool, error) {
				if pid != 4321 {
					t.Fatal("inquiry escaped owned group")
				}
				return tc.stopped, tc.inquiry
			})
			if (err == nil) != tc.want {
				t.Fatalf("cleanup error=%v", err)
			}
		})
	}
}

// Darwin can omit an exiting process from killpg while sysctl still reports it
// as runnable. One signal followed by independent terminal-state proof is safe;
// treating its first non-zombie snapshot as a permission failure is racy.
func TestP02DarwinGroupExitTransition(t *testing.T) {
	for _, signalErr := range []error{syscall.EPERM, syscall.ESRCH, nil} {
		t.Run(fmt.Sprint(signalErr), func(t *testing.T) {
			signals, inquiries := 0, 0
			err := drainDarwinGroup(4321, func(pid int, sig syscall.Signal) error {
				signals++
				if pid != -4321 || sig != syscall.SIGKILL {
					t.Fatal("signal escaped owned group")
				}
				return signalErr
			}, func(pid int) (bool, error) {
				inquiries++
				if pid != 4321 {
					t.Fatal("inquiry escaped owned group")
				}
				return inquiries == 2, nil
			})
			if err != nil || signals != 1 || inquiries != 2 {
				t.Fatalf("exit transition: err=%v signals=%d inquiries=%d", err, signals, inquiries)
			}
		})
	}
}
