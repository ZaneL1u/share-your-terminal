package controller

import (
	"bufio"
	"golang.org/x/sys/unix"
	"os/exec"
	"syscall"
	"testing"
)

// The first signal models the observed cancellation boundary: the original
// leader exited, but an already-owned member of its group remained live.
// Both processes are real; the leader remains unreaped until cleanup finishes.
func TestP03DarwinCleanupResignalsLiveOwnedMember(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "sleep 600 & printf 'READY\\n';wait")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	pid := cmd.Process.Pid
	joined := false
	defer func() {
		if !joined {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			_ = cmd.Wait()
		}
	}()
	if line, e := bufio.NewReader(out).ReadString('\n'); e != nil || line != "READY\n" {
		t.Fatal("real descendant not ready")
	}
	signals := 0
	e = drainDarwinGroup(pid, func(group int, sig syscall.Signal) error {
		if group != -pid || sig != syscall.SIGKILL {
			t.Fatal("signal escaped original group")
		}
		signals++
		if signals == 1 {
			return syscall.Kill(pid, sig)
		}
		return syscall.Kill(group, sig)
	}, func(group int) (bool, error) {
		if group != pid {
			t.Fatal("query escaped original group")
		}
		members, e := unix.SysctlKinfoProcSlice("kern.proc.pgrp", pid)
		if e != nil {
			return false, e
		}
		for _, p := range members {
			if p.Eproc.Pgid != int32(pid) || p.Proc.P_stat != 5 {
				return false, nil
			}
		}
		return true, nil
	})
	if e != nil || signals < 2 {
		t.Fatalf("owned live member not terminated promptly: signals=%d error=%v", signals, e)
	}
	_ = cmd.Wait()
	joined = true
}
