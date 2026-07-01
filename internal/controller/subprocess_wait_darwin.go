package controller

import (
	"errors"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Kqueue observes exit without reaping. The unreaped child keeps its PID (and
// hence our process-group identity) allocated until stop has finished.
func prepareSubprocessWait(cmd *exec.Cmd, stop func() error) (func() error, error) {
	fd, err := unix.Kqueue()
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	event := unix.Kevent_t{Ident: uint64(cmd.Process.Pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ENABLE | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}
	_, err = unix.Kevent(fd, []unix.Kevent_t{event}, nil, nil)
	// A process that exited before registration remains our unreaped child.
	// ESRCH alone is insufficient: verify its actual zombie state and parent.
	exited := false
	if err == unix.ESRCH {
		p, lookupErr := unix.SysctlKinfoProc("kern.proc.pid", cmd.Process.Pid)
		if lookupErr == nil && p.Proc.P_stat == 5 && p.Eproc.Ppid == int32(unix.Getpid()) {
			exited = true
			err = nil
		}
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return func() error {
		var observeErr error
		if !exited {
			events := make([]unix.Kevent_t, 1)
			for {
				n, e := unix.Kevent(fd, nil, events, nil)
				if e == unix.EINTR {
					continue
				}
				if e != nil || n != 1 || events[0].Ident != uint64(cmd.Process.Pid) || events[0].Filter != unix.EVFILT_PROC || events[0].Flags&unix.EV_ERROR != 0 || events[0].Fflags&unix.NOTE_EXIT == 0 {
					observeErr = ErrPrivate
				}
				break
			}
		}
		closeErr := unix.Close(fd)
		stopErr := stop()
		waitErr := cmd.Wait()
		if observeErr != nil || closeErr != nil || stopErr != nil {
			return ErrPrivate
		}
		return waitErr
	}, nil
}

func terminateOwnedGroup(pid int) error {
	return drainDarwinGroup(pid, syscall.Kill, func(pid int) (bool, error) {
		members, err := unix.SysctlKinfoProcSlice("kern.proc.pgrp", pid)
		if err != nil {
			return false, err
		}
		for _, p := range members {
			if p.Eproc.Pgid != int32(pid) || p.Proc.P_stat != 5 {
				return false, nil
			}
		}
		return true, nil
	})
}

// Darwin filters zombies out of killpg, returning EPERM for a zombie-only
// group. Never suppress EPERM without a successful exact-group state inquiry.
// NOTE_EXIT/P_WEXIT can precede SZOMB: even EPERM or ESRCH needs the bounded
// observation loop, not an immediate verdict from the first process snapshot.
// This five-second bound applies only after shutdown, never to session life.
func drainDarwinGroup(pid int, kill func(int, syscall.Signal) error, stopped func(int) (bool, error)) error {
	if pid <= 1 {
		return ErrPrivate
	}
	err := kill(-pid, syscall.SIGKILL)
	if err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.EPERM) {
		return ErrPrivate
	}
	deadline := time.Now().Add(5 * time.Second)
	liveObserved := false
	for {
		done, lookupErr := stopped(pid)
		if lookupErr != nil {
			return ErrPrivate
		}
		if done {
			return nil
		}
		if time.Now().After(deadline) {
			return ErrPrivate
		}
		// A single group signal can miss a member being born during cancellation.
		// Reconfirm nonterminal state before signaling again. The original leader
		// remains unreaped and stop holds its identity mutex for this entire loop.
		// Terminal groups return above, including Darwin zombie-only EPERM.
		if liveObserved {
			err = kill(-pid, syscall.SIGKILL)
			if err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.EPERM) {
				return ErrPrivate
			}
		}
		liveObserved = true
		time.Sleep(time.Millisecond)
	}
}
