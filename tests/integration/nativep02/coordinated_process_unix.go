//go:build !windows

package main

import (
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// startCoordinated retains original child/group identity through a graceful CLI
// signal and exact wait. The hard stop is only failed-test cleanup, never a pass.
func startCoordinated(cmd *exec.Cmd) (func() error, func() error, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	hardStop, nativeWait, signal, e := controller.StartManagedUnix(cmd)
	if e != nil {
		return nil, nil, e
	}
	done := make(chan struct{})
	var result error
	go func() { result = nativeWait(); close(done) }()
	wait := func() error { <-done; return result }
	var once sync.Once
	var stopErr error
	stop := func() error {
		once.Do(func() {
			select {
			case <-done:
				return
			default:
			}
			signalErr := signal(syscall.SIGINT)
			select {
			case <-done:
				if signalErr != nil {
					stopErr = signalErr
				}
			case <-time.After(5 * time.Second):
				stopErr = errors.Join(controller.ErrPrivate, hardStop())
				<-done
			}
		})
		return stopErr
	}
	return stop, wait, nil
}
