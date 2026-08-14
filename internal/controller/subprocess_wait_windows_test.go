package controller

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func waitWindowsEvent(t *testing.T, h windows.Handle) {
	t.Helper()
	state, e := windows.WaitForSingleObject(h, 5000)
	if e != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("synchronization failed: %d %v", state, e)
	}
}
func openWindowsEvent(t *testing.T, name string) windows.Handle {
	t.Helper()
	p, e := windows.UTF16PtrFromString(name)
	if e != nil {
		t.Fatal(e)
	}
	h, e := windows.OpenEvent(windows.EVENT_MODIFY_STATE|windows.SYNCHRONIZE, false, p)
	if e != nil {
		t.Fatal(e)
	}
	return h
}

func TestSubprocessWaitWindows(t *testing.T) {
	if mode := os.Getenv("SYT_WAIT_WINDOWS_CHILD"); mode != "" {
		ready := openWindowsEvent(t, os.Getenv("SYT_WAIT_READY"))
		defer windows.CloseHandle(ready)
		release := openWindowsEvent(t, os.Getenv("SYT_WAIT_RELEASE"))
		defer windows.CloseHandle(release)
		if mode == "descendant" {
			_, _ = os.Stdout.Write([]byte{'D', 0, 255, '\n'})
			_, _ = os.Stderr.Write([]byte{'d', 255, 0, '\n'})
			if e := os.WriteFile(os.Getenv("SYT_WAIT_PID"), []byte(strconv.Itoa(os.Getpid())), 0600); e != nil {
				t.Fatal(e)
			}
			if e := windows.SetEvent(ready); e != nil {
				t.Fatal(e)
			}
			_, _ = windows.WaitForSingleObject(release, windows.INFINITE)
			os.Exit(99)
		}
		_, _ = os.Stdout.Write([]byte{'M', 0, 255, '\n'})
		_, _ = os.Stderr.Write([]byte{'m', 255, 0, '\n'})
		if mode == "leader" {
			exe, e := os.Executable()
			if e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(exe, "-test.run=^TestSubprocessWaitWindows$")
			for _, v := range os.Environ() {
				if len(v) < len("SYT_WAIT_WINDOWS_CHILD=") || v[:len("SYT_WAIT_WINDOWS_CHILD=")] != "SYT_WAIT_WINDOWS_CHILD=" {
					cmd.Env = append(cmd.Env, v)
				}
			}
			cmd.Env = append(cmd.Env, "SYT_WAIT_WINDOWS_CHILD=descendant", "SYT_WAIT_RELEASE="+os.Getenv("SYT_WAIT_HOLD"))
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			// Release our process handle only; the descendant remains owned by the Job.
			if e = cmd.Process.Release(); e != nil {
				t.Fatal(e)
			}
			waitWindowsEvent(t, ready)
			waitWindowsEvent(t, release)
		}
		code, e := strconv.Atoi(os.Getenv("SYT_WAIT_CODE"))
		if e != nil {
			t.Fatal(e)
		}
		os.Exit(code)
	}
	for _, tc := range []struct {
		name              string
		code              int
		tree, old, cancel bool
	}{
		{"immediate-0", 0, false, false, false}, {"immediate-37", 37, false, false, false},
		{"exited-leader-inherited-pipes", 37, true, false, false}, {"old-order-counterfactual", 37, true, true, false},
		{"concurrent-cancel-stop-wait", 37, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pidFile := filepath.Join(dir, "descendant-pid")
			name := fmt.Sprintf("Local\\syt-wait-%d-%d", os.Getpid(), time.Now().UnixNano())
			create := func(s string) windows.Handle {
				p, e := windows.UTF16PtrFromString(s)
				if e != nil {
					t.Fatal(e)
				}
				h, e := windows.CreateEvent(nil, 1, 0, p)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() {
					if windows.CloseHandle(h) != nil {
						t.Error("event release failed")
					}
				})
				return h
			}
			ready := create(name + "-ready")
			release := create(name + "-release")
			// Descendants wait on a distinct event, which is never signalled by a caller
			// stop. Only verified Job termination can release their inherited pipes.
			hold := create(name + "-hold")
			_ = hold
			exe, e := os.Executable()
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSubprocessWaitWindows$")
			mode := "immediate"
			if tc.tree {
				mode = "leader"
			}
			cmd.Env = append(os.Environ(), "SYT_WAIT_WINDOWS_CHILD="+mode, "SYT_WAIT_READY="+name+"-ready", "SYT_WAIT_RELEASE="+name+"-release", "SYT_WAIT_HOLD="+name+"-hold", "SYT_WAIT_PID="+pidFile, "SYT_WAIT_CODE="+strconv.Itoa(tc.code))
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			var stop, wait func() error
			if tc.old {
				var start func() error
				stop, start, e = subprocess(cmd)
				if e == nil {
					e = start()
				}
				if e == nil {
					cmd.Cancel = stop
					wait = cmd.Wait
				}
			} else {
				stop, wait, e = StartOpenSSH(cmd)
			}
			if e != nil {
				t.Fatal(e)
			}
			joined := false
			var done chan error
			defer func() {
				if !joined {
					_ = stop()
					if done != nil {
						<-done
					} else {
						_ = wait()
					}
				}
			}()
			direct, e := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
			if e != nil {
				t.Fatal(e)
			}
			defer windows.CloseHandle(direct)
			var desc windows.Handle
			if tc.tree {
				waitWindowsEvent(t, ready)
				raw, e := os.ReadFile(pidFile)
				if e != nil {
					t.Fatal(e)
				}
				pid, e := strconv.Atoi(string(raw))
				if e != nil {
					t.Fatal(e)
				}
				desc, e = windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
				if e != nil {
					t.Fatal(e)
				}
				defer windows.CloseHandle(desc)
			}
			done = make(chan error, 1)
			go func() { done <- wait() }()
			if tc.tree {
				if e := windows.SetEvent(release); e != nil {
					t.Fatal(e)
				}
			}
			waitWindowsEvent(t, direct)
			if tc.old {
				// The direct process is signalled, but a live descendant still owns both
				// pipes. Cmd.Wait cannot finish its copy goroutines before explicit stop.
				state, e := windows.WaitForSingleObject(desc, 0)
				if e != nil || state != uint32(windows.WAIT_TIMEOUT) {
					t.Fatal("descendant not holding pipes")
				}
				select {
				case <-done:
					joined = true
					t.Fatal("old ordering unexpectedly drained inherited pipes")
				default:
				}
				if stop() != nil {
					t.Fatal("old Job cleanup failed")
				}
			}
			var stops sync.WaitGroup
			if tc.cancel {
				cancel()
				for i := 0; i < 8; i++ {
					stops.Add(1)
					go func() {
						defer stops.Done()
						if stop() != nil {
							t.Error("concurrent stop failed")
						}
					}()
				}
			}
			select {
			case e = <-done:
				joined = true
			case <-time.After(5 * time.Second):
				_ = stop()
				e = <-done
				joined = true
				t.Fatal("wait required an extra caller stop")
			}
			stops.Wait()
			var exit *exec.ExitError
			if tc.code == 0 {
				if e != nil {
					t.Fatal(e)
				}
			} else if !errors.As(e, &exit) || exit.ExitCode() != tc.code {
				t.Fatalf("exact exit lost: %v", e)
			}
			if stop() != nil {
				t.Fatal("idempotent cleanup failed")
			}
			if tc.tree {
				waitWindowsEvent(t, desc)
			}
			wantOut := []byte{'M', 0, 255, '\n'}
			wantErr := []byte{'m', 255, 0, '\n'}
			if tc.tree {
				wantOut = append(wantOut, 'D', 0, 255, '\n')
				wantErr = append(wantErr, 'd', 255, 0, '\n')
			}
			if !bytes.Equal(stdout.Bytes(), wantOut) || !bytes.Equal(stderr.Bytes(), wantErr) {
				t.Fatal("binary stdout/stderr changed")
			}
		})
	}
	for _, name := range []string{"handle-open-failure", "retained-handle-release-error"} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("cmd.exe", "/d", "/c", "echo HANDLE-EXECUTED")
			output, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			var stop, wait func() error
			if name == "handle-open-failure" {
				var start func() error
				stop, start, e = subprocess(cmd)
				if e == nil {
					e = start()
				}
			} else {
				stop, wait, e = StartOpenSSH(cmd)
			}
			if e != nil {
				t.Fatal(e)
			}
			joined := false
			defer func() {
				if !joined {
					_ = stop()
					if wait != nil {
						_ = wait()
					} else {
						_ = cmd.Wait()
					}
				}
			}()
			line, e := bufio.NewReader(output).ReadString('\n')
			if e != nil || line != "HANDLE-EXECUTED\r\n" {
				t.Fatal("actual child did not execute")
			}
			if name == "handle-open-failure" {
				// Release does not invalidate Windows PIDs. Inject only the
				// unusable PID 0 for the real OpenProcess call, retaining the
				// original owned process/Job for exact restoration and join.
				originalPID := cmd.Process.Pid
				openErr := func() error {
					cmd.Process.Pid = 0
					defer func() { cmd.Process.Pid = originalPID }()
					_, err := prepareSubprocessWait(cmd, stop)
					return err
				}()
				if !errors.Is(openErr, ErrPrivate) || cmd.Process.Pid != originalPID {
					t.Fatal("native handle failure or process restoration lost")
				}
				if stop() != nil {
					t.Fatal("failed-handle Job cleanup")
				}
				e = cmd.Wait()
			} else {
				if e = cmd.Process.Release(); e != nil {
					t.Fatal(e)
				}
				e = wait()
				if e == nil {
					joined = true
					t.Fatal("released-handle wait error lost")
				}
			}
			joined = true
			if stop() != nil {
				t.Fatal("idempotent failed-handle cleanup lost")
			}
			if output.Close() == nil {
				t.Fatal("Cmd.Wait did not close its output pipe")
			}
		})
	}
	t.Run("handle-failure", func(t *testing.T) {
		if _, e := prepareSubprocessWait(&exec.Cmd{}, func() error { return nil }); e == nil {
			t.Fatal("absent process accepted")
		}
	})
}
