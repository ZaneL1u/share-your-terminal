package integration

import (
	"crypto/rand"
	"encoding/hex"
	"golang.org/x/sys/windows"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func issuerEndpoint(t *testing.T, _ string) string {
	t.Helper()
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		t.Fatal(e)
	}
	return `\\.\pipe\syt-test-` + hex.EncodeToString(b[:])
}

func canaryCommand(path string) string { return `cmd.exe /d /c "type nul > "` + path + `""` }

func agentCanary(t *testing.T) (string, <-chan struct{}, func()) {
	t.Helper()
	path := issuerEndpoint(t, "")
	name, e := windows.UTF16PtrFromString(path)
	if e != nil {
		t.Fatal(e)
	}
	h, e := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, nil)
	if e != nil {
		t.Fatal(e)
	}
	event, e := windows.CreateEvent(nil, 1, 0, nil)
	if e != nil {
		windows.CloseHandle(h)
		t.Fatal(e)
	}
	used := make(chan struct{})
	done := make(chan struct{})
	ov := windows.Overlapped{HEvent: event}
	// Initiate before return so cancellation never races with starting the wait.
	e = windows.ConnectNamedPipe(h, &ov)
	if e != nil && e != windows.ERROR_IO_PENDING && e != windows.ERROR_PIPE_CONNECTED {
		windows.CloseHandle(event)
		windows.CloseHandle(h)
		t.Fatal(e)
	}
	go func() {
		defer close(done)
		if e == windows.ERROR_IO_PENDING {
			_, _ = windows.WaitForSingleObject(event, windows.INFINITE)
			var n uint32
			if windows.GetOverlappedResult(h, &ov, &n, false) != nil {
				return
			}
		}
		close(used)
		_ = windows.DisconnectNamedPipe(h)
	}()
	var once sync.Once
	return path, used, func() {
		once.Do(func() {
			_ = windows.CancelIoEx(h, &ov)
			<-done
			_ = windows.CloseHandle(h)
			_ = windows.CloseHandle(event)
		})
	}
}

// startOwnedSSH owns the raw installed-client test's descendants independently
// of the controller helper. No process matching or global SSH termination is used.
func startOwnedSSHNative(cmd *exec.Cmd) (func() error, error) {
	job, e := windows.CreateJobObject(nil, nil)
	if e != nil {
		return nil, e
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, e = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); e != nil {
		windows.CloseHandle(job)
		return nil, e
	}
	var once sync.Once
	var result error
	stop := func() error {
		once.Do(func() {
			if e := windows.TerminateJobObject(job, 1); e != nil {
				result = e
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				var accounting struct {
					Time                              [4]int64
					Faults, Total, Active, Terminated uint32
				}
				e := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&accounting)), uint32(unsafe.Sizeof(accounting)), nil)
				if e != nil {
					result = e
					break
				}
				if accounting.Active == 0 {
					break
				}
				if time.Now().After(deadline) {
					result = windows.ERROR_TIMEOUT
					break
				}
				time.Sleep(time.Millisecond)
			}
			if e := windows.CloseHandle(job); e != nil {
				result = e
			}
		})
		return result
	}
	cmd.Cancel = stop
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED}
	if e = cmd.Start(); e != nil {
		stop()
		return nil, e
	}
	fail := func(e error) (func() error, error) { _ = cmd.Process.Kill(); _ = cmd.Wait(); stop(); return nil, e }
	process, e := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if e != nil {
		return fail(e)
	}
	e = windows.AssignProcessToJobObject(job, process)
	windows.CloseHandle(process)
	if e != nil {
		return fail(e)
	}
	snapshot, e := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if e != nil {
		return fail(e)
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	e = windows.Thread32First(snapshot, &entry)
	for e == nil {
		if entry.OwnerProcessID == uint32(cmd.Process.Pid) {
			thread, e := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, entry.ThreadID)
			if e != nil {
				return fail(e)
			}
			previous, resumeErr := windows.ResumeThread(thread)
			windows.CloseHandle(thread)
			if resumeErr != nil {
				return fail(resumeErr)
			}
			if previous > 1 {
				return fail(windows.ERROR_INVALID_STATE)
			}
			if previous == 1 {
				return stop, nil
			}
		}
		e = windows.Thread32Next(snapshot, &entry)
	}
	return fail(windows.ERROR_NOT_FOUND)
}

func startOwnedSSH(cmd *exec.Cmd) (func() error, func() error, error) {
	stop, err := startOwnedSSHNative(cmd)
	return stop, cmd.Wait, err
}

// Keep a handle to the exact child across Stop. Starting another PowerShell
// process to query the PID can exhaust the probe budget or observe a reused PID.
func watchDescendant(t *testing.T, pid int) func() {
	t.Helper()
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		t.Fatalf("open controlled Job descendant: %v", err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	if status, err := windows.WaitForSingleObject(h, 0); err != nil || status != uint32(windows.WAIT_TIMEOUT) {
		t.Fatalf("expected live descendant before stop: status=%d err=%v", status, err)
	}
	return func() {
		t.Helper()
		status, err := windows.WaitForSingleObject(h, 1000)
		if err != nil {
			t.Fatalf("wait for controlled Job descendant: %v", err)
		}
		if status != windows.WAIT_OBJECT_0 {
			t.Fatalf("controlled Job descendant did not exit: status=%d", status)
		}
	}
}
