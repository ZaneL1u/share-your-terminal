package controller

import (
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func subprocess(cmd *exec.Cmd) (func() error, func() error, error) {
	job, e := windows.CreateJobObject(nil, nil)
	if e != nil {
		return nil, nil, e
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, e = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); e != nil {
		windows.CloseHandle(job)
		return nil, nil, e
	}
	var once sync.Once
	var cleanupErr error
	closeTree := func() error { once.Do(func() { cleanupErr = stopJob(job) }); return cleanupErr }

	// Assignment before first instruction eliminates the child-before-job race.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED}
	start := func() error {
		if e := cmd.Start(); e != nil {
			return e
		}
		fail := func(e error) error { _ = cmd.Process.Kill(); _ = cmd.Wait(); return e }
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
				resumed, e := resumeSuspendedThread(thread)
				windows.CloseHandle(thread)
				if e != nil {
					return fail(e)
				}
				if resumed {
					return nil
				}
			}
			e = windows.Thread32Next(snapshot, &entry)
		}
		return fail(ErrPrivate)
	}
	return closeTree, start, nil
}

// resumeSuspendedThread distinguishes an already-running loader thread from the
// primary thread created with exactly one suspension by CREATE_SUSPENDED.
func resumeSuspendedThread(thread windows.Handle) (bool, error) {
	previous, e := windows.ResumeThread(thread)
	if e != nil {
		return false, e
	}
	if previous > 1 {
		return false, ErrPrivate
	}
	return previous == 1, nil
}

// stopJob's five seconds bound shutdown only, never an authenticated session.
// An unverified drain is an error even if the profile files happen to be free.
func stopJob(job windows.Handle) error {
	var result error
	if windows.TerminateJobObject(job, 1) != nil {
		result = ErrPrivate
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var accounting struct {
			TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime int64
			TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses     uint32
		}
		e := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&accounting)), uint32(unsafe.Sizeof(accounting)), nil)
		if e != nil {
			result = ErrPrivate
			break
		}
		if accounting.ActiveProcesses == 0 {
			break
		}
		if time.Now().After(deadline) {
			result = ErrPrivate
			break
		}
		time.Sleep(time.Millisecond)
	}
	if windows.CloseHandle(job) != nil {
		result = ErrPrivate
	}
	return result
}
