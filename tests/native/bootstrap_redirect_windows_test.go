package native_test

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"golang.org/x/sys/windows"
	"golang.org/x/term"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"
)

func p05RedirectTerminals(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	in, e := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if e != nil {
		t.Fatal("independent console input absent")
	}
	out, e := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if e != nil {
		in.Close()
		t.Fatal("independent console output absent")
	}
	if !term.IsTerminal(int(in.Fd())) || !term.IsTerminal(int(out.Fd())) {
		in.Close()
		out.Close()
		t.Fatal("independent console modes absent")
	}
	return in, out
}
func p05RedirectNormalize(t *testing.T, in *os.File) {}

func p05RedirectDetach(t *testing.T) {
	t.Helper()
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	var members [64]uint32
	n, _, _ := kernel.NewProc("GetConsoleProcessList").Call(uintptr(unsafe.Pointer(&members[0])), uintptr(len(members)))
	if n != 0 {
		if n != 1 || members[0] != windows.GetCurrentProcessId() {
			t.Fatal("absent fixture console is shared")
		}
		ok, _, _ := kernel.NewProc("FreeConsole").Call()
		if ok == 0 {
			t.Fatal("exclusive console detach failed")
		}
	}
	for _, name := range []string{"CONIN$", "CONOUT$"} {
		f, e := os.OpenFile(name, os.O_RDWR, 0)
		if e == nil {
			defer f.Close()
			var mode uint32
			if windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil {
				t.Fatal("absent fixture still has console modes")
			}
		}
	}
}
func p05RedirectNoTTY(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}
func p05RedirectAbsent(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestP05NativeConsent$")
	p05RedirectNoTTY(cmd)
	p05RedirectAbsentCommand(t, cmd)
}

func p05RedirectReadModes(t *testing.T, path string) []byte {
	t.Helper()
	named, e := os.Lstat(path)
	if e != nil || !named.Mode().IsRegular() || named.Size() > 1<<20 {
		t.Fatal("protected mode carrier absent or invalid")
	}
	name, e := windows.UTF16PtrFromString(path)
	if e != nil {
		t.Fatal("protected mode carrier path invalid")
	}
	h, e := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		t.Fatal("protected mode carrier open failed")
	}
	f := os.NewFile(uintptr(h), "mode-carrier")
	defer f.Close()
	opened, e := f.Stat()
	var info windows.ByHandleFileInformation
	if e != nil || !opened.Mode().IsRegular() || !os.SameFile(named, opened) || windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		t.Fatal("protected mode carrier identity/reparse rejected")
	}
	raw, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil || len(raw) > 1<<20 {
		t.Fatal("protected mode carrier read bound failed")
	}
	return raw
}

// This explicitly selected diagnostic keeps the actual signed launcher intact.
// Its read-only console witness never allocates or detaches a console. A private
// Job owns the suspended launch before any code runs, so cancellation joins the
// entire owned subtree rather than leaving the downloaded child orphaned.
func p05NoTTYConsoleDiagnostic(t *testing.T) bool {
	if p05TargetConsoleObserver(t) || p05HeadlessVersionDiagnostic(t) {
		return true
	}
	if os.Getenv("SYT_P05_NOTTY_DIAGNOSTIC") != "1" {
		return false
	}
	f := newP05Fixture(t)
	shell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	original := f.launcher("cached", f.cache, shell, "host", "--lang", "en")
	marker := filepath.Join(f.root, "no-tty-original-initializer")
	witness := filepath.Join(f.root, "no-tty-readonly-console")
	p05Write(t, marker, []byte("0"))
	p05Write(t, witness, []byte("00000000"))
	p05NoTTY(original, marker)
	raw, err := base64.StdEncoding.DecodeString(original.Args[len(original.Args)-1])
	if err != nil || len(raw)%2 != 0 {
		t.Fatal("original encoded launcher unavailable")
	}
	words := make([]uint16, len(raw)/2)
	for i := range words {
		words[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	script := string(utf16.Decode(words))
	const anchor = "finally{$ProgressPreference=$sytFixtureProgress};"
	if strings.Count(script, anchor) != 1 {
		t.Fatal("exact initializer boundary unavailable")
	}
	probe := "$sytNoTTYProgress=$ProgressPreference;try{$ProgressPreference='SilentlyContinue';Add-Type -TypeDefinition " + p05Quote(p05ReadOnlyConsoleAPI) + ";[P05ReadOnlyConsole]::Record(" + p05Quote(witness) + ");}finally{$ProgressPreference=$sytNoTTYProgress};"
	script = strings.Replace(script, anchor, anchor+probe, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, original.Args[0], original.Args[1:]...)
	cmd.Args[len(cmd.Args)-1] = p05Encoded(script)
	cmd.Env, cmd.Dir, cmd.SysProcAttr = original.Env, original.Dir, original.SysProcAttr
	cmd.Stdin = strings.NewReader("")
	out, errout := &p05RedirectBuffer{}, &p05RedirectBuffer{}
	cmd.Stdout, cmd.Stderr = out, errout
	cmd.WaitDelay = 2 * time.Second
	beforeB, beforeM, beforeS, beforeA := f.bootstrapRequests.Load(), f.manifestRequests.Load(), f.signatureRequests.Load(), f.downloads.Load()
	result, jobEmpty := p05RunOwnedSuspended(t, ctx, cmd)
	data, readErr := controller.ReadPrivate(witness, 8)
	if readErr != nil || len(data) != 8 || strings.Trim(string(data), "01") != "" {
		t.Fatal("read-only console witness unavailable")
	}
	marked, readErr := controller.ReadPrivate(marker, 1)
	if readErr != nil || string(marked) != "1" {
		t.Fatal("original initializer did not execute")
	}
	code := p05Exit(result)
	t.Logf("P05_NOTTY_CONSOLE attached=%t own_only=%t input_mode=%t output_mode=%t stdin_pipe=%t stdout_pipe=%t stderr_pipe=%t witness_closed=%t bounded_cancel=%t exit_expected3=%t stdout_empty=%t stderr_exact=%t bootstrap_requested=%t manifest_requested=%t signature_requested=%t asset_requested=%t job_empty=%t", data[0] == '1', data[1] == '1', data[2] == '1', data[3] == '1', data[4] == '1', data[5] == '1', data[6] == '1', data[7] == '1', ctx.Err() != nil, code == 3, len(out.bytes()) == 0, string(errout.bytes()) == p05NoTTYRefusal, f.bootstrapRequests.Load() > beforeB, f.manifestRequests.Load() > beforeM, f.signatureRequests.Load() > beforeS, f.downloads.Load() > beforeA, jobEmpty)
	if !jobEmpty {
		t.Fatal("owned diagnostic subtree did not join")
	}
	if ctx.Err() != nil || code != 3 || len(out.bytes()) != 0 || string(errout.bytes()) != p05NoTTYRefusal {
		t.Fatal("actual noTTY launcher did not complete exact refusal")
	}
	return true
}

const p05ReadOnlyConsoleAPI = `
using System;
using System.IO;
using System.Runtime.InteropServices;
public static class P05ReadOnlyConsole {
 [DllImport("kernel32.dll")] static extern uint GetConsoleProcessList(uint[] ids,uint count);
 [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFile(string name,uint access,uint share,IntPtr security,uint create,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetConsoleMode(IntPtr handle,out uint mode);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int kind);
 [DllImport("kernel32.dll")] static extern uint GetFileType(IntPtr handle);
 public static void Record(string path) {
  uint[] ids=new uint[64];uint n=GetConsoleProcessList(ids,64);byte[] facts=new byte[8];for(int i=0;i<8;i++)facts[i]=(byte)'0';facts[0]=(byte)(n>0?'1':'0');facts[1]=(byte)(n==1&&ids[0]==GetCurrentProcessId()?'1':'0');bool closed=true;
  for(int i=0;i<2;i++){IntPtr h=CreateFile(i==0?"CONIN$":"CONOUT$",0xC0000000,3,IntPtr.Zero,3,0,IntPtr.Zero);if(h!=new IntPtr(-1)){uint mode;if(GetConsoleMode(h,out mode))facts[2+i]=(byte)'1';closed=CloseHandle(h)&&closed;}}
  facts[4]=(byte)(GetFileType(GetStdHandle(-10))==3?'1':'0');facts[5]=(byte)(GetFileType(GetStdHandle(-11))==3?'1':'0');facts[6]=(byte)(GetFileType(GetStdHandle(-12))==3?'1':'0');facts[7]=(byte)(closed?'1':'0');File.WriteAllBytes(path,facts);
 }
}
`

func p05RunOwnedSuspended(t *testing.T, launchCtx context.Context, cmd *exec.Cmd, observed ...func(windows.Handle, uint32)) (error, bool) {
	t.Helper()
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal("private diagnostic job unavailable")
	}
	defer windows.CloseHandle(job)
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		t.Fatal("private diagnostic job policy unavailable")
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
	cmd.Cancel = func() error { return windows.TerminateJobObject(job, 1) }
	if err = cmd.Start(); err != nil {
		return err, true
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = windows.TerminateJobObject(job, 1)
			_ = cmd.Wait()
		}
	}()
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal("owned diagnostic process unavailable")
	}
	defer windows.CloseHandle(h)
	if windows.AssignProcessToJobObject(job, h) != nil {
		t.Fatal("owned suspended diagnostic assignment failed")
	}
	// Cancellation before assignment may have terminated an empty Job. Check
	// again while this exact suspended process is now owned, before resuming.
	if launchCtx.Err() != nil {
		_ = windows.TerminateJobObject(job, 1)
		err = cmd.Wait()
		waited = true
		return err, p05WaitDiagnosticJobEmpty(t, job)
	}
	thread := p05SuspendedPrimaryThread(t, uint32(cmd.Process.Pid))
	if count, err := windows.ResumeThread(thread); err != nil || count != 1 {
		windows.CloseHandle(thread)
		t.Fatal("owned diagnostic resume failed")
	}
	if windows.CloseHandle(thread) != nil {
		t.Fatal("owned diagnostic thread close failed")
	}
	for _, observe := range observed {
		observe(job, uint32(cmd.Process.Pid))
	}
	err = cmd.Wait()
	waited = true
	// Kill remaining members only in this newly created, assigned Job.
	_ = windows.TerminateJobObject(job, 1)
	return err, p05WaitDiagnosticJobEmpty(t, job)
}

func p05WaitDiagnosticJobEmpty(t *testing.T, job windows.Handle) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type accounting struct {
		user, kernel, periodUser, periodKernel int64
		faults, total, active, terminated      uint32
	}
	for {
		info := accounting{}
		if windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil) != nil {
			t.Fatal("owned diagnostic job accounting unavailable")
		}
		if info.active == 0 {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func p05SuspendedPrimaryThread(t *testing.T, pid uint32) windows.Handle {
	t.Helper()
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		t.Fatal("owned suspended thread snapshot unavailable")
	}
	defer windows.CloseHandle(h)
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	if windows.Thread32First(h, &entry) != nil {
		t.Fatal("owned suspended thread first entry unavailable")
	}
	count, tid, total := 0, uint32(0), 0
	for {
		total++
		if total > 65536 {
			t.Fatal("owned suspended thread snapshot exceeds bound")
		}
		if entry.OwnerProcessID == pid {
			count++
			tid = entry.ThreadID
		}
		err = windows.Thread32Next(h, &entry)
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			break
		}
		if err != nil {
			t.Fatal("owned suspended thread iteration failed")
		}
	}
	if count != 1 {
		t.Fatal("owned suspended primary thread not exclusive")
	}
	thread, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, tid)
	if err != nil {
		t.Fatal("owned suspended primary thread unavailable")
	}
	return thread
}
