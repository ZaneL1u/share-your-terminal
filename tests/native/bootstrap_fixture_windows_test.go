//go:build windows

package native_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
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

func p05Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func p05Issuer(t *testing.T, _ string) string {
	t.Helper()
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		t.Fatal(e)
	}
	return `\\.\pipe\syt-p05-` + hex.EncodeToString(b)
}
func p05Shells(t *testing.T) []string {
	t.Helper()
	ps51 := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	ps7 := os.Getenv("SYT_P05_PS7_EXECUTABLE")
	expected := os.Getenv("SYT_P05_PS7_SHA256")
	if ps7 == "" || !filepath.IsAbs(ps7) || !strings.EqualFold(filepath.Base(ps7), "pwsh.exe") || len(expected) != 64 {
		t.Fatal("explicit profile-pinned PS7 executable/hash required")
	}
	b, e := os.ReadFile(ps7)
	if e != nil || p05Hash(b) != expected {
		t.Fatal("profile-pinned PS7 binary mismatch")
	}
	// Native host profiles pin PS7 7.6.6; another pinned build (a hosted
	// runner's) names its exact version alongside its path and hash.
	wantPS7 := os.Getenv("SYT_P05_PS7_VERSION")
	if wantPS7 == "" {
		wantPS7 = "7.6.6"
	}
	if !strings.HasPrefix(p05ShellVersion(t, ps51).Version, "5.1.") || p05ShellVersion(t, ps7).Version != wantPS7 {
		t.Fatal("required native PowerShell versions unavailable")
	}
	out := []string{ps51, ps7}

	return out
}
func p05Malicious(marker string) string {
	return "[IO.File]::WriteAllText(" + p05Quote(marker) + ",'malicious')"
}
func p05Encoded(s string) string {
	v := utf16.Encode([]rune(s))
	b := make([]byte, len(v)*2)
	for i, c := range v {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}
func p05Launcher(t *testing.T, f *p05Fixture, line, mode, cache, shell string, args []string) *exec.Cmd {
	t.Helper()
	quoted := []string{}
	for _, a := range args {
		quoted = append(quoted, p05Quote(a))
	}
	// Only this synthetic local HTTPS certificate is accepted by the fixture's
	// process-local callback. No OS trust store or execution policy is changed.
	console := ""
	for _, arg := range args {
		if arg == "--yes" {
			console = "Add-Type -TypeDefinition " + p05Quote(p05ConsoleAPI) + ";[P05OwnedConsole]::NewOwnedConsole();"
		}
	}
	// The bounded PS5.1 initializer probe observed extra serialized output with
	// default progress and exact child bytes when only initialization suppressed
	// progress. Restore the caller preference before entering product code.
	prefix := "$ErrorActionPreference='Stop';$sytFixtureProgress=$ProgressPreference;try{$ProgressPreference='SilentlyContinue';" + console + "Add-Type -TypeDefinition $(if($PSEdition -ceq 'Core'){" + p05Quote(p05CoreTLSAPI) + "}else{" + p05Quote(p05TLSAPI) + "});[P05PinnedTLS]::Install('" + strings.ToUpper(p05Hash(f.publisherCertificate)) + "');}finally{$ProgressPreference=$sytFixtureProgress};"

	line = prefix + line + " -BaseURL " + p05Quote(f.publisher.URL) + " -Mode " + p05Quote(mode) + " -Cache " + p05Quote(cache) + " -Arguments @(" + strings.Join(quoted, ",") + ")"
	cmd := exec.Command(shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", p05Encoded(line))
	cmd.Dir = f.root
	// System-only PATH permits the platform shell, never Go/Node/system sshd.
	system := filepath.Join(os.Getenv("SystemRoot"), "System32")
	cmd.Env = p05Environment("PATH="+system+";"+filepath.Join(system, "WindowsPowerShell", "v1.0"), "TEMP="+f.root, "TMP="+f.root)
	return cmd
}
func p05SignalStop(t *testing.T, p *p05Process) {
	t.Helper()
	if p.joined {
		return
	}
	pid := p.cmd.Process.Pid
	if pid <= 0 {
		t.Fatal("owned console identity absent")
	}
	script := "$ErrorActionPreference='Stop';$sytFixtureProgress=$ProgressPreference;try{$ProgressPreference='SilentlyContinue';Add-Type -TypeDefinition " + p05Quote(p05ConsoleAPI) + ";}finally{$ProgressPreference=$sytFixtureProgress};[P05OwnedConsole]::SignalOwned(" + fmt.Sprint(pid) + ",[UInt64]" + fmt.Sprint(p.birth) + ");"

	cmd := exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", p05Encoded(script))
	cmd.Env = p05Environment()
	if b, e := cmd.CombinedOutput(); e != nil || len(b) != 0 {
		t.Fatal("native console cancellation helper failed")
	}
}
func p05Graceful(t *testing.T, p *p05Process) {
	t.Helper()
	p05SignalStop(t, p)
	select {
	case <-p.done:
		p.joined = true
	case <-time.After(5 * time.Second):
		t.Fatal("native Ctrl+C parent wait exceeded5s")
	}
}
func p05ExactCommand() string {
	return "[Console]::Out.Write('P05-OUT');[Console]::Error.Write('P05-ERR');exit 19"
}
func p05LongCommand(marker string) string {
	return "[IO.File]::AppendAllText(" + p05Quote(marker) + ",'x');[Console]::Out.Write('READY');Start-Sleep -Seconds 600"
}
func p05TerminalCommand(cmd *exec.Cmd) string {
	v := []string{"&"}
	for _, a := range cmd.Args {
		v = append(v, p05Quote(a))
	}
	// The accepted PTY runner is another PowerShell host; do not let its
	// boolean command result replace the actual native PowerShell exit status.
	return strings.Join(v, " ") + ";$sytTerminalStatus=$global:LASTEXITCODE;if($sytTerminalStatus -isnot [int]){throw 'fixture terminal result unavailable'};exit $sytTerminalStatus"
}
func p05VerifierRejection(t *testing.T, f *p05Fixture, shell string) {
	t.Helper()
	cmd := f.launcher("ephemeral", f.cache, shell, "version")
	b, e := base64.StdEncoding.DecodeString(cmd.Args[len(cmd.Args)-1])
	if e != nil {
		t.Fatal(e)
	}
	v := make([]uint16, len(b)/2)
	for i := range v {
		v[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	script := string(utf16.Decode(v))
	cmd.Args[len(cmd.Args)-1] = p05Encoded("$ExecutionContext.SessionState.LanguageMode='ConstrainedLanguage';" + script)
	if e := cmd.Run(); e == nil {
		t.Fatal("actual constrained language policy accepted")
	}
}

const p05ConsoleAPI = `
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class P05OwnedConsole {
 [DllImport("kernel32.dll")] public static extern bool AllocConsole();
 [DllImport("kernel32.dll")] public static extern uint GetConsoleCP();
 [DllImport("kernel32.dll")] public static extern bool FreeConsole();
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool AttachConsole(uint process);
 [DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(IntPtr handler,bool ignore);
 [DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint kind,uint group);
 [DllImport("kernel32.dll")] public static extern uint GetConsoleProcessList(uint[] processes,uint count);
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct Entry {public uint Size,Usage,ID;public UIntPtr Heap;public uint Module,Threads,Parent;public int Priority;public uint Flags;[MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)] public string Name;}
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr CreateToolhelp32Snapshot(uint flags,uint process);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool Process32First(IntPtr handle,ref Entry entry);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool Process32Next(IntPtr handle,ref Entry entry);
 [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access,bool inherit,uint process);
 [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr process,out ulong creation,out ulong exit,out ulong kernel,out ulong user);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 static ulong Birth(uint id){IntPtr h=OpenProcess(0x1000,false,id);if(h==IntPtr.Zero)throw new Exception("owned process birth unavailable");try{ulong birth,exit,kernel,user;if(!GetProcessTimes(h,out birth,out exit,out kernel,out user))throw new Exception("owned process birth unavailable");return birth;}finally{CloseHandle(h);}}
 static Dictionary<uint,uint> Tree(){IntPtr h=CreateToolhelp32Snapshot(2,0);if(h==new IntPtr(-1))throw new Exception("owned process tree unavailable");try{var tree=new Dictionary<uint,uint>();var entry=new Entry{Size=(uint)Marshal.SizeOf(typeof(Entry))};if(!Process32First(h,ref entry))throw new Exception("owned process tree unavailable");do{if(tree.Count>=65536||tree.ContainsKey(entry.ID))throw new Exception("owned process tree invalid");tree.Add(entry.ID,entry.Parent);entry.Size=(uint)Marshal.SizeOf(typeof(Entry));}while(Process32Next(h,ref entry));return tree;}finally{CloseHandle(h);}}
 static bool Descendant(uint child,uint root,Dictionary<uint,uint> tree){var seen=new HashSet<uint>();while(child!=root){if(!seen.Add(child)||seen.Count>1024||!tree.ContainsKey(child))return false;uint parent=tree[child];if(parent==0||Birth(child)<Birth(parent))return false;child=parent;}return true;}
 static uint[] Members(){var members=new uint[64];uint count=GetConsoleProcessList(members,64);if(count==0||count>64)throw new Exception("owned console membership unavailable");Array.Resize(ref members,(int)count);return members;}
 public static void NewOwnedConsole(){if(GetConsoleCP()!=0&&!FreeConsole())throw new Exception("fixture console detach failed");if(!AllocConsole())throw new Exception("fixture console allocation failed");uint own=(uint)System.Diagnostics.Process.GetCurrentProcess().Id;uint[] members=Members();if(members.Length!=1||members[0]!=own)throw new Exception("fixture console not dedicated");}
 static void AssertOwned(uint root,ulong expected){if(Birth(root)!=expected)throw new Exception("owned parent identity changed");uint helper=(uint)System.Diagnostics.Process.GetCurrentProcess().Id;var tree=Tree();uint[] members=Members();bool found=false;foreach(uint member in members){if(member==root)found=true;if(member!=helper&&!Descendant(member,root,tree))throw new Exception("unrelated console process refused");}if(!found)throw new Exception("owned parent console absent");}
 public static void SignalOwned(uint root,ulong expected){FreeConsole();if(!AttachConsole(root))throw new Exception("owned console attach failed");try{AssertOwned(root,expected);if(!SetConsoleCtrlHandler(IntPtr.Zero,true))throw new Exception("owned console handler failed");AssertOwned(root,expected);if(!GenerateConsoleCtrlEvent(0,0))throw new Exception("owned console Ctrl+C failed");}finally{FreeConsole();}}

}
`

func p05PrivateWrite(path string, b []byte) error {
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	sd, e := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if e != nil {
		return e
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return e
	}
	h, e := windows.CreateFile(name, windows.GENERIC_WRITE, windows.FILE_SHARE_READ, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(h), path)
	_, e = f.Write(b)
	return errors.Join(e, f.Close())
}

const p05TLSAPI = `using System;using System.Net;using System.Security.Cryptography;public static class P05PinnedTLS {public static void Install(string expected){ServicePointManager.ServerCertificateValidationCallback=(sender,certificate,chain,errors)=>{using(var sha=SHA256.Create()){return BitConverter.ToString(sha.ComputeHash(certificate.GetRawCertData())).Replace("-","")==expected;}};}}`

// PowerShell Core uses .NET 9+; Desktop must retain its original compiler-compatible source.
const p05CoreTLSAPI = "#pragma warning disable SYSLIB0014\n" + p05TLSAPI + "\n#pragma warning restore SYSLIB0014\n"

// p05NoTTY changes only the test-owned shell setup. The signed launcher and
// downloaded bytes stay intact, and launch flags are not absence evidence.
func p05NoTTY(cmd *exec.Cmd, marker string) {
	raw, e := base64.StdEncoding.DecodeString(cmd.Args[len(cmd.Args)-1])
	if e != nil || len(raw)%2 != 0 {
		panic("invalid fixture encoded command")
	}
	code := make([]uint16, len(raw)/2)
	for i := range code {
		code[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	script := string(utf16.Decode(code))
	const boundary = "finally{$ProgressPreference=$sytFixtureProgress};"
	if strings.Count(script, boundary) != 1 {
		panic("exact fixture initializer boundary unavailable")
	}
	// The native probe found a console after TLS initialization despite
	// CREATE_NO_WINDOW. Check exclusive
	// ownership after TLS initialization, detach that child console only, then
	// require both real console devices to be absent before the trusted launcher.
	setup := "$sytNoTTYProgress=$ProgressPreference;try{$ProgressPreference='SilentlyContinue';Add-Type -TypeDefinition " + p05Quote(p05AbsentConsoleAPI) + ";[P05AbsentConsole]::DetachOwnedAndVerify(" + p05Quote(func() string {
		if os.Getenv("SYT_P05_NOTTY_STD_WITNESS") == "1" {
			return marker + ".stdio"
		}
		return ""
	}()) + ");[IO.File]::WriteAllText(" + p05Quote(marker) + ",'1');}finally{$ProgressPreference=$sytNoTTYProgress};"
	script = strings.Replace(script, boundary, boundary+setup, 1)
	cmd.Args[len(cmd.Args)-1] = p05Encoded(script)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}

const p05AbsentConsoleAPI = `
using System;
using System.Runtime.InteropServices;
public static class P05AbsentConsole {
 [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();
 [DllImport("kernel32.dll")] static extern uint GetConsoleProcessList(uint[] ids,uint count);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool FreeConsole();
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFile(string name,uint access,uint share,IntPtr security,uint create,uint flags,IntPtr template);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int kind);
 [DllImport("kernel32.dll")] static extern uint GetFileType(IntPtr handle);
 public static void DetachOwnedAndVerify(string witness) {
  IntPtr[] saved={GetStdHandle(-10),GetStdHandle(-11),GetStdHandle(-12)};byte[] facts=new byte[9];for(int i=0;i<9;i++)facts[i]=(byte)'0';for(int i=0;i<3;i++)if(GetFileType(saved[i])==3)facts[i]=(byte)'1';
  uint[] ids=new uint[64];uint n=GetConsoleProcessList(ids,64);
  if(n!=0){if(n!=1||ids[0]!=GetCurrentProcessId())throw new Exception("fixture exclusive console ownership unavailable");if(!FreeConsole())throw new Exception("fixture owned console detach failed");}
  if(GetConsoleProcessList(ids,64)!=0)throw new Exception("fixture console still attached");
  foreach(string name in new string[]{"CONIN$","CONOUT$"}){
   IntPtr handle=CreateFile(name,0xC0000000,3,IntPtr.Zero,3,0,IntPtr.Zero);
   if(handle!=new IntPtr(-1)){bool closed=CloseHandle(handle);if(!closed)throw new Exception("fixture console witness close failed");throw new Exception("fixture real console still present");}
   int error=Marshal.GetLastWin32Error();if(error!=6&&error!=2&&error!=3)throw new Exception("fixture console absence uncertain");
  }
  for(int i=0;i<3;i++){if(GetFileType(saved[i])==3)facts[3+i]=(byte)'1';if(GetFileType(GetStdHandle(-10-i))==3)facts[6+i]=(byte)'1';}
  if(witness!="")System.IO.File.WriteAllBytes(witness,facts);
 }
}
`

func p05ObserveProcess(t *testing.T, p *p05Process) {
	t.Helper()
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(p.cmd.Process.Pid))
	if e != nil {
		t.Fatal("owned process birth unavailable")
	}
	defer windows.CloseHandle(h)
	var birth, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &birth, &exit, &kernel, &user) != nil {
		t.Fatal("owned process birth unavailable")
	}
	p.birth = uint64(birth.HighDateTime)<<32 | uint64(birth.LowDateTime)
}

func p05RunNoTTY(t *testing.T, ctx context.Context, cmd *exec.Cmd, candidate, witness string) error {
	t.Helper()
	stdioWitness := strings.TrimSuffix(witness, ".child") + ".stdio"
	if os.Getenv("SYT_P05_NOTTY_STD_WITNESS") == "1" {
		p05Write(t, stdioWitness, []byte("000000000"))
	}
	var observed []func(windows.Handle, uint32)
	if os.Getenv("SYT_P05_NOTTY_CHILD_WITNESS") == "1" {
		p05Write(t, witness, []byte("000000000000U"))
		candidateBytes, err := os.ReadFile(candidate)
		if err != nil {
			t.Fatal("owned candidate identity unavailable")
		}
		observed = append(observed, func(job windows.Handle, parent uint32) {
			p05ObserveTargetConsole(t, ctx, job, parent, p05Hash(candidateBytes), witness)
		})
	}
	result, empty := p05RunOwnedSuspended(t, ctx, cmd, observed...)
	if os.Getenv("SYT_P05_NOTTY_STD_WITNESS") == "1" {
		facts, err := os.ReadFile(stdioWitness)
		if err != nil || len(facts) != 9 || strings.Trim(string(facts), "01") != "" {
			t.Fatal("owned launcher stdio facts unavailable")
		}
		t.Logf("P05_LAUNCHER_STDIO initial_stdin_pipe=%t initial_stdout_pipe=%t initial_stderr_pipe=%t saved_stdin_pipe=%t saved_stdout_pipe=%t saved_stderr_pipe=%t current_stdin_pipe=%t current_stdout_pipe=%t current_stderr_pipe=%t", facts[0] == '1', facts[1] == '1', facts[2] == '1', facts[3] == '1', facts[4] == '1', facts[5] == '1', facts[6] == '1', facts[7] == '1', facts[8] == '1')
	}
	if !empty {
		t.Fatal("owned no-tty subtree did not join")
	}
	return result
}

// This opt-in diagnostic observes only an exact candidate child of this launch.
// A separate helper attaches its own process to read console facts. It does not
// detach, change modes, signal, or write input to the observed target console.
type p05ConsoleObservation struct {
	PID             uint32
	Parent          uint32
	Birth           uint64
	SHA256, Witness string
}

func p05ObserveTargetConsole(t *testing.T, ctx context.Context, job windows.Handle, parent uint32, digest, witness string) {
	t.Helper()
	find, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var target p05ConsoleObservation
	for target.PID == 0 {
		h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
		if err != nil {
			t.Fatal("owned target snapshot unavailable")
		}
		entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
		err = windows.Process32First(h, &entry)
		total := 0
		for err == nil {
			total++
			if total > 65536 {
				windows.CloseHandle(h)
				t.Fatal("owned target snapshot bound exceeded")
			}
			if entry.ParentProcessID == parent && strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), "syt.exe") {
				process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID)
				if err == nil {
					var born, exit, kernel, user windows.Filetime
					var live uint32
					var inJob int32
					ok, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob").Call(uintptr(process), uintptr(job), uintptr(unsafe.Pointer(&inJob)))
					if windows.GetProcessTimes(process, &born, &exit, &kernel, &user) == nil && windows.GetExitCodeProcess(process, &live) == nil && live == 259 && ok != 0 && inJob != 0 {
						target = p05ConsoleObservation{PID: entry.ProcessID, Parent: parent, Birth: uint64(born.HighDateTime)<<32 | uint64(born.LowDateTime), SHA256: digest, Witness: witness}
					}
					windows.CloseHandle(process)
				}
			}
			err = windows.Process32Next(h, &entry)
		}
		windows.CloseHandle(h)
		if target.PID != 0 {
			break
		}
		select {
		case <-find.Done():
			t.Fatal("owned target candidate was not observed")
		case <-time.After(20 * time.Millisecond):
		}
	}
	// An explicit later sample tests the new startup/output boundary found by
	// the version control. The captured PID/birth stays fixed; all identity/live
	// checks run again in the observer before it attaches its own console.
	if os.Getenv("SYT_P05_NOTTY_LATE_WITNESS") == "1" {
		timer := time.NewTimer(10 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			t.Fatal("owned late candidate sample cancelled")
		case <-timer.C:
		}
		t.Log("P05_CHILD_SAMPLE late=true")
	}
	raw, err := json.Marshal(target)
	if err != nil {
		t.Fatal("owned target observation unavailable")
	}
	observe, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	helper := exec.CommandContext(observe, os.Args[0], "-test.run=^TestP05NativeConsent$")
	helper.Env = append(p05Environment(), "SYT_P05_NOTTY_OBSERVER="+string(raw))
	helper.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	helper.Stdin = strings.NewReader("")
	helper.WaitDelay = 2 * time.Second
	var out, errout strings.Builder
	helper.Stdout, helper.Stderr = &out, &errout
	result := p05RunConsoleObserver(t, observe, job, helper)
	if result != nil {
		t.Fatal("owned target console observer did not complete")
	}
	facts, err := os.ReadFile(witness)
	if err != nil || len(facts) != 13 || strings.Trim(string(facts[:12]), "01") != "" || !strings.Contains("AIU", string(facts[12])) {
		t.Fatal("owned target console facts unavailable")
	}
	attach := "unavailable"
	if facts[12] == 'A' {
		attach = "attached"
	} else if facts[12] == 'I' {
		attach = "invalid-handle"
	}
	t.Logf("P05_CHILD_CONSOLE candidate_exact=%t birth_exact=%t live=%t owned_job=%t attached=%t target_member=%t launcher_member=%t input_mode=%t output_mode=%t observer_standard_pipes=%t handles_closed=%t probe_joined=%t attach_result=%s", facts[0] == '1', facts[1] == '1', facts[2] == '1', facts[3] == '1', facts[4] == '1', facts[5] == '1', facts[6] == '1', facts[7] == '1', facts[8] == '1', facts[9] == '1', facts[10] == '1', true, attach)
}

func p05RunConsoleObserver(t *testing.T, ctx context.Context, job windows.Handle, cmd *exec.Cmd) error {
	t.Helper()
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
	cmd.Cancel = func() error { return windows.TerminateJobObject(job, 1) }
	if err := cmd.Start(); err != nil {
		return err
	}
	joined := false
	defer func() {
		if !joined {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal("owned observer process unavailable")
	}
	defer windows.CloseHandle(h)
	if windows.AssignProcessToJobObject(job, h) != nil {
		t.Fatal("owned observer suspended assignment failed")
	}
	if ctx.Err() != nil {
		_ = windows.TerminateJobObject(job, 1)
		err = cmd.Wait()
		joined = true
		return err
	}
	thread := p05SuspendedPrimaryThread(t, uint32(cmd.Process.Pid))
	count, err := windows.ResumeThread(thread)
	closed := windows.CloseHandle(thread)
	if err != nil || count != 1 || closed != nil {
		t.Fatal("owned observer resume failed")
	}
	err = cmd.Wait()
	joined = true
	return err
}

func p05TargetConsoleObserver(t *testing.T) bool {
	raw := os.Getenv("SYT_P05_NOTTY_OBSERVER")
	if raw == "" {
		return false
	}
	var target p05ConsoleObservation
	if json.Unmarshal([]byte(raw), &target) != nil || target.PID == 0 || target.Birth == 0 || len(target.SHA256) != 64 || !filepath.IsAbs(target.Witness) {
		t.Fatal("owned target observation invalid")
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, target.PID)
	if err != nil {
		t.Fatal("owned target identity unavailable")
	}
	defer windows.CloseHandle(h)
	var birth, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &birth, &exit, &kernel, &user) != nil || uint64(birth.HighDateTime)<<32|uint64(birth.LowDateTime) != target.Birth {
		t.Fatal("owned target birth changed")
	}
	var name [32768]uint16
	size := uint32(len(name))
	if windows.QueryFullProcessImageName(h, 0, &name[0], &size) != nil {
		t.Fatal("owned target image unavailable")
	}
	image, err := os.ReadFile(windows.UTF16ToString(name[:size]))
	if err != nil || p05Hash(image) != target.SHA256 {
		t.Fatal("owned target candidate mismatch")
	}
	p05RedirectDetach(t)
	var live uint32
	var inJob int32
	api := windows.NewLazySystemDLL("kernel32.dll")
	valid, _, _ := api.NewProc("IsProcessInJob").Call(uintptr(h), 0, uintptr(unsafe.Pointer(&inJob)))
	if windows.GetExitCodeProcess(h, &live) != nil || live != 259 || valid == 0 || inJob == 0 {
		t.Fatal("owned target no longer live in observer job")
	}
	facts := []byte("111100000000U")
	ok, _, attachErr := api.NewProc("AttachConsole").Call(uintptr(target.PID))
	if ok != 0 {
		defer func() {
			ok, _, _ := api.NewProc("FreeConsole").Call()
			if ok == 0 {
				t.Error("observer console detach failed")
			}
		}()
		facts[4] = '1'
		facts[12] = 'A'
		var members [64]uint32
		n, _, _ := api.NewProc("GetConsoleProcessList").Call(uintptr(unsafe.Pointer(&members[0])), 64)
		targetFound, helperFound, launcherFound, known := false, false, false, true
		for i := uintptr(0); i < n && i < 64; i++ {
			targetFound = targetFound || members[i] == target.PID
			launcherFound = launcherFound || members[i] == target.Parent
			helperFound = helperFound || members[i] == windows.GetCurrentProcessId()
			known = known && (members[i] == target.PID || members[i] == windows.GetCurrentProcessId() || members[i] == target.Parent)
		}
		if targetFound {
			facts[5] = '1'
		}
		if launcherFound {
			facts[6] = '1'
		}
		if n > 3 || !known || !targetFound || !helperFound {
			t.Fatal("observed candidate console membership uncertain")
		}
		for i, name := range []string{"CONIN$", "CONOUT$"} {
			f, err := os.OpenFile(name, os.O_RDWR, 0)
			if err == nil {
				var mode uint32
				if windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil {
					facts[7+i] = '1'
				}
				if f.Close() != nil {
					t.Fatal("observer witness close failed")
				}
			}
		}

		facts[10] = '1'
		types := api.NewProc("GetFileType")
		std := api.NewProc("GetStdHandle")
		pipes := true
		for _, kind := range []int32{-10, -11, -12} {
			handle, _, _ := std.Call(uintptr(kind))
			typ, _, _ := types.Call(handle)
			pipes = pipes && typ == windows.FILE_TYPE_PIPE
		}
		if pipes {
			facts[9] = '1'
		}
	} else if errors.Is(attachErr, windows.ERROR_INVALID_HANDLE) {
		facts[12] = 'I'
	}
	if windows.GetProcessTimes(h, &birth, &exit, &kernel, &user) != nil || uint64(birth.HighDateTime)<<32|uint64(birth.LowDateTime) != target.Birth || windows.GetExitCodeProcess(h, &live) != nil || live != 259 {
		t.Fatal("owned target birth changed after observation")
	}
	if err := os.WriteFile(target.Witness, facts, 0600); err != nil {
		t.Fatal("observer fixed facts unavailable")
	}
	return true
}

// This opt-in control runs the same signed headless launcher without consent.
// It is diagnostic evidence only and cannot satisfy any host refusal case.
func p05HeadlessVersionDiagnostic(t *testing.T) bool {
	if os.Getenv("SYT_P05_HEADLESS_VERSION_DIAGNOSTIC") != "1" {
		return false
	}
	f := newP05Fixture(t)
	for _, shell := range p05Shells(t) {
		t.Run(filepath.Base(shell)+"-headless-version-control", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			cache := p05Directory(t, f.root, "version-cache-"+filepath.Base(shell))
			original := f.launcher("cached", cache, shell, "version")
			cmd := exec.CommandContext(ctx, original.Args[0], original.Args[1:]...)
			cmd.Env, cmd.Dir = original.Env, original.Dir
			cmd.WaitDelay = 2 * time.Second
			marker := filepath.Join(f.root, "version-initializer-"+filepath.Base(shell))
			p05Write(t, marker, []byte("0"))
			p05NoTTY(cmd, marker)
			cmd.Stdin = strings.NewReader("")
			var out, errout strings.Builder
			cmd.Stdout, cmd.Stderr = &out, &errout
			beforeB, beforeM, beforeS, beforeA := f.bootstrapRequests.Load(), f.manifestRequests.Load(), f.signatureRequests.Load(), f.downloads.Load()
			result := p05RunNoTTY(t, ctx, cmd, f.client, marker+".child")
			marked, err := os.ReadFile(marker)
			initialized := err == nil && string(marked) == "1"
			b, m, s, a := f.bootstrapRequests.Load() > beforeB, f.manifestRequests.Load() > beforeM, f.signatureRequests.Load() > beforeS, f.downloads.Load() > beforeA
			code := p05Exit(result)
			t.Logf("P05_HEADLESS_VERSION exit_zero=%t stdout_nonempty=%t stdout_exact=%t stderr_empty=%t initialized_absent=%t bootstrap_requested=%t manifest_requested=%t signature_requested=%t asset_requested=%t bounded_cancel=%t owned_subtree_joined=true", code == 0, out.Len() > 0, out.String() == "share-your-terminal dev\n", errout.Len() == 0, initialized, b, m, s, a, ctx.Err() != nil)
			if code != 0 || out.String() != "share-your-terminal dev\n" || errout.Len() != 0 || !initialized || !b || !m || !s || !a || ctx.Err() != nil {
				t.Fatal("signed headless version control failed")
			}
		})
	}
	return true
}
