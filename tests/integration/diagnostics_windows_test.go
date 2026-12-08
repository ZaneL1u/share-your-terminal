package integration

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
)

// publicHostSaturatedDiagnostics runs a second compiled public host in its own
// console with a full stderr pipe; after the relay stops, a console Ctrl-C
// must still join it with exit 0. (The former final-report variant removed
// the host's owned bundle file; the host now owns no on-disk session
// material, so that premise has no successor.)
func publicHostSaturatedDiagnostics(t *testing.T) {
	p := compiledExecution(t)
	invitation := filepath.Join(p.dir, "diagnostics-invite")
	cfg, issuer := "", ""
	for i, a := range p.server.cmd.Args {
		if a == "--config" {
			cfg = p.server.cmd.Args[i+1]
		}
		if a == "--issuer" {
			issuer = p.server.cmd.Args[i+1]
		}
	}
	cmd := exec.Command(p.server.cmd.Args[0], "admin", "invite", "--config", cfg, "--issuer", issuer, "--output", invitation)
	cmd.Env = cleanFixtureEnvironment()
	if raw, e := cmd.CombinedOutput(); e != nil || len(raw) != 0 {
		t.Fatal("synthetic host invitation")
	}
	output := filepath.Join(p.dir, "diagnostics-out")
	errout := filepath.Join(p.dir, "diagnostics-err")
	witness := filepath.Join(p.dir, "diagnostics-witness")
	trigger := filepath.Join(p.dir, "diagnostics-trigger")
	for _, path := range []string{output, errout} {
		if controller.WritePrivate(path, nil) != nil {
			t.Fatal("protected diagnostics stream")
		}
	}
	args := append([]string(nil), p.host.cmd.Args[1:]...)
	for i, a := range args {
		if a == "--invitation-file" {
			args[i+1] = invitation
		}
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	elements := []string{}
	for _, a := range args {
		elements = append(elements, quote(a))
	}
	script := `$ErrorActionPreference='Stop'
[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.IO;
using System.Threading;
using System.Runtime.InteropServices;
public static class GoHostCancellation {
 [StructLayout(LayoutKind.Sequential)] struct SA {public uint Length;public IntPtr Descriptor;[MarshalAs(UnmanagedType.Bool)] public bool Inherit;}
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct Startup {public uint Size;public string Reserved,Desktop,Title;public uint X,Y,XSize,YSize,XChars,YChars,Fill,Flags;public ushort Show,ReservedSize;public IntPtr ReservedData,Input,Output,Error;}
 [StructLayout(LayoutKind.Sequential)] struct Process {public IntPtr Handle,Thread;public uint ID,ThreadID;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFile(string path,uint access,uint share,ref SA security,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcess(string application,StringBuilder command,IntPtr processSecurity,IntPtr threadSecurity,bool inherit,uint flags,IntPtr environment,string directory,ref Startup startup,out Process process);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool CreatePipe(out IntPtr read,out IntPtr write,ref SA security,uint bytes);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeInfo(IntPtr pipe,out uint flags,out uint output,out uint input,out uint instances);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetHandleInformation(IntPtr handle,uint mask,uint flags);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool WriteFile(IntPtr handle,byte[] bytes,uint count,out uint written,IntPtr overlapped);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool AttachConsole(uint process);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool FreeConsole();
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetConsoleCtrlHandler(IntPtr handler,bool ignore);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GenerateConsoleCtrlEvent(uint kind,uint group);
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr handle,out uint code);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateProcess(IntPtr handle,uint code);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool PeekNamedPipe(IntPtr pipe,IntPtr buffer,uint size,IntPtr read,out uint available,IntPtr left);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool ReadFile(IntPtr handle,byte[] bytes,uint count,out uint read,IntPtr overlapped);
 // Drain what the host wrote behind the synthetic fill, for a readable failure.
 static string Pending(IntPtr pipe){var b=new StringBuilder();byte[] chunk=new byte[65536];for(int i=0;i<64;i++){uint avail,got;if(!PeekNamedPipe(pipe,IntPtr.Zero,0,IntPtr.Zero,out avail,IntPtr.Zero)||avail==0)break;if(!ReadFile(pipe,chunk,(uint)Math.Min(avail,(uint)chunk.Length),out got,IntPtr.Zero)||got==0)break;for(int j=0;j<got;j++)if(chunk[j]!=(byte)'f')b.Append((char)chunk[j]);Thread.Sleep(20);}string r=b.ToString();return r.Length>1024?r.Substring(0,1024):r;}
 static string Quote(string value) {var b=new StringBuilder("\"");int slashes=0;foreach(char c in value){if(c=='\\'){slashes++;continue;}if(c=='\"'){b.Append('\\',slashes*2+1);b.Append(c);}else{b.Append('\\',slashes);b.Append(c);}slashes=0;}b.Append('\\',slashes*2);b.Append('"');return b.ToString();}
 public static uint Run(string executable,string[] args,string output,string error,string ready,string trigger,string witness){
  var security=new SA {Length=(uint)Marshal.SizeOf(typeof(SA)),Inherit=true};IntPtr input=IntPtr.Zero,outfile=IntPtr.Zero,errfile=IntPtr.Zero,errorRead=IntPtr.Zero;var process=new Process();bool completed=false,attached=false;
  try {
   input=CreateFile("NUL",0x80000000,3,ref security,3,0,IntPtr.Zero);outfile=CreateFile(output,0x40000000,3,ref security,3,0,IntPtr.Zero);errfile=CreateFile(error,0x40000000,3,ref security,3,0,IntPtr.Zero);
   {CloseHandle(errfile);if(!CreatePipe(out errorRead,out errfile,ref security,4096)||!SetHandleInformation(errorRead,1,0))throw new Exception("stderr pipe unavailable");uint flags,outputSize,inputSize,instances,written;if(!GetNamedPipeInfo(errfile,out flags,out outputSize,out inputSize,out instances)||outputSize==0||outputSize>1048576)throw new Exception("stderr capacity unavailable");byte[] fill=new byte[outputSize];for(int i=0;i<fill.Length;i++)fill[i]=(byte)'f';if(!WriteFile(errfile,fill,(uint)fill.Length,out written,IntPtr.Zero)||written!=fill.Length)throw new Exception("stderr fill failed");}
   if(input==new IntPtr(-1)||outfile==new IntPtr(-1)||errfile==new IntPtr(-1))throw new Exception("protected console stream unavailable");
   var startup=new Startup {Size=(uint)Marshal.SizeOf(typeof(Startup)),Flags=0x100,Input=input,Output=outfile,Error=errfile};var command=new StringBuilder(Quote(executable));foreach(string arg in args)command.Append(" "+Quote(arg));
   // The native test creates a visible dedicated console, not a hidden product
   // mode. Retain the original process handle until exact exit/join observation.
   if(!CreateProcess(executable,command,IntPtr.Zero,IntPtr.Zero,true,0x10,IntPtr.Zero,null,ref startup,out process))throw new Exception("console CLI start failed");
   DateTime deadline=DateTime.UtcNow.AddSeconds(60);
   while(!(File.Exists(ready)&&new FileInfo(ready).Length>0)){if(WaitForSingleObject(process.Handle,0)==0){uint early;GetExitCodeProcess(process.Handle,out early);throw new Exception("console CLI exited before readiness: "+early+"; stderr: "+Pending(errorRead));}if(DateTime.UtcNow>deadline)throw new Exception("console CLI readiness timed out; stderr: "+Pending(errorRead));Thread.Sleep(10);}
   File.WriteAllText(witness,"ready");
   while(!File.Exists(trigger)){if(WaitForSingleObject(process.Handle,0)==0||DateTime.UtcNow>deadline)throw new Exception("host trigger failed");Thread.Sleep(10);}
   FreeConsole();if(!AttachConsole(process.ID))throw new Exception("console attachment unavailable");attached=true;
   if(!SetConsoleCtrlHandler(IntPtr.Zero,true)||!GenerateConsoleCtrlEvent(0,0))throw new Exception("console cancellation event failed");
   if(WaitForSingleObject(process.Handle,5000)!=0)throw new Exception("console CLI cancellation did not join");
   uint exit;if(!GetExitCodeProcess(process.Handle,out exit))throw new Exception("console CLI exit unavailable");completed=true;return exit;
  } finally {
   if(attached){FreeConsole();SetConsoleCtrlHandler(IntPtr.Zero,false);}
   if(process.Handle!=IntPtr.Zero){if(!completed){TerminateProcess(process.Handle,1);WaitForSingleObject(process.Handle,5000);}CloseHandle(process.Handle);}
   if(process.Thread!=IntPtr.Zero)CloseHandle(process.Thread);
   foreach(IntPtr handle in new IntPtr[]{input,outfile,errfile,errorRead})if(handle!=IntPtr.Zero&&handle!=new IntPtr(-1))CloseHandle(handle);
  }
 }
}
'@
` + "[Console]::WriteLine([GoHostCancellation]::Run(" + quote(p.bin) + ",[string[]]@(" + strings.Join(elements, ",") + ")," + quote(output) + "," + quote(errout) + "," + quote(output) + "," + quote(trigger) + "," + quote(witness) + "))\n"
	path := filepath.Join(p.dir, "diagnostics-native-console.ps1")
	if controller.WritePrivate(path, []byte(script)) != nil {
		t.Fatal("protected native diagnostics script")
	}
	// The helper compiles its C# launcher with Add-Type first, which takes
	// far longer on a cold hosted runner than on a warm native host.
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	helper := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", path)
	helper.Env = withoutPS7ModulePath(cleanFixtureEnvironment())
	done := make(chan struct{})
	var raw []byte
	var e error
	go func() { raw, e = helper.CombinedOutput(); close(done) }()
	helperExited := false
	awaitPublicWithin(t, 75*time.Second, func() bool {
		select {
		case <-done:
			helperExited = true
			return true
		default:
		}
		b, e := os.ReadFile(witness)
		return e == nil && string(b) == "ready"
	})
	if helperExited {
		// The helper's output is its own synthetic diagnostics, never user data.
		t.Fatalf("native console helper exited before readiness: %v %q", e, raw)
	}
	p.server.join(t)
	if controller.WritePrivate(trigger, []byte("stop")) != nil {
		t.Fatal("native stop trigger")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("native saturated host failed to join")
	}
	if e != nil || strings.TrimSpace(string(raw)) != "0" {
		t.Fatal("public host console stop failed")
	}
	line, e := os.ReadFile(output)
	if e != nil {
		t.Fatal(e)
	}
	text, complete := strings.CutSuffix(string(line), "\n")
	if _, e = helperclient.ParseCommand(text); e != nil || !complete || strings.Contains(text, "\n") {
		t.Fatal("second host stdout is not exactly one helper line")
	}
}
