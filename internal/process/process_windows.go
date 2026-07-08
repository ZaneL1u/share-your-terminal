package process

import (
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"
)

func validateShell(o *Options) error {
	if o.Shell == "" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			return ErrStart
		}
		o.Shell = filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	}
	if !filepath.IsAbs(o.Shell) {
		return ErrStart
	}
	i, e := os.Stat(o.Shell)
	if e != nil || !i.Mode().IsRegular() {
		return ErrStart
	}
	return nil
}
func launch(o Options, q Request) (result *native, err error) {
	var command *controller.Ephemeral
	args := []string{o.Shell, "-NoLogo", "-NoProfile"}
	if q.Shell {
		args = append(args, "-NoExit", "-Command", "Remove-Module PSReadLine -ErrorAction SilentlyContinue")
	}
	if !q.Shell {
		command, err = controller.NewEphemeral([]byte(q.Command))
		if err != nil {
			return nil, err
		}
		launcher := "try { $s=[IO.File]::ReadAllText('" + strings.ReplaceAll(command.Path(), "'", "''") + "',(New-Object Text.UTF8Encoding($false,$true))); $b=[scriptblock]::Create($s) } catch {exit 1}; & $b; if ($?) {exit 0} else {exit 1}"
		args = append(args, "-NonInteractive", "-Command", launcher)
	}
	var files []*os.File
	var pseudo windows.Handle
	var job windows.Handle
	var pi windows.ProcessInformation
	var attrs *windows.ProcThreadAttributeListContainer
	cleanupFailed := func() {
		if pi.Process != 0 {
			_ = windows.TerminateProcess(pi.Process, 1)
			_, _ = windows.WaitForSingleObject(pi.Process, 5000)
			_ = windows.CloseHandle(pi.Process)
		}
		if pi.Thread != 0 {
			_ = windows.CloseHandle(pi.Thread)
		}
		for _, f := range files {
			_ = f.Close()
		}
		if pseudo != 0 {
			windows.ClosePseudoConsole(pseudo)
		}
		if job != 0 {
			_ = windows.CloseHandle(job)
		}
		if command != nil {
			_ = command.Remove()
		}
	}
	defer func() {
		if attrs != nil {
			attrs.Delete()
		}
		if err != nil {
			cleanupFailed()
		}
	}()
	pipe := func() (*os.File, *os.File, error) {
		a, b, e := os.Pipe()
		if e == nil {
			files = append(files, a, b)
		}
		return a, b, e
	}
	inR, inW, e := pipe()
	if e != nil {
		return nil, e
	}
	outR, outW, e := pipe()
	if e != nil {
		return nil, e
	}
	var errR, errW *os.File
	count := uint32(1)
	if q.Terminal == nil {
		errR, errW, e = pipe()
		if e != nil {
			return nil, e
		}
	} else {
		for op, v := range q.Terminal.Modes {
			if !ValidMode(op, v) {
				return nil, ErrUnsupported
			}
		}
		e = windows.CreatePseudoConsole(windows.Coord{X: int16(q.Terminal.Columns), Y: int16(q.Terminal.Rows)}, windows.Handle(inR.Fd()), windows.Handle(outW.Fd()), 0, &pseudo)
		if e != nil {
			return nil, e
		}
	}
	attrs, e = windows.NewProcThreadAttributeList(count)
	if e != nil {
		return nil, e
	}
	si := windows.StartupInfoEx{}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.ProcThreadAttributeList = attrs.List()
	inherit := false
	if pseudo != 0 {
		// Null standard handles force console initialization, rather than inheriting
		// the target process's redirected streams outside the owned ConPTY.
		si.Flags = windows.STARTF_USESTDHANDLES
		e = attachConsole(attrs, pseudo)
	} else {
		handles := []windows.Handle{windows.Handle(inR.Fd()), windows.Handle(outW.Fd()), windows.Handle(errW.Fd())}
		for _, h := range handles {
			if e = windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); e != nil {
				return nil, e
			}
		}
		si.Flags = windows.STARTF_USESTDHANDLES
		si.StdInput = handles[0]
		si.StdOutput = handles[1]
		si.StdErr = handles[2]
		e = attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0]))
		inherit = true
	}
	if e != nil {
		return nil, e
	}
	job, e = windows.CreateJobObject(nil, nil)
	if e != nil {
		return nil, e
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, e = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); e != nil {
		return nil, e
	}
	app, e := windows.UTF16PtrFromString(o.Shell)
	if e != nil {
		return nil, e
	}
	line := windows.ComposeCommandLine(args)
	line16, e := windows.UTF16PtrFromString(line)
	if e != nil || len(utf16.Encode([]rune(line))) >= 32767 {
		return nil, ErrStart
	}
	cwd, e := windows.UTF16PtrFromString(o.Cwd)
	if e != nil {
		return nil, e
	}
	env := processEnvironment(o.Environment, q.Env)
	block := utf16.Encode([]rune(strings.Join(env, "\x00") + "\x00\x00"))
	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT)
	if pseudo == 0 {
		flags |= windows.CREATE_NO_WINDOW
	}
	if e = windows.CreateProcess(app, line16, nil, nil, inherit, flags, &block[0], cwd, &si.StartupInfo, &pi); e != nil {
		return nil, e
	}
	if e = windows.AssignProcessToJobObject(job, pi.Process); e != nil {
		return nil, e
	}
	if _, e = windows.ResumeThread(pi.Thread); e != nil {
		return nil, e
	}
	_ = windows.CloseHandle(pi.Thread)
	pi.Thread = 0
	_ = inR.Close()
	_ = outW.Close()
	if errW != nil {
		_ = errW.Close()
	}
	var mu sync.Mutex
	var closeOnce sync.Once
	closed := false
	stop := func() error {
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return nil
		}
		return windows.TerminateJobObject(job, 1)
	}
	var input io.WriteCloser = inW
	if q.Terminal != nil {
		input = consoleInput{inW}
	}
	n := &native{stdin: input, stdout: outR, stop: stop}
	if errR != nil {
		n.stderr = errR
	}
	// The output pump stays live while ClosePseudoConsole flushes final output.
	// ClosePseudoConsole may block until drained; cancellation closes our reader
	// before joining the wait path, so shutdown cannot wait on a saturated consumer.
	n.wait = func() Result {
		_, e := windows.WaitForSingleObject(pi.Process, windows.INFINITE)
		r := Result{}
		if e == nil {
			var exit uint32
			e = windows.GetExitCodeProcess(pi.Process, &exit)
			if e == nil {
				r.Exit = exit
				r.HasExit = true
			}
		}
		_ = stop()
		if drainJob(job) != nil {
			r.CleanupErr = ErrCleanup
			r.Err = ErrCleanup
		}
		_ = inW.Close()
		mu.Lock()
		closed = true
		pc := pseudo
		pseudo = 0
		mu.Unlock()
		if pc != 0 {
			windows.ClosePseudoConsole(pc)
		}
		if e != nil {
			r.Err = ErrStart
		}
		return r
	}
	n.cleanup = func() error {
		var result error
		closeOnce.Do(func() {
			mu.Lock()
			closed = true
			mu.Unlock()
			for _, f := range files {
				_ = f.Close()
			}
			if windows.CloseHandle(pi.Process) != nil {
				result = ErrCleanup
			}
			if windows.CloseHandle(job) != nil {
				result = ErrCleanup
			}
			if command != nil {
				if command.Remove() != nil {
					result = ErrCleanup
				}
			}
		})
		return result
	}
	n.signal = func(s string) error {
		switch s {
		case "KILL", "TERM":
			return stop()
		default:
			return ErrUnsupported
		}
	}
	if q.Terminal != nil {
		n.resize = func(t Terminal) error {
			mu.Lock()
			defer mu.Unlock()
			if closed || pseudo == 0 {
				return ErrUnsupported
			}
			return windows.ResizePseudoConsole(pseudo, windows.Coord{X: int16(t.Columns), Y: int16(t.Rows)})
		}
	}
	return n, nil
}

type consoleInput struct{ *os.File }

func (consoleInput) Close() error { return nil }

func drainJob(job windows.Handle) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		var info struct {
			User, Kernel, ThisUser, ThisKernel int64
			Faults, Total, Active, Terminated  uint32
		}
		if windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil) != nil {
			return ErrStart
		}
		if info.Active == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			return ErrStart
		}
		time.Sleep(time.Millisecond)
	}
}

// HPCON is an opaque scalar, not a pointer to memory. Passing its numeric value
// directly to the documented attribute call avoids a fabricated Go pointer.
func attachConsole(attrs *windows.ProcThreadAttributeListContainer, h windows.Handle) error {
	call := windows.NewLazySystemDLL("kernel32.dll").NewProc("UpdateProcThreadAttribute")
	ok, _, e := call.Call(uintptr(unsafe.Pointer(attrs.List())), 0, windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, uintptr(h), unsafe.Sizeof(h), 0, 0)
	if ok == 0 {
		return e
	}
	return nil
}
