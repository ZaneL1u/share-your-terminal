//go:build !windows

package process

import (
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/creack/pty"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
)

func validateShell(o *Options) error {
	if o.Shell == "" {
		o.Shell = os.Getenv("SHELL")
	}
	if o.Shell == "" || !isExecutable(o.Shell) {
		return ErrStart
	}
	return nil
}
func isExecutable(path string) bool {
	if len(path) == 0 || path[0] != '/' {
		return false
	}
	info, e := os.Stat(path)
	return e == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}
func launch(o Options, q Request) (*native, error) {
	args := []string{"-c", q.Command}
	if q.Shell {
		args = nil
	}
	cmd := exec.Command(o.Shell, args...)
	cmd.Dir = o.Cwd
	cmd.Env = processEnvironment(o.Environment, q.Env)
	var parentIn, parentOut, parentErr, childIn, childOut, childErr *os.File
	var e error
	var terminal *os.File
	closeAll := func() {
		for _, f := range []*os.File{parentIn, parentOut, parentErr, childIn, childOut, childErr, terminal} {
			if f != nil {
				_ = f.Close()
			}
		}
	}
	if q.Terminal == nil {
		childIn, parentIn, e = os.Pipe()
		if e != nil {
			return nil, e
		}
		parentOut, childOut, e = os.Pipe()
		if e != nil {
			closeAll()
			return nil, e
		}
		parentErr, childErr, e = os.Pipe()
		if e != nil {
			closeAll()
			return nil, e
		}
		cmd.Stdin = childIn
		cmd.Stdout = childOut
		cmd.Stderr = childErr
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	} else {
		master, slave, err := pty.Open()
		if err != nil {
			return nil, err
		}
		terminal = slave
		fd, err := unix.Dup(int(master.Fd()))
		_ = master.Close()
		if err != nil {
			closeAll()
			return nil, err
		}
		unix.CloseOnExec(fd)
		if err = unix.SetNonblock(fd, true); err != nil {
			_ = unix.Close(fd)
			closeAll()
			return nil, err
		}
		parentOut = os.NewFile(uintptr(fd), "pty")
		parentIn = parentOut
		if e = pty.Setsize(parentOut, &pty.Winsize{Rows: uint16(q.Terminal.Rows), Cols: uint16(q.Terminal.Columns)}); e != nil {
			closeAll()
			return nil, e
		}
		if e = applyModes(slave, q.Terminal.Modes); e != nil {
			closeAll()
			return nil, e
		}
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.Env = append(cmd.Env, "TERM="+q.Terminal.Name)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	}
	stop, wait, signal, e := controller.StartManagedUnix(cmd)
	if e != nil {
		closeAll()
		return nil, e
	}
	for _, f := range []*os.File{childIn, childOut, childErr, terminal} {
		if f != nil {
			_ = f.Close()
		}
	}
	var mu sync.Mutex
	finished := false
	var writer io.WriteCloser = parentIn
	if q.Terminal != nil {
		writer = terminalInput{parentIn}
	}
	n := &native{stdin: writer, stdout: parentOut, stop: stop, cleanup: func() error { return nil }}
	if parentErr != nil {
		n.stderr = parentErr
	}
	n.wait = func() Result {
		e := wait()
		mu.Lock()
		finished = true
		mu.Unlock()
		r := Result{}
		if cmd.ProcessState != nil {
			st, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if ok {
				if st.Signaled() {
					r.Signal = signalName(st.Signal())
				} else {
					r.Exit = uint32(st.ExitStatus())
					r.HasExit = true
				}
			}
		}
		var exit *exec.ExitError
		if e != nil && !errors.As(e, &exit) {
			r.Err = errors.Join(ErrStart, ErrCleanup)
			r.CleanupErr = ErrCleanup
		}
		return r
	}
	n.signal = func(s string) error {
		v, ok := signalValue(s)
		if !ok {
			return ErrUnsupported
		}
		return signal(v)
	}
	if q.Terminal != nil {
		n.resize = func(t Terminal) error {
			mu.Lock()
			defer mu.Unlock()
			if finished {
				return ErrUnsupported
			}
			return pty.Setsize(parentOut, &pty.Winsize{Rows: uint16(t.Rows), Cols: uint16(t.Columns)})
		}
	}
	return n, nil
}
func signalValue(s string) (syscall.Signal, bool) {
	switch s {
	case "HUP":
		return syscall.SIGHUP, true
	case "INT":
		return syscall.SIGINT, true
	case "QUIT":
		return syscall.SIGQUIT, true
	case "TERM":
		return syscall.SIGTERM, true
	case "KILL":
		return syscall.SIGKILL, true
	case "USR1":
		return syscall.SIGUSR1, true
	case "USR2":
		return syscall.SIGUSR2, true
	}
	return 0, false
}
func signalName(s syscall.Signal) string {
	for _, name := range []string{"HUP", "INT", "QUIT", "TERM", "KILL", "USR1", "USR2"} {
		v, _ := signalValue(name)
		if v == s {
			return name
		}
	}
	return "UNKNOWN"
}

type terminalInput struct{ *os.File }

func (terminalInput) Close() error { return nil }
