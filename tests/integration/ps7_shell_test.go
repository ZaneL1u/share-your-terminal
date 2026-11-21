package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"golang.org/x/crypto/ssh"
)

func ps7Encoded(s string) string {
	units := utf16.Encode([]rune(s))
	b := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(b[i*2:], u)
	}
	return base64.StdEncoding.EncodeToString(b)
}
func ps7Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// TestP03PS7ParentShell exercises the real public host. PS7 creates its own
// inherited PSModulePath; neither the fixture nor the wrapper rewrites it.
func TestP03PS7ParentShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("P03_PS7 inapplicable=non-windows")
	}
	pwsh, e := exec.LookPath("pwsh.exe")
	if e != nil {
		if os.Getenv("SYT_PS7_REQUIRED") == "1" {
			t.Fatal("required PS7 unavailable")
		}
		t.Skip("P03_PS7 inapplicable=pwsh-unavailable")
	}
	parentVersion := ""
	p := compiledExecutionWithParent(t, nil, func(cmd *exec.Cmd) {
		version := filepath.Join(cmd.Dir, "ps7-parent-version")
		args, _ := json.Marshal(cmd.Args[1:])
		argvPath := filepath.Join(cmd.Dir, "ps7-host-argv")
		if controller.WritePrivate(argvPath, args) != nil {
			t.Fatal("private parent argv")
		}
		script := "$ErrorActionPreference='Stop';if($PSVersionTable.PSVersion.Major -ne 7){exit 91};[IO.File]::WriteAllText(" + ps7Quote(version) + ",$PSVersionTable.PSVersion.ToString());$a=@(Get-Content -LiteralPath " + ps7Quote(argvPath) + " -Raw | ConvertFrom-Json); & " + ps7Quote(cmd.Path) + " @a;exit $LASTEXITCODE"
		inputPath := filepath.Join(cmd.Dir, "ps7-parent-input")
		if controller.WritePrivate(inputPath, []byte(script)) != nil {
			t.Fatal("private parent script")
		}
		input, e := os.Open(inputPath)
		if e != nil {
			t.Fatal("private parent input")
		}
		t.Cleanup(func() { input.Close() })
		// Only the generic wrapper is encoded in argv. The launch body is private stdin.
		cmd.Path = pwsh
		cmd.Args = []string{pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", ps7Encoded("$s=[Console]::In.ReadToEnd(); & ([scriptblock]::Create($s))")}
		cmd.Stdin = input
		parentVersion = version
	})
	t.Run("parent-version", func(t *testing.T) {
		raw, e := os.ReadFile(parentVersion)
		if e != nil || !regexp.MustCompile(`^7\.[0-9]+\.[0-9]+(?:\.[0-9]+)?$`).Match(raw) {
			t.Fatal("actual parent version unverified")
		}
		t.Log("P03_PS7_PARENT version=" + string(raw))
	})
	synthetic := filepath.Join(p.dir, "ps7-synthetic")
	if controller.WritePrivate(synthetic, []byte("synthetic-ps7-module-input")) != nil {
		t.Fatal("private synthetic input")
	}
	module := "$ErrorActionPreference='Stop';if($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){exit 92};$a=Get-Acl -LiteralPath " + ps7Quote(synthetic) + ";$h=Get-FileHash -LiteralPath " + ps7Quote(synthetic) + " -Algorithm SHA256;if(!$a.Owner -or $h.Hash.Length -ne 64){exit 93};"
	for _, mode := range []string{"native"} {
		t.Run(mode, func(t *testing.T) {
			// The helper connection through the printed line to the gateway.
			cfg := p.helper
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			dial := func() *ssh.Client {
				c, e := helperclient.Dial(ctx, cfg)
				if e != nil {
					t.Fatal("real authenticated route", e)
				}
				t.Cleanup(c.Close)
				return c.Inner()
			}
			conn := dial()
			t.Run("exec-modules-version", func(t *testing.T) {
				var out, errout bytes.Buffer
				r := p03Exec(ctx, conn, module+"[Console]::Write($PSVersionTable.PSVersion.ToString());exit 19", strings.NewReader(""), &out, &errout)
				if !r.HasExit || r.Exit != 19 || r.Missing || errout.Len() != 0 || !regexp.MustCompile(`^5\.1\.[0-9]+\.[0-9]+$`).Match(out.Bytes()) {
					t.Fatal("PS5 module autoload/version/independent exit failed", r, out.Len(), errout.Len())
				}
				t.Log("P03_PS5_CHILD version=" + out.String())
			})
			t.Run("exec-concurrent-binary", func(t *testing.T) {
				var wg sync.WaitGroup
				for _, exit := range []int{19, 37} {
					wg.Add(1)
					go func(exit int) {
						defer wg.Done()
						var out, errout bytes.Buffer
						r := p03Exec(ctx, conn, module+exactCommand(exit), strings.NewReader(""), &out, &errout)
						if !r.HasExit || r.Exit != exit || r.Missing || !bytes.Equal(out.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(errout.Bytes(), []byte{0, 254, 'e'}) {
							t.Error("concurrent exact module exec failed", r)
						}
					}(exit)
				}
				wg.Wait()
			})
			t.Run("exec-subsequent-uint32", func(t *testing.T) {
				var out, errout bytes.Buffer
				r := p03Exec(ctx, conn, module+"exit -2147483647", strings.NewReader(""), &out, &errout)
				if !r.HasExit || r.Exit != 2147483649 || r.Missing || out.Len() != 0 || errout.Len() != 0 {
					t.Fatal("subsequent uint32 failed", r)
				}
			})
			t.Run("command-application-stdin", func(t *testing.T) {
				data := []byte{0, 255, 1, 10, 254}
				var out, errout bytes.Buffer
				r := p03Exec(ctx, conn, module+"[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput());exit 19", bytes.NewReader(data), &out, &errout)
				if !r.HasExit || r.Exit != 19 || r.Missing || !bytes.Equal(out.Bytes(), data) || errout.Len() != 0 {
					t.Fatal("command/application input separation", r)
				}
			})
			t.Run("conpty-modules-utf8-resize-exit", func(t *testing.T) {
				ps7ConPTY(t, conn, nil, module, filepath.Join(p.dir, "ps7-"+mode+"-exit-pid"), false)
			})
			t.Run("conpty-cancel-join", func(t *testing.T) {
				// Canceling an unfinished channel deliberately aborts its transport.
				// Observe the original handle from a second authenticated connection
				// to the same host/session, acquired before cancellation.
				observer := dial()
				ps7ConPTY(t, dial(), observer, module, filepath.Join(p.dir, "ps7-"+mode+"-cancel-pid"), true)
			})
		})
	}
	t.Run("cleanup", func(t *testing.T) {
		p.host.join(t)
		p.server.join(t)
		if p.host.out.String() != "ssh -J "+p.endpoint.Jump+" "+p.endpoint.SessionID+"\n" || p.server.out.Len() != 0 || p.server.err.Len() != 0 {
			t.Fatal("owned public cleanup/content boundary")
		}
		t.Log("P03_PS7_CLEANUP joined=parent,host,server,channels,pumps,job,conpty")
	})
}

type ps7PTYOutput struct {
	mu     sync.Mutex
	data   []byte
	ready  chan struct{}
	marker []byte
	once   sync.Once
}

func (w *ps7PTYOutput) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.data)+len(b) > 1<<20 {
		return 0, io.ErrShortWrite
	}
	w.data = append(w.data, b...)
	marker := w.marker
	if len(marker) == 0 {
		marker = []byte("P03READY中")
	}
	if bytes.Contains(w.data, marker) {
		w.once.Do(func() { close(w.ready) })
	}
	return len(b), nil
}
func (w *ps7PTYOutput) bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.data...)
}
func ps7ConPTY(t *testing.T, c, observer *ssh.Client, module, pidPath string, cancelCase bool) {
	t.Helper()
	ch, requests, e := c.OpenChannel("session", nil)
	if e != nil {
		t.Fatal("ConPTY authenticated channel")
	}
	requestsDone := make(chan struct{})
	var exit uint32
	hasExit := false
	go func() {
		defer close(requestsDone)
		for r := range requests {
			if r.WantReply {
				r.Reply(false, nil)
			}
			if r.Type == "exit-status" && len(r.Payload) == 4 {
				exit = binary.BigEndian.Uint32(r.Payload)
				hasExit = true
			}
		}
	}()
	output := &ps7PTYOutput{ready: make(chan struct{})}
	outputDone := make(chan error, 1)
	stderrDone := make(chan error, 1)
	go func() { _, e := io.Copy(output, ch); outputDone <- e }()
	go func() { _, e := io.Copy(io.Discard, ch.Stderr()); stderrDone <- e }()
	joined := false
	join := func() {
		ch.Close()
		p03Await(t, requestsDone, 10*time.Second, "ConPTY requests did not join")
		select {
		case <-outputDone:
		case <-time.After(10 * time.Second):
			t.Fatal("ConPTY pump did not join")
		}
		select {
		case <-stderrDone:
		case <-time.After(10 * time.Second):
			t.Fatal("ConPTY extended pump did not join")
		}
		joined = true
	}
	defer func() {
		if !joined {
			join()
		}
	}()
	ok, e := ch.SendRequest("pty-req", true, ssh.Marshal(struct {
		Name                         string
		Columns, Rows, Width, Height uint32
		Modes                        string
	}{"xterm", 80, 24, 0, 0, string([]byte{0})}))
	if e != nil || !ok {
		t.Fatal("ConPTY denied")
	}
	ok, e = ch.SendRequest("shell", true, nil)
	if e != nil || !ok {
		t.Fatal("ConPTY shell denied")
	}
	// Construct the sentinel so command echo cannot satisfy the output barrier.
	command := module + "[IO.File]::WriteAllText(" + ps7Quote(pidPath) + ",([string]$PID)+'|'+[string]([Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().Ticks));[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false);[Console]::Write((-join [char[]](80,48,51,82,69,65,68,89,20013)));\r"
	if _, e = io.WriteString(ch, command); e != nil {
		t.Fatal("ConPTY input")
	}
	p03Await(t, output.ready, 15*time.Second, "ConPTY PS5 module UTF8 sentinel absent")
	if _, e = ch.SendRequest("window-change", false, ssh.Marshal(struct{ Columns, Rows, Width, Height uint32 }{111, 37, 0, 0})); e != nil {
		t.Fatal("ConPTY resize")
	}
	if cancelCase {
		// Acquire and validate the original shell handle while it is still waiting
		// for input. The observer's READY barrier precedes channel cancellation;
		// no PID lookup, error swallowing or termination occurs after cancellation.
		query := "$ErrorActionPreference='Stop';$parts=[IO.File]::ReadAllText(" + ps7Quote(pidPath) + ").Split('|');$id=[int]$parts[0];$birth=[long]$parts[1];$p=[Diagnostics.Process]::GetProcessById($id);try{$null=$p.Handle;if($p.StartTime.ToUniversalTime().Ticks -ne $birth){exit 97};[Console]::Write('OBSERVER_READY');if(!$p.WaitForExit(5000)){exit 95};[Console]::Write('SHELL_EXITED');exit 0}finally{$p.Dispose()}"
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		observed := &ps7PTYOutput{ready: make(chan struct{}), marker: []byte("OBSERVER_READY")}
		var errout bytes.Buffer
		observerDone := make(chan helperclient.Result, 1)
		observerJoined := false
		go func() {
			observerDone <- p03Exec(ctx, observer, query, strings.NewReader(""), observed, &errout)
		}()
		defer func() {
			if !observerJoined {
				cancel()
				<-observerDone
			}
		}()
		p03Await(t, observed.ready, 10*time.Second, "original ConPTY handle observer not ready")
		join()
		var r helperclient.Result
		select {
		case r = <-observerDone:
			observerJoined = true
		case <-ctx.Done():
			cancel()
			<-observerDone
			observerJoined = true
			t.Fatal("cancelled shell observer did not join")
		}
		if !r.HasExit || r.Exit != 0 || r.Missing || string(observed.bytes()) != "OBSERVER_READYSHELL_EXITED" || errout.Len() != 0 {
			t.Fatal("ConPTY original-handle observer did not prove exit", r, len(observed.bytes()), errout.Len())
		}
		return
	}
	if _, e = io.WriteString(ch, "exit 19\r"); e != nil {
		t.Fatal("ConPTY exit input")
	}
	p03Await(t, requestsDone, 15*time.Second, "ConPTY exit not observed")
	join()
	if !hasExit || exit != 19 || !bytes.Contains(output.bytes(), []byte("P03READY中")) {
		t.Fatal("ConPTY merged output/status failed")
	}
}
