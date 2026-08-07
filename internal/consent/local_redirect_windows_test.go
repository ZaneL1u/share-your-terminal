package consent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
)

func TestWindowsRedirectedAbsentTerminal(t *testing.T) {
	if os.Getenv("SYT_CONSENT_ABSENT_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWindowsRedirectedAbsentTerminal$")
		cmd.Env = append(os.Environ(), "SYT_CONSENT_ABSENT_CHILD=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		cmd.Stdin = strings.NewReader("yes\n")
		var out, errout bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errout
		e := cmd.Run()
		exit, ok := e.(*exec.ExitError)
		if !ok || exit.ExitCode() != 3 || out.String() != "DENIED" || errout.Len() != 0 {
			t.Fatal("absent console exact refusal failed")
		}
		writeWindowsRedirectUnitProof(t, "absent", []string{"true-absent-console-forged-pipe-exact-refusal"})
		return
	}
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	cp, _, _ := kernel.NewProc("GetConsoleCP").Call()
	if cp != 0 {
		if windowsConsentConsoleMembership(kernel) != 'o' {
			t.Fatal("absent helper console is shared")
		}
		ok, _, _ := kernel.NewProc("FreeConsole").Call()
		if ok == 0 {
			t.Fatal("exclusive console detach failed")
		}
	}
	for _, name := range []string{"CONIN$", "CONOUT$"} {
		f, e := os.OpenFile(name, os.O_RDWR, 0)
		if e == nil {
			var mode uint32
			valid := windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
			f.Close()
			if valid {
				t.Fatal("real console still available")
			}
		}
	}
	standard := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	for _, f := range standard {
		if term.IsTerminal(int(f.Fd())) {
			t.Fatal("standard stream remains terminal")
		}
	}
	ctx := context.Background()
	g, e := Request(ctx, false, PromptFor("en"))
	if e == nil || g.Check() == nil || WriteLocal(ctx, []byte("synthetic-local-output")) == nil {
		t.Fatal("forged pipe granted consent/output")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 64))
	if e != nil || string(raw) != "yes\n" {
		t.Fatal("forged pipe consumed")
	}
	for i, f := range standard {
		if f != []*os.File{os.Stdin, os.Stdout, os.Stderr}[i] {
			t.Fatal("stream replaced")
		}
		if _, e = f.Stat(); e != nil {
			t.Fatal("standard stream closed")
		}
	}
	fmt.Print("DENIED")
	os.Exit(3)
}

func writeWindowsRedirectUnitProof(t *testing.T, name string, cases []string) {
	t.Helper()
	bin := os.Getenv("SYT_NATIVE_BIN_DIR")
	if bin == "" {
		return
	}
	type source struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}
	entries, e := os.ReadDir(".")
	if e != nil {
		t.Fatal("unit source absent")
	}
	files := []source{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		b, e := os.ReadFile(entry.Name())
		if e != nil {
			t.Fatal("unit source read failed")
		}
		hash := sha256.Sum256(b)
		files = append(files, source{"internal/consent/" + entry.Name(), hex.EncodeToString(hash[:])})
	}
	raw, e := json.Marshal(files)
	if e != nil {
		t.Fatal("unit source encoding failed")
	}
	hash := sha256.Sum256(raw)
	proof := struct {
		SchemaVersion int      `json:"schema_version"`
		OS            string   `json:"os"`
		SourceSHA256  string   `json:"source_sha256"`
		Cases         []string `json:"cases"`
		Completed     bool     `json:"completed"`
	}{1, "windows", hex.EncodeToString(hash[:]), cases, true}
	raw, e = json.Marshal(proof)
	if e != nil || !filepath.IsAbs(bin) {
		t.Fatal("unit proof destination invalid")
	}
	f, e := os.OpenFile(filepath.Join(bin, "p05-consent-"+name+".json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal("unit proof create failed")
	}
	n, e := f.Write(raw)
	closed := f.Close()
	if e != nil || n != len(raw) || closed != nil {
		t.Fatal("unit proof write failed")
	}
}

func windowsRedirectCases() []string {
	return []string{"Unicode-output-and-owned-close", "bounded-ASCII", "empty-default-No", "explicit-No", "backspace", "cancel", "EOF", "escape", "unsupported-Unicode", "control-input", "input-bound", "non-key-context-cancel", "repeated-operations-close-owned-handles", "invalid-and-nonTTY-preserve-stdin", "owned-input-output-restore-close-all-paths"}
}
