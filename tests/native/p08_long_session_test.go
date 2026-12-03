package native_test

import (
	"bytes"
	"context"
	"flag"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08soak"
)

func p08SoakSelected(name string) bool {
	f := flag.Lookup("test.run")
	return f != nil && f.Value.String() == "^"+name+"$"
}

// TestP08LongSession is explicitly selected once. A full baseline exercises its
// refusal contract without starting an external or real-duration acceptance run.
func TestP08LongSession(t *testing.T) {
	selected := p08SoakSelected("TestP08LongSession") || os.Getenv("SYT_P08_REAL_LONG_RUN") != "" || os.Getenv("SYT_P08_LONG_RUN_INPUT") != ""
	if !selected {
		return
	}
	if os.Getenv("SYT_P08_REAL_LONG_RUN") != "1" {
		t.Fatal("explicit real long-run opt-in required")
	}
	root := p05Source(t)
	in, _, inputRaw, e := p08soak.LoadInput(t.Context(), os.Getenv("SYT_P08_LONG_RUN_INPUT"), root)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), p08soak.Required+2*time.Hour)
	defer cancel()
	argv := p08soak.RuntimeCommand()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = root
	cmd.Env = append(candidate.ToolEnvironment(), "SYT_P08_REAL_LONG_RUN=1", "SYT_P08_LONG_RUN_INPUT="+os.Getenv("SYT_P08_LONG_RUN_INPUT"))
	cmd.WaitDelay = 5 * time.Second
	out, e := os.OpenFile(filepath.Join(in.Output, "runtime.stdout"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer out.Close()
	errout, e := os.OpenFile(filepath.Join(in.Output, "runtime.stderr"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer errout.Close()
	cmd.Stdout = out
	cmd.Stderr = errout
	started := time.Now()
	stop, wait, e := controller.StartOpenSSH(cmd)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- wait() }()
	joined := false
	defer func() {
		if !joined {
			graceful := false
			var owner p08soak.RuntimeOwner
			if _, readErr := p08soak.Read(filepath.Join(in.Output, "runtime-owner.json"), &owner); readErr == nil && owner.RunID == in.RunID && owner.InputSHA == candidate.Digest(inputRaw) && owner.Process.PID > 1 {
				cleanupCtx, end := context.WithTimeout(context.Background(), 3*time.Second)
				birth, probeErr := exec.CommandContext(cleanupCtx, "/bin/ps", "-p", strconv.Itoa(owner.Process.PID), "-o", "lstart=").Output()
				end()
				if probeErr == nil && strings.TrimSpace(string(birth)) == owner.Process.Birth {
					proc, _ := os.FindProcess(owner.Process.PID)
					if proc != nil {
						graceful = proc.Signal(os.Interrupt) == nil
					}
				}
			}
			if !graceful {
				_ = stop()
			}
			select {
			case <-done:
				joined = true
			case <-time.After(15 * time.Second):
				t.Error("runtime graceful failure cleanup exceeded budget; remaining process coverage unknown")
			}
		}
		_ = stop()
		if !joined {
			select {
			case <-done:
				joined = true
			case <-time.After(5 * time.Second):
				t.Error("forced owned runtime join exceeded5s; cleanup incomplete")
			}
		}
	}()
	birthOf := func(pid int) string {
		cctx, end := context.WithTimeout(t.Context(), 3*time.Second)
		defer end()
		b, e := exec.CommandContext(cctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "lstart=").Output()
		if e != nil || len(bytes.TrimSpace(b)) == 0 {
			t.Fatal("native supervision birth unavailable")
		}
		return strings.TrimSpace(string(b))
	}
	childBirth := birthOf(cmd.Process.Pid)
	parentPID := os.Getppid()
	parentBirth := birthOf(parentPID)
	var outer p08soak.Launch
	if _, e = p08soak.Read(filepath.Join(in.Output, "launch-start.json"), &outer); e != nil || outer.PID != parentPID || outer.Birth != parentBirth || outer.InputSHA != candidate.Digest(inputRaw) || outer.RunID != in.RunID {
		t.Fatal("outer collector/native supervisor identity mismatch")
	}
	chainChecked := false
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for waiting := true; waiting; {
		select {
		case e = <-done:
			joined = true
			waiting = false
		case <-ticker.C:
			if !chainChecked {
				var owner p08soak.RuntimeOwner
				if _, e = p08soak.Read(filepath.Join(in.Output, "runtime-owner.json"), &owner); e == nil {
					if owner.ParentPID != cmd.Process.Pid || owner.ParentBirth != childBirth || owner.Process.PID == os.Getpid() || owner.RunID != in.RunID || owner.InputSHA != candidate.Digest(inputRaw) {
						cancel()
						t.Fatal("native/runtime process ownership chain mismatch")
					}
					chainChecked = true
				} else if time.Since(started) > 90*time.Second {
					cancel()
					t.Fatal("runtime ownership registration missing")
				}
			}
			for _, f := range []*os.File{out, errout} {
				i, se := f.Stat()
				if se != nil || i.Size() > 16<<20 {
					cancel()
					t.Error("bounded original runtime output exceeded")
				}
			}
		case <-ctx.Done():
			t.Fatal("real runtime cancelled")
		}
	}
	finished := time.Now()
	if e != nil {
		t.Fatal("real long-run runtime failed; retained private evidence", e)
	}
	if !chainChecked {
		t.Fatal("real runtime process ownership was never observed")
	}
	if out.Sync() != nil || errout.Sync() != nil {
		t.Fatal("runtime evidence sync")
	}
	raw, e := candidate.ReadPrivateEvidence(filepath.Join(in.Output, "runtime.stdout"), 16<<20)
	if e != nil || p08soak.ValidateEvents(raw, "github.com/ZaneL1u/share-your-terminal/tests/integration", "TestP08LongSessionRuntime") != nil {
		t.Fatal("original runtime completion absent")
	}
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	birth, e := exec.Command("/bin/ps", "-p", strconv.Itoa(os.Getpid()), "-o", "lstart=").Output()
	if e != nil || len(bytes.TrimSpace(birth)) == 0 {
		t.Fatal("native supervisor identity unavailable")
	}
	nativeSHA, e := p08soak.HashFile(executable)
	if e != nil {
		t.Fatal(e)
	}
	stderrRaw, e := candidate.ReadPrivateEvidence(filepath.Join(in.Output, "runtime.stderr"), 16<<20)
	if e != nil {
		t.Fatal(e)
	}
	supervision := p08soak.Supervision{ParentPID: parentPID, ParentBirth: parentBirth, ChildBirth: childBirth, Schema: 1, InputSHA: candidate.Digest(inputRaw), RunID: in.RunID, Process: p08soak.Process{PID: os.Getpid(), Birth: strings.TrimSpace(string(birth)), ExecutableSHA: nativeSHA}, ChildPID: cmd.Process.Pid, Argv: argv, CWD: root, Started: started.UTC().Format(time.RFC3339Nano), Finished: finished.UTC().Format(time.RFC3339Nano), Elapsed: int64(finished.Sub(started)), Exit: cmd.ProcessState.ExitCode(), OutSHA: candidate.Digest(raw), ErrSHA: candidate.Digest(stderrRaw)}
	supPath := filepath.Join(in.Output, "supervision.json")
	if p08soak.Write(supPath, supervision) != nil {
		t.Fatal("native supervisor seal")
	}
	sha, e := p08soak.HashFile(supPath)
	if e != nil {
		t.Fatal(e)
	}
	t.Log("SOAK_SUPERVISION " + sha)
}
func TestP08LongSessionEvidence(t *testing.T) {
	selected := p08SoakSelected("TestP08LongSessionEvidence") || os.Getenv("SYT_P08_SELECTED_STAGE") == "long-run" || os.Getenv("SYT_P08_HANDOFF_LONG_RUN") != ""
	if !selected {
		if _, _, e := p08soak.Load(t.Context(), "", p05Source(t), "baseline"); e == nil {
			t.Fatal("absent original run accepted")
		}
		return
	}
	p, r, e := p08soak.Load(t.Context(), os.Getenv("SYT_P08_HANDOFF_LONG_RUN"), p05Source(t), os.Getenv("SA_VERIFY_WAVE_ID"))
	if e != nil {
		t.Fatal(e)
	}
	t.Run("active", func(t *testing.T) {
		if r[0].Mode != "active" || r[0].Operations < p08soak.MinCount {
			t.Fatal("real active observation absent")
		}
	})
	t.Run("idle", func(t *testing.T) {
		if r[1].Mode != "idle" || r[1].Operations != 0 {
			t.Fatal("idle controller traffic")
		}
	})
	t.Run("fault-recovery", func(t *testing.T) {
		if !p.Outcome.UnknownExec || !p.Outcome.UnknownWrite || !p.Outcome.OriginalIdentity {
			t.Fatal("recovery incomplete")
		}
	})
	t.Run("stop-cleanup", func(t *testing.T) {
		if !p.Outcome.ManagedChildrenGone || !p.Outcome.ContainerCleaned {
			t.Fatal("cleanup incomplete")
		}
	})
}
