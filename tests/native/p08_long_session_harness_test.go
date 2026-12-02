package native_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08soak"
)

// Synthetic fixtures prove validator refusal boundaries only. They are never
// written as an actual-run handoff or treated as a real-duration observation.
func p08SoakSynthetic() (p08soak.Input, p08soak.Proof, []p08soak.Checkpoint) {
	hash := strings.Repeat("a", 64)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	duration := p08soak.Duration
	in := p08soak.Input{RunID: strings.Repeat("n", 40), CandidateID: "synthetic-not-actual", RecordSHA: hash, HarnessSHA: hash, EnvironmentSHA: hash}
	proc := p08soak.Process{PID: 101, Birth: "synthetic birth", ExecutableSHA: hash}
	active := proc
	active.PID = 102
	idle := proc
	idle.PID = 103
	obs := p08soak.Observation{Started: start.Format(time.RFC3339Nano), Finished: start.Add(duration).Format(time.RFC3339Nano), MonotonicNanoseconds: int64(duration)}
	p := p08soak.Proof{Schema: 1, InputSHA: hash, RunID: in.RunID, CandidateID: in.CandidateID, RecordSHA: hash, HarnessSHA: hash, EnvironmentSHA: hash, Host: "synthetic-validator-only", Privilege: "ordinary", Process: proc, Active: active, Idle: idle, Started: obs.Started, Finished: obs.Finished, Elapsed: int64(duration), ActiveObservation: obs, IdleObservation: obs, DockerImage: "sha256:" + hash, DockerVersion: "synthetic", Limitations: []string{"synthetic", "no real run", "validator fixture"}, Outcome: p08soak.Outcome{NetworkDisconnected: true, NetworkReconnected: true, RelayRestarted: true, OriginalIdentity: true, UnknownExec: true, UnknownWrite: true, IdleSurvived: true, GrantsRemoved: true, ManagedChildrenGone: true, FrozenUnchanged: true, ContainerCleaned: true}}
	records := []p08soak.Checkpoint{}
	for i := 0; i <= int(duration/p08soak.Interval); i++ {
		elapsed := time.Duration(i) * p08soak.Interval
		records = append(records, p08soak.Checkpoint{Sequence: i, Nonce: in.RunID, Process: proc, Active: active, Idle: idle, Elapsed: int64(elapsed), ActiveElapsed: int64(elapsed), IdleElapsed: int64(elapsed), Wall: start.Add(elapsed).Format(time.RFC3339Nano), ActiveOps: uint64(i + 1), ExecSHA: p08soak.ExecDigest(), SFTPSHA: p08soak.TransferDigest(i)})
	}
	return in, p, records
}
func p08SoakEncode(p *p08soak.Proof, c []p08soak.Checkpoint) []byte {
	var b bytes.Buffer
	previous := ""
	for _, r := range c {
		r.PreviousSHA = previous
		raw, _ := json.Marshal(r)
		b.Write(raw)
		b.WriteByte('\n')
		previous = candidate.Digest(raw)
	}
	p.Count = len(c)
	p.CheckpointsSHA = candidate.Digest(b.Bytes())
	return b.Bytes()
}
func p08SoakEventFixture(test string) []byte {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(p08soak.Duration)
	pkg := "github.com/ZaneL1u/share-your-terminal/tests/native"
	var b bytes.Buffer
	for _, e := range []map[string]any{{"Time": start, "Action": "start", "Package": pkg}, {"Time": start, "Action": "run", "Package": pkg, "Test": test}, {"Time": end, "Action": "pass", "Package": pkg, "Test": test, "Elapsed": p08soak.Duration.Seconds()}, {"Time": end, "Action": "pass", "Package": pkg, "Elapsed": p08soak.Duration.Seconds()}} {
		raw, _ := json.Marshal(e)
		b.Write(raw)
		b.WriteByte('\n')
	}
	return b.Bytes()
}
func TestP08LongSessionHarness(t *testing.T) {
	p08SoakImpactBoundaries(t)
	p08SoakNetworkBoundaries(t)
	t.Run("actual-process-chain", func(t *testing.T) {
		_, p, _ := p08SoakSynthetic()
		outer := p08soak.Launch{PID: 201, Birth: "outer-birth"}
		nativeProcess := p.Process
		nativeProcess.PID = 202
		native := p08soak.Supervision{ParentPID: 201, ParentBirth: "outer-birth", Process: nativeProcess, ChildPID: 203, ChildBirth: "runtime-go-birth"}
		owner := p08soak.RuntimeOwner{ParentPID: 203, ParentBirth: "runtime-go-birth", Process: p.Process}
		if p08soak.ValidateProcessChain(outer, native, owner, p) != nil {
			t.Fatal("positive process chain")
		}
		for _, kind := range []string{"outer-pid", "outer-birth", "child-pid", "child-birth", "runtime-pid", "native-reuse"} {
			badNative, badOwner := native, owner
			switch kind {
			case "outer-pid":
				badNative.ParentPID++
			case "outer-birth":
				badNative.ParentBirth = "changed"
			case "child-pid":
				badOwner.ParentPID++
			case "child-birth":
				badOwner.ParentBirth = "changed"
			case "runtime-pid":
				badOwner.Process.PID++
			case "native-reuse":
				badNative.Process.PID = outer.PID
			}
			if p08soak.ValidateProcessChain(outer, badNative, badOwner, p) == nil {
				t.Fatal("PID/birth provenance mismatch accepted", kind)
			}
		}
	})
	t.Run("owned-python-supervision", func(t *testing.T) {
		if runtime.GOOS != "darwin" {
			t.Log("POSIX Python collector regressions are local macOS development evidence only")
			return
		}
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "python3", "-m", "unittest", "discover", "-s", "tests/native/p08soak", "-p", "*_test.py")
		cmd.Dir = p05Source(t)
		cmd.Env = append(p05Environment(), "PYTHONDONTWRITEBYTECODE=1")
		out, e := cmd.CombinedOutput()
		if e != nil || !bytes.Contains(out, []byte("Ran 8 tests")) || !bytes.Contains(out, []byte("OK")) {
			t.Fatalf("actual bounded collector regressions failed: %s", out)
		}
	})
	t.Run("synthetic-validator-positive", func(t *testing.T) {
		in, p, c := p08SoakSynthetic()
		raw := p08SoakEncode(&p, c)
		observed, e := p08soak.Validate(p, in, p.InputSHA, raw)
		if e != nil {
			t.Fatal(e)
		}
		if observed[0].Reconnects != 2 || observed[1].Reconnects != 1 {
			t.Fatal("reconnect counts exceed independently observed active/idle lower bounds")
		}
	})
	mutations := map[string]func(*p08soak.Input, *p08soak.Proof, *[]p08soak.Checkpoint){
		"fabricated-wall": func(_ *p08soak.Input, p *p08soak.Proof, _ *[]p08soak.Checkpoint) {
			finish, _ := time.Parse(time.RFC3339Nano, p.Finished)
			p.Finished = finish.Add(time.Hour).Format(time.RFC3339Nano)
		},
		"exactly-required": func(_ *p08soak.Input, p *p08soak.Proof, _ *[]p08soak.Checkpoint) { p.Elapsed = int64(p08soak.Required) },
		"idle-short": func(_ *p08soak.Input, p *p08soak.Proof, _ *[]p08soak.Checkpoint) {
			p.IdleObservation.MonotonicNanoseconds = int64(p08soak.Required)
		},
		"missing-interval": func(_ *p08soak.Input, _ *p08soak.Proof, c *[]p08soak.Checkpoint) { *c = append((*c)[:5], (*c)[6:]...) },
		"reordered":        func(_ *p08soak.Input, _ *p08soak.Proof, c *[]p08soak.Checkpoint) { (*c)[5], (*c)[6] = (*c)[6], (*c)[5] },
		"truncated":        func(_ *p08soak.Input, _ *p08soak.Proof, c *[]p08soak.Checkpoint) { *c = (*c)[:len(*c)-4] },
		"nonce":            func(_ *p08soak.Input, _ *p08soak.Proof, c *[]p08soak.Checkpoint) { (*c)[6].Nonce = "different" },
		"pid":              func(_ *p08soak.Input, _ *p08soak.Proof, c *[]p08soak.Checkpoint) { (*c)[6].Process.PID++ },
		"birth":            func(_ *p08soak.Input, _ *p08soak.Proof, c *[]p08soak.Checkpoint) { (*c)[6].Idle.Birth = "reused pid" },
		"fakeclock-only": func(_ *p08soak.Input, p *p08soak.Proof, c *[]p08soak.Checkpoint) {
			p.Elapsed = int64(time.Second)
			for i := range *c {
				(*c)[i].Elapsed = int64(time.Millisecond) * int64(i)
			}
		},
		"stale-candidate": func(in *p08soak.Input, _ *p08soak.Proof, _ *[]p08soak.Checkpoint) { in.CandidateID = "other" },
		"changed-environment": func(in *p08soak.Input, _ *p08soak.Proof, _ *[]p08soak.Checkpoint) {
			in.EnvironmentSHA = strings.Repeat("b", 64)
		},
		"changed-harness": func(in *p08soak.Input, _ *p08soak.Proof, _ *[]p08soak.Checkpoint) {
			in.HarnessSHA = strings.Repeat("b", 64)
		},
		"operation-digest": func(_ *p08soak.Input, _ *p08soak.Proof, c *[]p08soak.Checkpoint) {
			(*c)[6].SFTPSHA = strings.Repeat("b", 64)
		},
		"idle-traffic": func(_ *p08soak.Input, _ *p08soak.Proof, c *[]p08soak.Checkpoint) { (*c)[6].IdleOps = 1 },
		"replay":       func(_ *p08soak.Input, p *p08soak.Proof, _ *[]p08soak.Checkpoint) { p.Outcome.UnknownExec = false },
		"stop-late": func(_ *p08soak.Input, p *p08soak.Proof, _ *[]p08soak.Checkpoint) {
			p.Outcome.StopRejectNS[0] = int64(time.Second) + 1
		},
		"cleanup-late": func(_ *p08soak.Input, p *p08soak.Proof, _ *[]p08soak.Checkpoint) {
			p.Outcome.CleanupNS[1] = int64(5*time.Second) + 1
		},
		"min-int": func(_ *p08soak.Input, p *p08soak.Proof, _ *[]p08soak.Checkpoint) { p.Elapsed = math.MinInt64 },
		"max-int": func(_ *p08soak.Input, p *p08soak.Proof, _ *[]p08soak.Checkpoint) {
			p.ActiveObservation.MonotonicNanoseconds = math.MaxInt64
		},
		"checkpoint-min-int": func(_ *p08soak.Input, _ *p08soak.Proof, c *[]p08soak.Checkpoint) { (*c)[6].Elapsed = math.MinInt64 },
		"idle-max-int":       func(_ *p08soak.Input, _ *p08soak.Proof, c *[]p08soak.Checkpoint) { (*c)[6].IdleElapsed = math.MaxInt64 },
		"reverse-wall":       func(_ *p08soak.Input, p *p08soak.Proof, _ *[]p08soak.Checkpoint) { p.Finished = "1000-01-01T00:00:00Z" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			in, p, c := p08SoakSynthetic()
			mutate(&in, &p, &c)
			raw := p08SoakEncode(&p, c)
			if _, e := p08soak.Validate(p, in, p.InputSHA, raw); e == nil {
				t.Fatal("altered synthetic evidence accepted")
			}
		})
	}
	t.Run("checkpoint-chain-tamper", func(t *testing.T) {
		in, p, c := p08SoakSynthetic()
		raw := p08SoakEncode(&p, c)
		raw = bytes.Replace(raw, []byte(`"previous_sha256":""`), []byte(`"previous_sha256":"tampered"`), 1)
		p.CheckpointsSHA = candidate.Digest(raw)
		if _, e := p08soak.Validate(p, in, p.InputSHA, raw); e == nil {
			t.Fatal("tampered chain accepted")
		}
	})
	t.Run("original-event-boundaries", func(t *testing.T) {
		pkg := "github.com/ZaneL1u/share-your-terminal/tests/native"
		test := "TestP08LongSession"
		good := p08SoakEventFixture(test)
		windowStart := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		windowEnd := windowStart.Add(p08soak.Duration)
		if p08soak.ValidateEventWindow(good, windowStart, windowEnd, windowStart, windowEnd) != nil {
			t.Fatal("positive original event timing envelope")
		}
		if p08soak.ValidateEventWindow(good, windowStart.Add(time.Hour), windowEnd.Add(time.Hour), windowStart.Add(time.Hour), windowEnd.Add(time.Hour)) == nil {
			t.Fatal("stale original raw timestamps accepted")
		}
		if p08soak.ValidateEvents(good, pkg, test) != nil {
			t.Fatal("positive raw event fixture rejected")
		}
		lines := bytes.Split(bytes.TrimSpace(good), []byte("\n"))
		bad := map[string][]byte{"tail-close-array": append(append([]byte{}, good...), ']'), "tail-close-object": append(append([]byte{}, good...), '}'), "truncated": bytes.Join(lines[:3], []byte("\n")), "wrong-root": p08SoakEventFixture("TestP08LongSessionEvidence"), "out-of-order": bytes.Join([][]byte{lines[0], lines[2], lines[1], lines[3]}, []byte("\n")), "duplicate-pass": append(append([]byte{}, good...), append(lines[3], '\n')...), "skip": bytes.Replace(good, []byte(`"Action":"pass"`), []byte(`"Action":"skip"`), 1), "wall-only": bytes.ReplaceAll(good, []byte(fmt.Sprintf(`"Elapsed":%d`, int(p08soak.Duration.Seconds()))), []byte(`"Elapsed":1`))}
		for name, raw := range bad {
			t.Run(name, func(t *testing.T) {
				if p08soak.ValidateEvents(raw, pkg, test) == nil {
					t.Fatal("bad original completion accepted")
				}
			})
		}
	})
	t.Run("explicit-dispatch-no-input", func(t *testing.T) {
		for _, name := range []string{"TestP08LongSession", "TestP08LongSessionEvidence"} {
			cmd := exec.Command(os.Args[0], "-test.run=^"+name+"$")
			cmd.Env = p05Environment()
			raw, e := cmd.CombinedOutput()
			if e == nil || bytes.Contains(raw, []byte("SKIP")) {
				t.Fatalf("selected missing-input %s accepted or skipped", name)
			}
		}
	})
	t.Run("private-input-boundaries", func(t *testing.T) {
		root := p05Source(t)
		for _, path := range []string{"", filepath.Join(t.TempDir(), "absent.json")} {
			if _, _, _, e := p08soak.LoadInput(t.Context(), path, root); e == nil {
				t.Fatal("missing protected input accepted")
			}
		}
		p := filepath.Join(t.TempDir(), "malformed.json")
		os.WriteFile(p, []byte(`{"schema_version":1,"schema_version":1}`), 0600)
		var in p08soak.Input
		if _, e := p08soak.Read(p, &in); e == nil {
			t.Fatal("duplicate key accepted")
		}
		os.WriteFile(p, []byte(fmt.Sprintf(`{"schema_version":1,"unknown":%q}`, "value")), 0600)
		if _, e := p08soak.Read(p, &in); e == nil {
			t.Fatal("unknown field accepted")
		}
	})
}
