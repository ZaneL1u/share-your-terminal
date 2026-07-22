// Package p08soak binds a single real-duration observation to immutable product
// assets and the separately measured harness. Wave preparation only consumes it.
package p08soak

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	"github.com/ZaneL1u/share-your-terminal/tests/integration/p08security"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08proof"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

var ErrInvalid = errors.New("P08 real long-session evidence rejected")

// Required is the real continuous duration; Duration adds a margin and Limit
// bounds one observation and its supervising processes.
const Required = model.P08LongRunRequired
const Duration = Required + 2*time.Minute
const Limit = Required + 3*time.Hour
const MinCount = model.P08LongRunSamples
const Interval = 30 * time.Second
const MaxRecords = 3200

type Input struct {
	Mode               string            `json:"mode"`
	OriginalRoot       string            `json:"original_root"`
	Schema             int               `json:"schema_version"`
	OwnerToken         string            `json:"owner_token"`
	CandidateDirectory string            `json:"candidate_directory"`
	RecordSHA          string            `json:"candidate_record_sha256"`
	CandidateID        string            `json:"candidate_id"`
	BuildCommit        string            `json:"build_commit"`
	HarnessSHA         string            `json:"harness_sha256"`
	EnvironmentSHA     string            `json:"environment_sha256"`
	RunID              string            `json:"run_id"`
	Machine            string            `json:"machine_alias"`
	Output             string            `json:"output_directory"`
	Prerequisites      map[string]string `json:"prerequisites"`
}
type Process struct {
	PID           int    `json:"pid"`
	Birth         string `json:"birth"`
	ExecutableSHA string `json:"executable_sha256"`
}
type Checkpoint struct {
	ActiveElapsed int64   `json:"active_elapsed_nanoseconds"`
	IdleElapsed   int64   `json:"idle_elapsed_nanoseconds"`
	ExecSHA       string  `json:"exec_result_sha256"`
	SFTPSHA       string  `json:"sftp_result_sha256"`
	Sequence      int     `json:"sequence"`
	Nonce         string  `json:"nonce"`
	Process       Process `json:"process"`
	Elapsed       int64   `json:"monotonic_nanoseconds"`
	Wall          string  `json:"wall"`
	Active        Process `json:"active_process"`
	Idle          Process `json:"idle_process"`
	ActiveOps     uint64  `json:"active_operations"`
	IdleOps       uint64  `json:"idle_operations"`
	PreviousSHA   string  `json:"previous_sha256"`
}
type Outcome struct {
	NetworkDisconnected bool     `json:"network_disconnected"`
	NetworkReconnected  bool     `json:"network_reconnected"`
	RelayRestarted      bool     `json:"relay_restarted"`
	OriginalIdentity    bool     `json:"original_identity_retained"`
	UnknownExec         bool     `json:"unknown_exec_no_replay"`
	UnknownWrite        bool     `json:"unknown_write_no_replay"`
	IdleSurvived        bool     `json:"idle_survived"`
	StopRejectNS        [2]int64 `json:"stop_rejection_nanoseconds"`
	CleanupNS           [2]int64 `json:"cleanup_nanoseconds"`
	GrantsRemoved       bool     `json:"grants_removed"`
	ManagedChildrenGone bool     `json:"managed_children_gone"`
	FrozenUnchanged     bool     `json:"frozen_unchanged"`
	ContainerCleaned    bool     `json:"container_cleaned"`
}
type Observation struct {
	Started              string `json:"started"`
	Finished             string `json:"finished"`
	MonotonicNanoseconds int64  `json:"monotonic_nanoseconds"`
}
type Proof struct {
	ActiveObservation Observation `json:"active_observation"`
	IdleObservation   Observation `json:"idle_observation"`
	Schema            int         `json:"schema_version"`
	InputSHA          string      `json:"input_sha256"`
	RunID             string      `json:"run_id"`
	CandidateID       string      `json:"candidate_id"`
	RecordSHA         string      `json:"candidate_record_sha256"`
	HarnessSHA        string      `json:"harness_sha256"`
	EnvironmentSHA    string      `json:"environment_sha256"`
	Host              string      `json:"host"`
	Privilege         string      `json:"effective_privilege"`
	Process           Process     `json:"process"`
	Active            Process     `json:"active_process"`
	Idle              Process     `json:"idle_process"`
	Started           string      `json:"started"`
	Finished          string      `json:"finished"`
	Elapsed           int64       `json:"monotonic_nanoseconds"`
	Count             int         `json:"checkpoint_count"`
	CheckpointsSHA    string      `json:"checkpoints_sha256"`
	DockerImage       string      `json:"docker_image"`
	DockerVersion     string      `json:"docker_version"`
	Outcome           Outcome     `json:"outcome"`
	Limitations       []string    `json:"limitations"`
	PublicReady       bool        `json:"public_ready"`
}
type RuntimeOwner struct {
	Network     string  `json:"network"`
	ParentPID   int     `json:"parent_pid"`
	ParentBirth string  `json:"parent_birth"`
	Schema      int     `json:"schema_version"`
	RunID       string  `json:"run_id"`
	InputSHA    string  `json:"input_sha256"`
	Process     Process `json:"process"`
	Container   string  `json:"container"`
	Volume      string  `json:"volume"`
	Label       string  `json:"label"`
}
type Supervision struct {
	ParentPID   int      `json:"parent_pid"`
	ParentBirth string   `json:"parent_birth"`
	ChildBirth  string   `json:"child_go_birth"`
	Schema      int      `json:"schema_version"`
	InputSHA    string   `json:"input_sha256"`
	RunID       string   `json:"run_id"`
	Process     Process  `json:"native_process"`
	ChildPID    int      `json:"child_go_pid"`
	Argv        []string `json:"argv"`
	CWD         string   `json:"cwd"`
	Started     string   `json:"started"`
	Finished    string   `json:"finished"`
	Elapsed     int64    `json:"monotonic_nanoseconds"`
	Exit        int      `json:"exit_status"`
	OutSHA      string   `json:"stdout_sha256"`
	ErrSHA      string   `json:"stderr_sha256"`
}

func RuntimeCommand() []string {
	return []string{"go", "test", "-json", "-count=1", "./tests/integration", "-run", "^TestP08LongSessionRuntime$", "-timeout=4h"}
}
func RuntimeMarker(p Proof) string {
	return fmt.Sprintf("SOAK_RUNTIME_IDENTITY nonce=%s pid=%d birth=%s sha=%s", p.RunID, p.Process.PID, p.Process.Birth, p.Process.ExecutableSHA)
}

type Launch struct {
	GOFLAGS   string   `json:"goflags"`
	OptIn     string   `json:"real_run_opt_in"`
	InputPath string   `json:"input_path"`
	Schema    int      `json:"schema_version"`
	InputSHA  string   `json:"input_sha256"`
	RunID     string   `json:"run_id"`
	Argv      []string `json:"argv"`
	CWD       string   `json:"cwd"`
	PID       int      `json:"pid"`
	Birth     string   `json:"birth"`
	Started   string   `json:"started"`
	Finished  string   `json:"finished"`
	Elapsed   int64    `json:"monotonic_nanoseconds"`
	Exit      int      `json:"exit_status"`
	OutSHA    string   `json:"stdout_sha256"`
	ErrSHA    string   `json:"stderr_sha256"`
	Completed bool     `json:"completed"`
}

func Command() []string {
	return []string{"go", "test", "-count=1", "./tests/native", "-run", "^TestP08LongSession$", "-timeout=5h"}
}
func Write(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return WriteBytes(path, b)
}
func WriteBytes(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e == nil {
		e = c
	}
	return e
}
func Read(path string, v any) ([]byte, error) {
	b, e := candidate.ReadPrivateEvidence(path, 16<<20)
	if e != nil {
		return nil, e
	}
	if model.DecodeP08Evidence(b, v) != nil {
		return nil, ErrInvalid
	}
	return b, nil
}
func HashFile(path string) (string, error) {
	b, e := candidate.ReadFile(path, 128<<20)
	if e != nil {
		return "", e
	}
	return candidate.Digest(b), nil
}
func hash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
func process(p Process) bool {
	return p.PID > 1 && p.Birth != "" && len(p.Birth) < 256 && hash(p.ExecutableSHA)
}
func LoadInput(ctx context.Context, path, root string) (Input, candidate.Record, []byte, error) {
	return loadInput(ctx, path, root, false)
}
func LoadDiagnosticInput(ctx context.Context, path, root string) (Input, candidate.Record, []byte, error) {
	return loadInput(ctx, path, root, true)
}
func loadInput(ctx context.Context, path, root string, diagnostic bool) (Input, candidate.Record, []byte, error) {
	var in Input
	var zero candidate.Record
	raw, e := Read(path, &in)
	if e != nil {
		return in, zero, nil, e
	}
	if in.OriginalRoot != root || !filepath.IsAbs(in.OriginalRoot) || in.Mode != map[bool]string{true: "diagnostic", false: "real"}[diagnostic] || !diagnostic && os.Getenv("SYT_P08_SOAK_SMOKE") != "" || in.Schema != 1 || len(in.OwnerToken) < 32 || len(in.RunID) < 32 || in.Machine == "" || !filepath.IsAbs(in.Output) || controller.CheckDirectory(in.Output) != nil || !hash(in.RecordSHA) || !hash(in.HarnessSHA) || !hash(in.EnvironmentSHA) || len(in.Prerequisites) != 2 {
		return in, zero, nil, ErrInvalid
	}
	var owner struct {
		Schema  int    `json:"schema_version"`
		Token   string `json:"owner_token"`
		Purpose string `json:"purpose"`
	}
	if _, e = Read(filepath.Join(in.Output, "owner-marker.json"), &owner); e != nil || owner.Schema != 1 || owner.Token != in.OwnerToken || owner.Purpose != map[bool]string{true: "p08-long-run-diagnostic", false: "p08-long-run"}[diagnostic] {
		return in, zero, nil, ErrInvalid
	}
	h, e := candidate.HarnessDigest(ctx, root)
	if e != nil || h != in.HarnessSHA || candidate.EnvironmentDigest() != in.EnvironmentSHA {
		return in, zero, nil, ErrInvalid
	}
	if !diagnostic {
		seen := map[string]bool{}
		for path, want := range in.Prerequisites {
			b, e := candidate.ReadPrivateEvidence(path, 16<<20)
			var h model.P08Handoff
			if e != nil || !hash(want) || candidate.Digest(b) != want || model.DecodeP08Evidence(b, &h) != nil || seen[h.Stage] || h.Binding.CandidateID != in.CandidateID || h.Binding.Commit != in.BuildCommit || h.Binding.HarnessSHA256 != in.HarnessSHA || h.Binding.EnvironmentSHA256 != in.EnvironmentSHA {
				return in, zero, nil, ErrInvalid
			}
			switch h.Stage {
			case "native":
				if _, e = p08proof.Load(ctx, path, root, h.Binding.Wave); e != nil {
					return in, zero, nil, e
				}
			case "security":
				if _, _, e = p08security.Load(ctx, path, root, h.Binding.Wave); e != nil {
					return in, zero, nil, e
				}
			default:
				return in, zero, nil, ErrInvalid
			}
			seen[h.Stage] = true
		}
		if !seen["native"] || !seen["security"] {
			return in, zero, nil, ErrInvalid
		}
	}
	b, e := candidate.ReadFile(filepath.Join(in.CandidateDirectory, "candidate.json"), 2<<20)
	if e != nil || candidate.Digest(b) != in.RecordSHA {
		return in, zero, nil, ErrInvalid
	}
	r, e := candidate.Load(ctx, in.CandidateDirectory, false)
	if e != nil {
		return in, zero, nil, e
	}
	if r.Build.Fixture || r.Candidate.Binding.CandidateID != in.CandidateID || r.Candidate.Binding.Commit != in.BuildCommit || !r.Candidate.Binding.Clean {
		return in, zero, nil, ErrInvalid
	}
	return in, r, raw, nil
}

// Validate reconstructs duration and continuity from the complete ordered chain.
// Wall times corroborate monotonic observations; neither alone earns acceptance.
func Validate(p Proof, in Input, inputSHA string, records []byte) ([2]model.P08LongRun, error) {
	var result [2]model.P08LongRun
	bad := func() ([2]model.P08LongRun, error) { return result, ErrInvalid }
	if p.Schema != 1 || p.InputSHA != inputSHA || p.RunID != in.RunID || p.CandidateID != in.CandidateID || p.RecordSHA != in.RecordSHA || p.HarnessSHA != in.HarnessSHA || p.EnvironmentSHA != in.EnvironmentSHA || p.PublicReady || len(p.Limitations) < 3 || !process(p.Process) || !process(p.Active) || !process(p.Idle) || p.Active.PID == p.Idle.PID || p.Host == "" || (p.Privilege != "ordinary" && p.Privilege != "elevated") || !strings.HasPrefix(p.DockerImage, "sha256:") || !hash(strings.TrimPrefix(p.DockerImage, "sha256:")) || p.DockerVersion == "" || p.Count < MinCount || p.Count > MaxRecords || candidate.Digest(records) != p.CheckpointsSHA {
		return bad()
	}
	for _, o := range []Observation{p.ActiveObservation, p.IdleObservation} {
		s, e := time.Parse(time.RFC3339Nano, o.Started)
		f, e2 := time.Parse(time.RFC3339Nano, o.Finished)
		if e != nil || e2 != nil || o.MonotonicNanoseconds <= int64(Required) || o.MonotonicNanoseconds > int64(Limit) || f.Before(s) || f.Sub(s) > Limit || abs(int64(f.Sub(s))-o.MonotonicNanoseconds) > int64(2*time.Second) {
			return bad()
		}
	}
	start, e := time.Parse(time.RFC3339Nano, p.Started)
	finish, e2 := time.Parse(time.RFC3339Nano, p.Finished)
	if e != nil || e2 != nil || p.Elapsed <= int64(Required) || p.Elapsed > int64(Limit) || finish.Before(start) || finish.Sub(start) > Limit || abs(int64(finish.Sub(start))-p.Elapsed) > int64(2*time.Second) {
		return bad()
	}
	for _, o := range []Observation{p.ActiveObservation, p.IdleObservation} {
		s, _ := time.Parse(time.RFC3339Nano, o.Started)
		if s.After(start) || start.Sub(s) > time.Second || o.Finished != p.Finished || abs(o.MonotonicNanoseconds-p.Elapsed) > int64(time.Second) {
			return bad()
		}
	}
	lines := bytes.Split(bytes.TrimSuffix(records, []byte("\n")), []byte("\n"))
	if len(lines) != p.Count {
		return bad()
	}
	var prev Checkpoint
	previous := ""
	var gap int64
	for i, line := range lines {
		var c Checkpoint
		if model.DecodeP08Evidence(line, &c) != nil || c.Sequence != i || c.Nonce != in.RunID || c.Process != p.Process || c.Active != p.Active || c.Idle != p.Idle || c.PreviousSHA != previous || c.IdleOps != 0 || c.ActiveOps != uint64(i+1) || c.ExecSHA != ExecDigest() || c.SFTPSHA != TransferDigest(i) {
			return bad()
		}
		wall, e := time.Parse(time.RFC3339Nano, c.Wall)
		if e != nil || c.Elapsed < 0 || c.Elapsed > int64(Limit) || wall.Before(start) || wall.After(finish) || abs(int64(wall.Sub(start))-c.Elapsed) > int64(2*time.Second) || c.Elapsed < 0 || c.Elapsed > p.Elapsed || c.Elapsed > int64(Limit) {
			return bad()
		}
		for j, o := range []Observation{p.ActiveObservation, p.IdleObservation} {
			s, _ := time.Parse(time.RFC3339Nano, o.Started)
			elapsed := []int64{c.ActiveElapsed, c.IdleElapsed}[j]
			if elapsed < 0 || elapsed > o.MonotonicNanoseconds || elapsed > int64(Limit) || wall.Before(s) || abs(int64(wall.Sub(s))-elapsed) > int64(2*time.Second) {
				return bad()
			}
		}
		if i == 0 {
			if c.Elapsed > int64(time.Minute) {
				return bad()
			}
		} else {
			d := c.Elapsed - prev.Elapsed
			if d <= 0 || d > int64(time.Minute) {
				return bad()
			}
			if d > gap {
				gap = d
			}
		}
		previous = candidate.Digest(line)
		prev = c
	}
	if p.Elapsed-prev.Elapsed < 0 || p.Elapsed-prev.Elapsed > int64(time.Minute) || prev.ActiveElapsed <= int64(Required) || prev.IdleElapsed <= int64(Required) || prev.Elapsed <= int64(Required) {
		return bad()
	}
	o := p.Outcome
	if !o.NetworkDisconnected || !o.NetworkReconnected || !o.RelayRestarted || !o.OriginalIdentity || !o.UnknownExec || !o.UnknownWrite || !o.IdleSurvived || !o.GrantsRemoved || !o.ManagedChildrenGone || !o.FrozenUnchanged || !o.ContainerCleaned {
		return bad()
	}
	for i, mode := range []string{"active", "idle"} {
		observation := []Observation{p.ActiveObservation, p.IdleObservation}[i]
		if o.StopRejectNS[i] < 0 || o.StopRejectNS[i] > int64(time.Second) || o.CleanupNS[i] < 0 || o.CleanupNS[i] > int64(5*time.Second) {
			return bad()
		}
		result[i] = model.P08LongRun{Mode: mode, Started: observation.Started, Finished: observation.Finished, MonotonicNanoseconds: observation.MonotonicNanoseconds, SampleCount: p.Count, MaxGapNanoseconds: gap, Faults: 2, Reconnects: 2, StopRejectMilliseconds: o.StopRejectNS[i] / int64(time.Millisecond), CleanupMilliseconds: o.CleanupNS[i] / int64(time.Millisecond), EventsSHA256: p.CheckpointsSHA}
		if i == 0 {
			result[i].Operations = prev.ActiveOps
		} else {
			result[i].Reconnects = 1
		}
		if model.ValidateP08LongRun(result[i]) != nil {
			return bad()
		}
	}
	return result, nil
}
func abs(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

// ValidateEvents requires actual root run/pass events and the package terminal
// event. Another validator's event cannot replace the original real-run event.
func ValidateEvents(raw []byte, pkg, test string) error {
	type event struct {
		Time                          time.Time
		Action, Package, Test, Output string
		Elapsed                       float64
		FailedBuild                   string
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	state := 0
	var started, ran, passed, last time.Time
	for {
		var e event
		err := dec.Decode(&e)
		if err == io.EOF {
			break
		}
		if err != nil || e.Package != pkg || e.Time.IsZero() || !last.IsZero() && e.Time.Before(last) || e.Test != "" && e.Test != test {
			return ErrInvalid
		}
		last = e.Time
		switch e.Action {
		case "start":
			if state != 0 || e.Test != "" {
				return ErrInvalid
			}
			state = 1
			started = e.Time
		case "run":
			if state != 1 || e.Test != test {
				return ErrInvalid
			}
			state = 2
			ran = e.Time
		case "output":
			if state < 1 || state > 3 {
				return ErrInvalid
			}
		case "pass":
			if e.Elapsed <= Required.Seconds() || e.Elapsed > Limit.Seconds() {
				return ErrInvalid
			}
			if e.Test == test {
				if state != 2 || e.Time.Sub(ran) <= Required || e.Time.Sub(ran) > Limit || abs(int64(e.Time.Sub(ran))-int64(e.Elapsed*1e9)) > int64(2*time.Second) {
					return ErrInvalid
				}
				state = 3
				passed = e.Time
			} else {
				if state != 3 || e.Time.Before(passed) || e.Time.Sub(started) <= Required || abs(int64(e.Time.Sub(started))-int64(e.Elapsed*1e9)) > int64(5*time.Second) {
					return ErrInvalid
				}
				state = 4
			}
		default:
			return ErrInvalid
		}
	}
	if state != 4 {
		return ErrInvalid
	}
	return nil
}
func LoadOriginal(ctx context.Context, path, root, wave string) (Proof, [2]model.P08LongRun, error) {
	var p Proof
	var zero [2]model.P08LongRun
	if wave == "" {
		return p, zero, ErrInvalid
	}
	var in Input
	if _, e := Read(path, &in); e != nil {
		return p, zero, e
	}
	root = in.OriginalRoot
	in, r, inputRaw, e := LoadInput(ctx, path, in.OriginalRoot)
	if e != nil {
		return p, zero, e
	}
	base := in.Output
	var seal map[string]string
	if _, e = Read(filepath.Join(base, "seal.json"), &seal); e != nil {
		return p, zero, e
	}
	required := []string{"input.json", "owner-marker.json", "proof.json", "checkpoints.jsonl", "launch.json", "launch-start.json", "original.stdout", "original.stderr", "runtime.stdout", "runtime.stderr", "supervision.json", "runtime-inspect.json", "docker-stdio-0.stdout", "docker-stdio-0.stderr", "docker-stdio-1.stdout", "docker-stdio-1.stderr", "docker-events.jsonl", "cleanup.json", "source-snapshot.json", "runtime-owner.json", "network-before.json", "network-disconnected.json", "network-after.json", "network-loss.json"}
	if len(seal) != len(required) {
		return p, zero, ErrInvalid
	}
	for _, name := range required {
		b, e := candidate.ReadPrivateEvidence(filepath.Join(base, name), 16<<20)
		if e != nil || candidate.Digest(b) != seal[name] {
			return p, zero, ErrInvalid
		}
	}
	entries, e := os.ReadDir(base)
	if e != nil || len(entries) != len(required)+1 {
		return p, zero, ErrInvalid
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() != "seal.json" && seal[entry.Name()] == "" {
			return p, zero, ErrInvalid
		}
	}
	if _, e = Read(filepath.Join(base, "proof.json"), &p); e != nil {
		return p, zero, e
	}
	checkpoints, e := candidate.ReadPrivateEvidence(filepath.Join(base, "checkpoints.jsonl"), 16<<20)
	if e != nil {
		return p, zero, e
	}
	observed, e := Validate(p, in, candidate.Digest(inputRaw), checkpoints)
	if e != nil {
		return p, zero, e
	}
	var launch Launch
	if _, e = Read(filepath.Join(base, "launch.json"), &launch); e != nil {
		return p, zero, e
	}
	stdout, e := candidate.ReadPrivateEvidence(filepath.Join(base, "original.stdout"), 16<<20)
	if e != nil {
		return p, zero, e
	}
	stderr, e := candidate.ReadPrivateEvidence(filepath.Join(base, "original.stderr"), 16<<20)
	if e != nil {
		return p, zero, e
	}
	if launch.GOFLAGS != "-json" || launch.OptIn != "1" || launch.InputPath != path || launch.Schema != 1 || launch.InputSHA != p.InputSHA || launch.RunID != p.RunID || !reflect.DeepEqual(launch.Argv, Command()) || launch.CWD != root || launch.PID <= 1 || launch.Birth == "" || !launch.Completed || launch.Exit != 0 || launch.Elapsed < p.Elapsed || launch.Elapsed > int64(Limit) || candidate.Digest(stdout) != launch.OutSHA || candidate.Digest(stderr) != launch.ErrSHA {
		return p, zero, ErrInvalid
	}
	var launchStart Launch
	if _, e = Read(filepath.Join(base, "launch-start.json"), &launchStart); e != nil {
		return p, zero, e
	}
	expectedStart := launch
	expectedStart.Finished = ""
	expectedStart.Elapsed = 0
	expectedStart.Exit = -1
	expectedStart.OutSHA = ""
	expectedStart.ErrSHA = ""
	expectedStart.Completed = false
	if !reflect.DeepEqual(launchStart, expectedStart) {
		return p, zero, ErrInvalid
	}
	start, e := time.Parse(time.RFC3339Nano, launch.Started)
	finish, e2 := time.Parse(time.RFC3339Nano, launch.Finished)
	ps, _ := time.Parse(time.RFC3339Nano, p.Started)
	pf, _ := time.Parse(time.RFC3339Nano, p.Finished)
	if e != nil || e2 != nil || start.After(ps) || finish.Before(pf) || abs(int64(finish.Sub(start))-launch.Elapsed) > int64(2*time.Second) {
		return p, zero, ErrInvalid
	}
	if ValidateEvents(stdout, "github.com/ZaneL1u/share-your-terminal/tests/native", "TestP08LongSession") != nil || ValidateEventWindow(stdout, start, finish, ps, pf) != nil {
		return p, zero, ErrInvalid
	}
	runtimeRaw, e := candidate.ReadPrivateEvidence(filepath.Join(base, "runtime.stdout"), 16<<20)
	if e != nil || ValidateEvents(runtimeRaw, "github.com/ZaneL1u/share-your-terminal/tests/integration", "TestP08LongSessionRuntime") != nil {
		return p, zero, ErrInvalid
	}
	var owner RuntimeOwner
	if _, e = Read(filepath.Join(base, "runtime-owner.json"), &owner); e != nil || owner.Schema != 1 || owner.RunID != p.RunID || owner.InputSHA != p.InputSHA || owner.Process != p.Process || owner.ParentPID <= 1 || owner.ParentBirth == "" || owner.Label != "syt-p08-soak-"+p.RunID[:16] || owner.Container != owner.Label+"-product" || owner.Volume != owner.Label+"-state" || owner.Network != owner.Label+"-network" {
		return p, zero, ErrInvalid
	}
	if ValidateNetworkEvidence(base, owner.Network) != nil {
		return p, zero, ErrInvalid
	}
	var supervision Supervision
	supRaw, e := Read(filepath.Join(base, "supervision.json"), &supervision)
	if e != nil {
		return p, zero, e
	}
	runtimeErr, e := candidate.ReadPrivateEvidence(filepath.Join(base, "runtime.stderr"), 16<<20)
	if e != nil {
		return p, zero, e
	}
	if supervision.Schema != 1 || supervision.InputSHA != p.InputSHA || supervision.RunID != p.RunID || !process(supervision.Process) || supervision.Process.PID == p.Process.PID || ValidateProcessChain(launch, supervision, owner, p) != nil || !reflect.DeepEqual(supervision.Argv, RuntimeCommand()) || supervision.CWD != root || supervision.Exit != 0 || supervision.Elapsed < p.Elapsed || supervision.Elapsed > int64(Limit) || supervision.OutSHA != candidate.Digest(runtimeRaw) || supervision.ErrSHA != candidate.Digest(runtimeErr) || !bytes.Contains(runtimeRaw, []byte(RuntimeMarker(p))) || !bytes.Contains(stdout, []byte("SOAK_SUPERVISION "+candidate.Digest(supRaw))) {
		return p, zero, ErrInvalid
	}
	ss, se := time.Parse(time.RFC3339Nano, supervision.Started)
	sf, se2 := time.Parse(time.RFC3339Nano, supervision.Finished)
	if se != nil || se2 != nil || ValidateEventWindow(runtimeRaw, ss, sf, ps, pf) != nil || ValidateRuntimeCheckpoints(runtimeRaw, checkpoints) != nil || ss.Before(start) || ss.After(ps) || sf.Before(pf) || sf.After(finish) || sf.Before(ss) || sf.Sub(ss) > Limit || abs(int64(sf.Sub(ss))-supervision.Elapsed) > int64(2*time.Second) {
		return p, zero, ErrInvalid
	}
	currentHost, e := HostIdentity(ctx, in.Machine)
	if e != nil || currentHost != p.Host || p.Privilege != map[bool]string{true: "elevated", false: "ordinary"}[os.Geteuid() == 0] {
		return p, zero, ErrInvalid
	}
	if r.Candidate.Binding.CandidateID != p.CandidateID {
		return p, zero, ErrInvalid
	}
	parent := os.Getenv("SA_VERIFY_OUTPUT_DIR")
	if !filepath.IsAbs(parent) {
		return p, zero, ErrInvalid
	}
	child, e := os.MkdirTemp(parent, "p08-soak-consumption-")
	if e != nil {
		return p, zero, e
	}
	receipt := struct{ Wave, OriginalRun, OriginalStarted, OriginalFinished, InputSHA, ProofSHA, RawSHA, CheckpointSHA, HarnessSHA, EnvironmentSHA string }{wave, p.RunID, p.Started, p.Finished, p.InputSHA, "", launch.OutSHA, p.CheckpointsSHA, p.HarnessSHA, p.EnvironmentSHA}
	receipt.ProofSHA, _ = HashFile(filepath.Join(base, "proof.json"))
	if e = Write(filepath.Join(child, "consumption.json"), receipt); e != nil {
		return p, zero, e
	}
	return p, observed, nil
}
func RuntimeEnvironment() string {
	b, _ := json.Marshal(struct{ OS, Arch, Go string }{runtime.GOOS, runtime.GOARCH, runtime.Version()})
	return candidate.Digest(b)
}
func CheckpointBytes(c Checkpoint) ([]byte, error) {
	b, e := json.Marshal(c)
	if e != nil {
		return nil, fmt.Errorf("checkpoint encoding: %w", e)
	}
	return b, nil
}

func ExecDigest() string { return candidate.Digest([]byte{0, 255, 'o', 0, 254, 'e', 37}) }
func TransferDigest(seq int) string {
	return candidate.Digest(bytes.Repeat([]byte(fmt.Sprintf("synthetic-soak-%08d-", seq)), 256))
}

// Load requires the closed shared P08 envelope and then independently consumes
// its sealed original observation. A fresh wave never changes original times.
func Load(ctx context.Context, path, root, wave string) (Proof, [2]model.P08LongRun, error) {
	var p Proof
	var zero [2]model.P08LongRun
	harness, e := candidate.HarnessDigest(ctx, root)
	if e != nil {
		return p, zero, e
	}
	h, e := model.LoadP08Handoff(path, "long-run", wave, harness, candidate.EnvironmentDigest())
	if e != nil {
		return p, zero, e
	}
	inputPath := ""
	impactPath := ""
	for name := range h.EvidenceFiles {
		if filepath.Base(name) == "impact.json" {
			if impactPath != "" {
				return p, zero, ErrInvalid
			}
			impactPath = filepath.Join(filepath.Dir(path), name)
		}
		if filepath.Base(name) == "input.json" {
			if inputPath != "" {
				return p, zero, ErrInvalid
			}
			inputPath = filepath.Join(filepath.Dir(path), name)
		}
	}
	if inputPath == "" {
		return p, zero, ErrInvalid
	}
	p, observed, e := LoadOriginal(ctx, inputPath, root, wave)
	if e != nil {
		return p, zero, e
	}
	var original Input
	if _, e := Read(inputPath, &original); e != nil {
		return p, zero, e
	}
	in, r, _, e := LoadInput(ctx, inputPath, original.OriginalRoot)
	if e != nil {
		return p, zero, e
	}
	if p.RunID != h.Binding.Nonce || p.CandidateID != h.Binding.CandidateID || h.Binding.HarnessSHA256 != harness || !reflect.DeepEqual(r.Candidate.Artifacts, h.Artifacts) || !reflect.DeepEqual(r.Candidate.Binding.BuildInputs, h.Binding.BuildInputs) || r.Candidate.Binding.Commit != h.Binding.Commit {
		return p, zero, ErrInvalid
	}
	var seal map[string]string
	if _, e = Read(filepath.Join(in.Output, "seal.json"), &seal); e != nil {
		return p, zero, e
	}
	expected := len(seal) + 1
	if impactPath != "" {
		expected++
	}
	if len(h.EvidenceFiles) != expected {
		return p, zero, ErrInvalid
	}
	for n, want := range h.EvidenceFiles {
		if filepath.Base(n) == "impact.json" {
			continue
		}
		if filepath.Dir(filepath.Join(filepath.Dir(path), n)) != in.Output {
			return p, zero, ErrInvalid
		}
		if filepath.Base(n) == "seal.json" {
			got, e := HashFile(filepath.Join(in.Output, "seal.json"))
			if e != nil || got != want {
				return p, zero, ErrInvalid
			}
		} else if seal[filepath.Base(n)] != want {
			return p, zero, ErrInvalid
		}
	}
	if e = ValidateTransition(ctx, in, inputPath, root, impactPath); e != nil {
		return p, zero, e
	}
	return p, observed, nil
}

// Prepare consumes an already sealed completed run and emits only a current-wave
// handoff. Its explicit input/output paths remain coordinator owned.
func Prepare(ctx context.Context, inputPath, handoff, root, wave, impactPath string) error {
	if _, _, e := LoadOriginal(ctx, inputPath, root, wave); e != nil {
		return e
	}
	var original Input
	if _, e := Read(inputPath, &original); e != nil {
		return e
	}
	in, r, _, e := LoadInput(ctx, inputPath, original.OriginalRoot)
	if e != nil {
		return e
	}
	if filepath.Dir(inputPath) != in.Output || !filepath.IsAbs(handoff) || controller.CheckDirectory(filepath.Dir(handoff)) != nil {
		return ErrInvalid
	}
	var seal map[string]string
	if _, e = Read(filepath.Join(in.Output, "seal.json"), &seal); e != nil {
		return e
	}
	refs := map[string]string{}
	for name, hash := range seal {
		rel, e := filepath.Rel(filepath.Dir(handoff), filepath.Join(in.Output, name))
		if e != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return ErrInvalid
		}
		refs[filepath.ToSlash(rel)] = hash
	}
	hash, e := HashFile(filepath.Join(in.Output, "seal.json"))
	if e != nil {
		return e
	}
	rel, e := filepath.Rel(filepath.Dir(handoff), filepath.Join(in.Output, "seal.json"))
	if e != nil || strings.HasPrefix(rel, "..") {
		return ErrInvalid
	}
	refs[filepath.ToSlash(rel)] = hash
	binding := r.Candidate.Binding
	if e = ValidateTransition(ctx, in, inputPath, root, impactPath); e != nil {
		return e
	}
	binding.HarnessSHA256, e = candidate.HarnessDigest(ctx, root)
	if e != nil {
		return e
	}
	if impactPath != "" {
		rel, e := filepath.Rel(filepath.Dir(handoff), impactPath)
		if e != nil || strings.HasPrefix(rel, "..") || filepath.Base(rel) != "impact.json" {
			return ErrInvalid
		}
		hash, e := HashFile(impactPath)
		if e != nil {
			return e
		}
		refs[filepath.ToSlash(rel)] = hash
	}
	binding.EnvironmentSHA256 = in.EnvironmentSHA
	binding.Wave = wave
	binding.Nonce = in.RunID
	h := model.P08Handoff{Schema: 1, Stage: "long-run", Binding: binding, Artifacts: r.Candidate.Artifacts, EvidenceFiles: refs}
	temp := handoff + ".new-" + in.RunID
	if e = Write(temp, h); e != nil {
		return e
	}
	if e = os.Rename(temp, handoff); e != nil {
		return e
	}
	return nil
}

func ValidateEventWindow(raw []byte, begin, end, observedBegin, observedEnd time.Time) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var first, last time.Time
	for {
		var e struct {
			Time         time.Time
			Action, Test string
		}
		err := dec.Decode(&e)
		if err == io.EOF {
			break
		}
		if err != nil {
			return ErrInvalid
		}
		if e.Test == "" && e.Action == "start" {
			first = e.Time
		}
		if e.Test == "" && e.Action == "pass" {
			last = e.Time
		}
	}
	if first.IsZero() || last.IsZero() || first.Before(begin) || first.After(observedBegin) || last.Before(observedEnd) || last.After(end) {
		return ErrInvalid
	}
	return nil
}
func ValidateRuntimeCheckpoints(events, records []byte) error {
	dec := json.NewDecoder(bytes.NewReader(events))
	markers := []string{}
	for {
		var e struct{ Output string }
		err := dec.Decode(&e)
		if err == io.EOF {
			break
		}
		if err != nil {
			return ErrInvalid
		}
		at := strings.Index(e.Output, "SOAK_CHECKPOINT ")
		if at >= 0 {
			markers = append(markers, strings.TrimSpace(e.Output[at:]))
		}
	}
	lines := bytes.Split(bytes.TrimSuffix(records, []byte("\n")), []byte("\n"))
	if len(markers) != len(lines) {
		return ErrInvalid
	}
	for i, line := range lines {
		var c Checkpoint
		if model.DecodeP08Evidence(line, &c) != nil || markers[i] != fmt.Sprintf("SOAK_CHECKPOINT sequence=%d elapsed_ns=%d active_ops=%d nonce=%s", c.Sequence, c.Elapsed, c.ActiveOps, c.Nonce) {
			return ErrInvalid
		}
	}
	return nil
}

func ValidateNetworkEvidence(base, network string) error {
	type binding struct{ HostIP, HostPort string }
	type settings struct {
		Networks map[string]struct{ IPAddress string }
		Ports    map[string][]binding
	}
	var before, disconnected, after settings
	for file, out := range map[string]*settings{"network-before.json": &before, "network-disconnected.json": &disconnected, "network-after.json": &after} {
		b, e := candidate.ReadPrivateEvidence(filepath.Join(base, file), 1<<20)
		if e != nil || json.Unmarshal(b, out) != nil {
			return ErrInvalid
		}
	}
	ip := net.ParseIP(before.Networks[network].IPAddress)
	if len(before.Networks) != 1 || ip == nil || !ip.IsPrivate() || after.Networks[network].IPAddress != ip.String() || len(after.Networks) != 1 || disconnected.Networks[network].IPAddress != "" || len(before.Ports) != 2 || !reflect.DeepEqual(before.Ports, after.Ports) {
		return ErrInvalid
	}
	for _, bindings := range before.Ports {
		if len(bindings) != 1 || bindings[0].HostIP != "127.0.0.1" || bindings[0].HostPort == "" {
			return ErrInvalid
		}
	}
	var loss struct{ Observed, Error string }
	if _, e := Read(filepath.Join(base, "network-loss.json"), &loss); e != nil || loss.Error == "" || len(loss.Error) > 4096 {
		return ErrInvalid
	}
	if _, e := time.Parse(time.RFC3339Nano, loss.Observed); e != nil {
		return ErrInvalid
	}
	return nil
}

// HostIdentity includes the actual native OS release/build alongside the shared
// OS/arch/Go fingerprint; OS updates invalidate reuse of this observation.
func HostIdentity(ctx context.Context, machine string) (string, error) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		return "", ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/sw_vers")
	cmd.Env = candidate.ToolEnvironment()
	raw, e := cmd.Output()
	if e != nil || len(raw) == 0 || len(raw) > 4096 {
		return "", ErrInvalid
	}
	return machine + "/" + runtime.GOOS + "/" + runtime.GOARCH + "/" + runtime.Version() + "/" + strings.TrimSpace(string(raw)), nil
}

func ValidateProcessChain(outer Launch, native Supervision, owner RuntimeOwner, p Proof) error {
	if outer.PID <= 1 || outer.Birth == "" || native.ParentPID != outer.PID || native.ParentBirth != outer.Birth || native.ChildPID <= 1 || native.ChildPID != owner.ParentPID || native.ChildBirth == "" || native.ChildBirth != owner.ParentBirth || owner.Process != p.Process || !process(native.Process) || native.Process.PID == outer.PID || native.ChildPID == outer.PID || native.ChildPID == native.Process.PID || p.Process.PID == native.Process.PID || p.Process.PID == native.ChildPID {
		return ErrInvalid
	}
	return nil
}
