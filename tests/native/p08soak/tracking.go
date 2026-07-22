package p08soak

import (
	"bytes"
	"context"
	"os/exec"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

const TrackingFile = "specs/archive/2026-11-03-009-integrated-delivery/tasks.md"

type TrackingAcceptance struct {
	Task           string `json:"native_task"`
	RunID          string `json:"sdk_run_id"`
	AttemptID      string `json:"sdk_attempt_id"`
	AcceptedCommit string `json:"accepted_commit"`
	OldSHA         string `json:"old_tracking_sha256"`
	NewSHA         string `json:"new_tracking_sha256"`
	SDKOutput      string `json:"sdk_output_path"`
	SDKSHA         string `json:"sdk_output_sha256"`
}

// TrackingChanges recognizes only the three future SDK-owned checkbox flips.
// Newline, indentation, task text, ordering, other tasks and reverse flips stay
// byte-for-byte identical. A label or evidence-only boolean cannot waive it.
func TrackingChanges(old, current []byte) ([]string, error) {
	a, b := bytes.Split(old, []byte("\n")), bytes.Split(current, []byte("\n"))
	for _, id := range []string{"T006", "T007", "T008"} {
		count := 0
		for _, line := range a {
			if strings.HasPrefix(string(line), "- [ ] "+id+" ") || strings.HasPrefix(string(line), "- [x] "+id+" ") {
				count++
			}
		}
		if count != 1 {
			return nil, ErrInvalid
		}
	}
	if len(a) != len(b) {
		return nil, ErrInvalid
	}
	tasks := []string{}
	seen := map[string]bool{}
	for i := range a {
		if bytes.Equal(a[i], b[i]) {
			continue
		}
		line := string(a[i])
		task := ""
		for _, id := range []string{"T006", "T007", "T008"} {
			if strings.HasPrefix(line, "- [ ] "+id+" ") {
				task = id
			}
		}
		if task == "" || seen[task] || string(b[i]) != strings.Replace(line, "- [ ] ", "- [x] ", 1) {
			return nil, ErrInvalid
		}
		seen[task] = true
		tasks = append(tasks, task)
	}
	if len(tasks) == 0 {
		return nil, ErrInvalid
	}
	return tasks, nil
}
func SDKAcceptance(raw []byte, p TrackingAcceptance) error {
	var top map[string]any
	if model.DecodeP08Evidence(raw, &top) != nil || top["schema_version"] != float64(1) {
		return ErrInvalid
	}
	data, ok := top["data"].(map[string]any)
	if !ok || data["id"] != p.RunID || data["accepted_head"] != p.AcceptedCommit {
		return ErrInvalid
	}
	status, _ := data["status"].(string)
	if status != "awaiting_host" && status != "completed" {
		return ErrInvalid
	}
	id := map[string]string{"T006": "P08-05", "T007": "P08-06", "T008": "P08-07"}[p.Task]
	if id == "" {
		return ErrInvalid
	}
	completed, ok := data["completed_tasks"].([]any)
	if !ok {
		return ErrInvalid
	}
	found := false
	for _, v := range completed {
		if v == "P08/"+id {
			found = true
		}
	}
	if !found {
		return ErrInvalid
	}
	attempts, ok := data["attempts"].([]any)
	if !ok {
		return ErrInvalid
	}
	matches := 0
	for _, v := range attempts {
		a, ok := v.(map[string]any)
		if !ok {
			return ErrInvalid
		}
		if a["id"] == p.AttemptID {
			if a["kind"] != "implement" || a["phase_id"] != "P08" || a["task_id"] != id || a["status"] != "integrated" {
				return ErrInvalid
			}
			matches++
		}
	}
	if matches != 1 {
		return ErrInvalid
	}
	return nil
}
func validateTracking(ctx context.Context, p Impact, oldRoot, root string, diff []Change) error {
	changes := []Change{}
	for _, c := range diff {
		if c.Path == TrackingFile {
			changes = append(changes, c)
		}
	}
	if len(changes) == 0 {
		if len(p.Tracking) != 0 {
			return ErrInvalid
		}
		return nil
	}
	if len(changes) != 1 {
		return ErrInvalid
	}
	c := changes[0]
	old, e := candidate.ReadFile(oldRoot+"/"+TrackingFile, 1<<20)
	if e != nil {
		return e
	}
	current, e := candidate.ReadFile(root+"/"+TrackingFile, 1<<20)
	if e != nil {
		return e
	}
	tasks, e := TrackingChanges(old, current)
	if e != nil || len(tasks) != len(p.Tracking) {
		return ErrInvalid
	}
	previous := c.OldSHA
	for i, a := range p.Tracking {
		if a.Task != tasks[i] || len(a.AcceptedCommit) != 40 || a.RunID == "" || a.AttemptID == "" || a.OldSHA != previous || !hash(a.NewSHA) || !hash(a.SDKSHA) {
			return ErrInvalid
		}
		raw, e := candidate.ReadPrivateEvidence(a.SDKOutput, 16<<20)
		if e != nil || candidate.Digest(raw) != a.SDKSHA || SDKAcceptance(raw, a) != nil {
			return ErrInvalid
		}
		command := exec.CommandContext(ctx, "git", "show", a.AcceptedCommit+":"+TrackingFile)
		command.Dir = root
		command.Env = candidate.ToolEnvironment()
		after, e := command.Output()
		if e != nil || candidate.Digest(after) != a.NewSHA {
			return ErrInvalid
		}
		command = exec.CommandContext(ctx, "git", "show", a.AcceptedCommit+"^:"+TrackingFile)
		command.Dir = root
		command.Env = candidate.ToolEnvironment()
		before, e := command.Output()
		if e != nil || candidate.Digest(before) != a.OldSHA {
			return ErrInvalid
		}
		one, e := TrackingChanges(before, after)
		if e != nil || len(one) != 1 || one[0] != a.Task {
			return ErrInvalid
		}
		previous = a.NewSHA
	}
	if previous != c.NewSHA {
		return ErrInvalid
	}
	return nil
}
