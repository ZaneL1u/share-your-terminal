package p08soak

import (
	"bytes"
	"context"
	"os/exec"
	"reflect"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

type FreshCheck struct {
	Argv           []string `json:"argv"`
	CWD            string   `json:"cwd"`
	HarnessSHA     string   `json:"harness_sha256"`
	EnvironmentSHA string   `json:"environment_sha256"`
	Started        string   `json:"started"`
	Finished       string   `json:"finished"`
	Elapsed        int64    `json:"monotonic_nanoseconds"`
	Exit           int      `json:"exit_status"`
	TreeUnchanged  bool     `json:"tree_unchanged"`
	Overflow       bool     `json:"overflow"`
	GOFLAGS        string   `json:"goflags"`
	Stdout         string   `json:"stdout_path"`
	Stderr         string   `json:"stderr_path"`
	OutSHA         string   `json:"stdout_sha256"`
	ErrSHA         string   `json:"stderr_sha256"`
}

func FreshCommands() [][]string {
	return [][]string{{"go", "test", "-p=1", "-count=1", "-race", "-timeout=10m", "./tests/native", "./tests/integration", "-run", "^TestP08LongSessionHarness$"}, {"make", "verify"}}
}
func ValidateFreshChecks(ctx context.Context, checks []FreshCheck, root, harness, environment string) error {
	if len(checks) != 2 {
		return ErrInvalid
	}
	for i, c := range checks {
		start, e := time.Parse(time.RFC3339Nano, c.Started)
		finish, e2 := time.Parse(time.RFC3339Nano, c.Finished)
		if e != nil || e2 != nil || !reflect.DeepEqual(c.Argv, FreshCommands()[i]) || c.CWD != root || c.HarnessSHA != harness || c.EnvironmentSHA != environment || c.Exit != 0 || !c.TreeUnchanged || c.Overflow || c.Elapsed <= 0 || c.Elapsed > int64(30*time.Minute) || finish.Before(start) || finish.Sub(start) > 30*time.Minute || abs(int64(finish.Sub(start))-c.Elapsed) > int64(2*time.Second) {
			return ErrInvalid
		}
		out, e := candidate.ReadPrivateEvidence(c.Stdout, 16<<20)
		if e != nil || candidate.Digest(out) != c.OutSHA {
			return ErrInvalid
		}
		errout, e := candidate.ReadPrivateEvidence(c.Stderr, 16<<20)
		if e != nil || candidate.Digest(errout) != c.ErrSHA {
			return ErrInvalid
		}
		if i == 0 {
			if c.GOFLAGS != "-json" {
				return ErrInvalid
			}
			required := map[string][]string{"github.com/ZaneL1u/share-your-terminal/tests/native": {"TestP08LongSessionHarness"}, "github.com/ZaneL1u/share-your-terminal/tests/integration": {"TestP08LongSessionHarness"}}
			if _, e = model.ValidateEvents(bytes.NewReader(out), required); e != nil {
				return ErrInvalid
			}
		} else {
			if c.GOFLAGS != "" {
				return ErrInvalid
			}
			if ValidateBaseline(ctx, root, out) != nil {
				return ErrInvalid
			}
		}
	}
	return nil
}
func ValidateBaseline(ctx context.Context, root string, raw []byte) error {
	text := string(raw)
	markers := []string{"go run ./tools/checkrepo\n", "Repository contract, Go formatting, and local documentation links passed.\n", "go vet ./...\n", "go test -p=1 -count=1 -timeout=10m ./...\n", "go run ./tools/checktests -phase P01\n", "P01: all required contracts and observed subcases executed and passed.\n", "git diff --check\n"}
	previous := -1
	for _, marker := range markers {
		at := strings.Index(text, marker)
		if at <= previous || strings.Count(text, marker) != 1 {
			return ErrInvalid
		}
		previous = at
	}
	for _, reject := range []string{"FAIL", "SKIP", "[no tests to run]", "(cached)"} {
		if strings.Contains(text, reject) {
			return ErrInvalid
		}
	}
	cmd := exec.CommandContext(ctx, "go", "list", "./...")
	cmd.Dir = root
	cmd.Env = candidate.ToolEnvironment()
	packages, e := cmd.Output()
	if e != nil {
		return e
	}
	seen := map[string]bool{}
	for _, p := range strings.Fields(string(packages)) {
		seen[p] = false
	}
	start := strings.Index(text, markers[3]) + len(markers[3])
	end := strings.Index(text, markers[4])
	if end < start {
		return ErrInvalid
	}
	for _, line := range strings.Split(text[start:end], "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || (fields[0] != "ok" && fields[0] != "?") {
			return ErrInvalid
		}
		p := fields[1]
		if _, ok := seen[p]; !ok || seen[p] {
			return ErrInvalid
		}
		if fields[0] == "?" && !strings.HasSuffix(line, "[no test files]") {
			return ErrInvalid
		}
		seen[p] = true
	}
	for _, pass := range seen {
		if !pass {
			return ErrInvalid
		}
	}
	if len(seen) == 0 {
		return ErrInvalid
	}
	return nil
}
