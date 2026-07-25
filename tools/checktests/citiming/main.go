// Command citiming records bounded synthetic-development Go test timing.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

const maxArtifactBytes = 16 << 20
const maxCases = 20000
const directCase = "TestP04SFTPTransfer/real-0-and-1GiB-two-way"

type testEvent struct {
	Time    time.Time `json:"Time"`
	Action  string    `json:"Action"`
	Package string    `json:"Package"`
	Test    string    `json:"Test,omitempty"`
	Elapsed float64   `json:"Elapsed,omitempty"`
	Output  string    `json:"-"`
}

type caseTiming struct {
	Package string     `json:"package"`
	Test    string     `json:"test,omitempty"`
	Start   time.Time  `json:"start"`
	End     *time.Time `json:"end,omitempty"`
	Elapsed *float64   `json:"elapsed_seconds,omitempty"`
	Outcome string     `json:"outcome"`
}

type sourceMode struct {
	Path    string `json:"path"`
	Execute bool   `json:"execute"`
}

func sourceModes(source checkresult.PS7Source) ([]sourceMode, error) {
	modes := make([]sourceMode, 0, len(source.Files))
	for _, f := range source.Files {
		info, e := os.Lstat(filepath.FromSlash(f.Path))
		if e != nil || !info.Mode().IsRegular() {
			return nil, errors.New("source mode inventory unavailable")
		}
		modes = append(modes, sourceMode{f.Path, info.Mode().Perm()&0111 != 0})
	}
	return modes, nil
}

func artifactPath(dir string) error {
	absolute, e := filepath.Abs(dir)
	if e != nil {
		return e
	}
	root, e := os.Getwd()
	if e != nil {
		return e
	}
	relative, e := filepath.Rel(root, absolute)
	if e != nil {
		return e
	}
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil
	}
	// Never mutate authored source or tracked historical evidence.
	if exec.Command("git", "check-ignore", "--quiet", "--", filepath.Join(relative, "summary.json")).Run() != nil {
		return errors.New("timing output must be Git-ignored or outside checkout")
	}
	return nil
}

type timingReport struct {
	ModesBefore     []sourceMode          `json:"modes_before"`
	ModesAfter      []sourceMode          `json:"modes_after"`
	SchemaVersion   int                   `json:"schema_version"`
	EvidenceKind    string                `json:"evidence_kind"`
	Mode            string                `json:"mode"`
	OS              string                `json:"os"`
	Arch            string                `json:"arch"`
	GoVersion       string                `json:"go_version"`
	Argv            []string              `json:"argv"`
	SourceBefore    checkresult.PS7Source `json:"source_before"`
	SourceAfter     checkresult.PS7Source `json:"source_after"`
	SourceUnchanged bool                  `json:"source_unchanged"`
	Started         time.Time             `json:"started"`
	Finished        time.Time             `json:"finished"`
	WallSeconds     float64               `json:"wall_seconds"`
	ProcessExit     int                   `json:"process_exit"`
	CollectorError  string                `json:"collector_error,omitempty"`
	Complete        bool                  `json:"complete"`
	Passed          bool                  `json:"passed"`
	Cases           []caseTiming          `json:"cases"`
}

// Only closed modes are accepted; neither retries nor smaller cases are offered.
func testArgs(mode string) ([]string, error) {
	args := []string{"test", "-json", "-p=1", "-count=1", "-race", "-timeout=10m"}
	switch mode {
	case "suite":
		return append(args, "./..."), nil
	case "direct":
		return append(args, "-v", "./tests/integration", "-run", "^TestP04SFTPTransfer$/^real-0-and-1GiB-two-way$"), nil
	default:
		return nil, errors.New("mode must be suite or direct")
	}
}

type boundedWriter struct {
	dst       io.Writer
	remaining int64
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, errors.New("timing artifact size limit")
	}
	n, e := w.dst.Write(p)
	w.remaining -= int64(n)
	return n, e
}

// collect drains even malformed/oversize streams so evidence errors cannot
// deadlock Go, shorten its budget, or change the underlying failure outcome.
func collect(input io.Reader, events io.Writer, output io.Writer) ([]caseTiming, error) {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	entries := map[string]*caseTiming{}
	enc := json.NewEncoder(&boundedWriter{events, maxArtifactBytes})
	var failure error
	for scanner.Scan() {
		var raw struct {
			Time                          time.Time
			Action, Package, Test, Output string
			Elapsed                       float64
		}
		if e := json.Unmarshal(scanner.Bytes(), &raw); e != nil {
			if failure == nil {
				failure = errors.New("malformed test JSON")
			}
			continue
		}
		if raw.Output != "" {
			if _, e := io.WriteString(output, raw.Output); e != nil && failure == nil {
				failure = e
			}
		}
		if failure != nil {
			continue
		}
		if raw.Action == "output" {
			continue
		} // No test content, paths, grants or environment in artifacts.
		e := testEvent{Time: raw.Time, Action: raw.Action, Package: raw.Package, Test: raw.Test, Elapsed: raw.Elapsed}
		if e.Time.IsZero() || e.Package == "" || math.IsNaN(e.Elapsed) || math.IsInf(e.Elapsed, 0) || e.Elapsed < 0 {
			failure = errors.New("invalid timing event")
			continue
		}
		if err := enc.Encode(e); err != nil {
			failure = err
			continue
		}
		key := e.Package + "\x00" + e.Test
		item := entries[key]
		switch e.Action {
		case "start", "run":
			if (e.Action == "start") != (e.Test == "") || item != nil || len(entries) >= maxCases {
				failure = errors.New("duplicate or excessive timing start")
				continue
			}
			entries[key] = &caseTiming{Package: e.Package, Test: e.Test, Start: e.Time, Outcome: "incomplete"}
		case "pass", "fail", "skip":
			if item == nil || item.End != nil || e.Time.Before(item.Start) {
				failure = errors.New("timing end without start")
				continue
			}
			end, elapsed := e.Time, e.Elapsed
			item.End = &end
			item.Elapsed = &elapsed
			item.Outcome = e.Action
		case "pause", "cont":
			if item == nil || item.End != nil {
				failure = errors.New("timing pause/continue outside case")
			}
		case "build-output", "build-fail":
			// Go 1.26 build events still leave failed process/incomplete tests.
		default:
			failure = errors.New("unknown timing action")
		}
	}
	if scanner.Err() != nil {
		failure = errors.Join(failure, errors.New("incomplete test JSON"))
		_, _ = io.Copy(io.Discard, input)
	}
	cases := make([]caseTiming, 0, len(entries))
	for _, item := range entries {
		cases = append(cases, *item)
	}
	sort.Slice(cases, func(i, j int) bool {
		if cases[i].Package == cases[j].Package {
			return cases[i].Test < cases[j].Test
		}
		return cases[i].Package < cases[j].Package
	})
	return cases, failure
}

func validCompletion(cases []caseTiming, mode string) bool {
	tests := 0
	direct := false
	for _, c := range cases {
		if c.Outcome == "incomplete" || c.Outcome == "fail" {
			return false
		}
		if c.Test != "" && c.Outcome == "pass" {
			tests++
		}
		if c.Test == directCase && c.Outcome == "pass" {
			direct = true
		}
	}
	return tests > 0 && (mode != "direct" || direct)
}

func run(cmd *exec.Cmd, events, output io.Writer) ([]caseTiming, int, error) {
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return nil, 1, e
	}
	if e = cmd.Start(); e != nil {
		return nil, 1, e
	}
	cases, collectionErr := collect(pipe, events, output)
	waitErr := cmd.Wait()
	code := 0
	if waitErr != nil {
		code = 1
		var exit *exec.ExitError
		if errors.As(waitErr, &exit) && exit.ExitCode() > 0 {
			code = exit.ExitCode()
		}
	}
	return cases, code, collectionErr
}

func execute(mode, dir string) int {
	args, e := testArgs(mode)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 2
	}
	if e = artifactPath(dir); e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	before, e := checkresult.PS7Freeze(".")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	modesBefore, e := sourceModes(before)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	// Exclusive directory preserves prior attempts and failed historical artifacts.
	if e = os.MkdirAll(filepath.Dir(dir), 0700); e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	if e = os.Mkdir(dir, 0700); e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	events, e := os.OpenFile(filepath.Join(dir, "events.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	started := time.Now()
	cmd := exec.Command("go", args...)
	cmd.Stderr = os.Stderr
	cases, code, collectErr := run(cmd, events, os.Stdout)
	collectErr = errors.Join(collectErr, events.Close())
	finished := time.Now()
	after, freezeErr := checkresult.PS7Freeze(".")
	collectErr = errors.Join(collectErr, freezeErr)
	modesAfter, modeErr := sourceModes(after)
	collectErr = errors.Join(collectErr, modeErr)
	modeBeforeJSON, _ := json.Marshal(modesBefore)
	modeAfterJSON, _ := json.Marshal(modesAfter)
	unchanged := modeErr == nil && string(modeBeforeJSON) == string(modeAfterJSON) && freezeErr == nil && checkresult.PS7SourceDigest(before) == checkresult.PS7SourceDigest(after)
	complete := validCompletion(cases, mode)
	report := timingReport{ModesBefore: modesBefore, ModesAfter: modesAfter, SchemaVersion: 1, EvidenceKind: "synthetic-development-timing", Mode: mode, OS: runtime.GOOS, Arch: runtime.GOARCH, GoVersion: runtime.Version(), Argv: append([]string{"go"}, args...), SourceBefore: before, SourceAfter: after, SourceUnchanged: unchanged, Started: started.UTC(), Finished: finished.UTC(), WallSeconds: finished.Sub(started).Seconds(), ProcessExit: code, Complete: complete, Cases: cases}
	report.Passed = code == 0 && collectErr == nil && unchanged && complete
	if collectErr != nil {
		report.CollectorError = collectErr.Error()
	}
	summary, e := os.OpenFile(filepath.Join(dir, "summary.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e == nil {
		e = json.NewEncoder(&boundedWriter{summary, maxArtifactBytes}).Encode(report)
		e = errors.Join(e, summary.Close())
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		if code == 0 {
			code = 1
		}
	}
	if !report.Passed && code == 0 {
		code = 1
	}
	return code
}

func main() {
	mode := flag.String("mode", "", "required suite or direct")
	dir := flag.String("output", "", "new ignored synthetic timing artifact directory")
	flag.Parse()
	if flag.NArg() != 0 || *dir == "" {
		fmt.Fprintln(os.Stderr, "usage: citiming -mode suite|direct -output NEW_IGNORED_DIRECTORY")
		os.Exit(2)
	}
	os.Exit(execute(*mode, *dir))
}
