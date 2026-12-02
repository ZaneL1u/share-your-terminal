package native_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08soak"
)

func p08SoakImpactBoundaries(t *testing.T) {
	t.Helper()
	t.Run("tracking-checkbox-only", func(t *testing.T) {
		old := []byte("header\n- [ ] T006 [US1] long\n- [ ] T007 [US1] audit\n- [ ] T008 [US1] delivery\n")
		good := []byte(strings.Replace(string(old), "[ ] T006", "[x] T006", 1))
		if got, e := p08soak.TrackingChanges(old, good); e != nil || !reflect.DeepEqual(got, []string{"T006"}) {
			t.Fatal("positive SDK tracking")
		}
		for name, bad := range map[string][]byte{"text": []byte(strings.Replace(string(good), "long", "short", 1)), "reverse": old, "other-task": []byte(strings.Replace(string(old), "T006", "T001", 1)), "newline": append(good, '\n'), "indent": []byte(strings.Replace(string(good), "- [x]", " - [x]", 1))} {
			t.Run(name, func(t *testing.T) {
				if _, e := p08soak.TrackingChanges(old, bad); e == nil {
					t.Fatal("non-checkbox change accepted")
				}
			})
		}
	})
	t.Run("new-audit-test-ast", func(t *testing.T) {
		good := []byte("package integration\nimport \"testing\"\nfunc TestP08Audit(t *testing.T){}\n")
		if !p08soak.SafeNewAuditTest(good) {
			t.Fatal("safe new test rejected")
		}
		for name, bad := range map[string]string{"init": "package integration;func init(){}", "var": "package integration;var x=evil()", "TestMain": "package integration;import \"testing\";func TestMain(m *testing.M){}", "helper": "package integration;func helper(){}", "blank-import": "package integration;import _ \"os\";import \"testing\";func TestP08Audit(t *testing.T){}", "new-dependency": "package integration;import \"new.example/dependency\";import \"testing\";func TestP08Audit(t *testing.T){}", "wrong-param": "package integration;func TestP08Audit(t string){}"} {
			t.Run(name, func(t *testing.T) {
				if p08soak.SafeNewAuditTest([]byte(bad)) {
					t.Fatal("new package side effect accepted")
				}
			})
		}
	})
	t.Run("diff-types", func(t *testing.T) {
		h := strings.Repeat("a", 64)
		for _, change := range []p08soak.Change{{Path: "tests/native/p08_long_session_test.go", Kind: "modify", OldSHA: h, NewSHA: h, OldMode: 0644, NewMode: 0644}, {Path: "go.mod", Kind: "modify", OldMode: 0644, NewMode: 0644}, {Path: ".github/workflows/test.yml", Kind: "add", NewMode: 0644}, {Path: "docs/testing/note.md", Kind: "modify", OldMode: 0644, NewMode: 0755}, {Path: "docs/testing/executable.go", Kind: "add", NewMode: 0644}, {Path: "tests/integration/p08_audit_test.go", Kind: "modify", OldMode: 0644, NewMode: 0644}} {
			if p08soak.ValidateChanges([]p08soak.Change{change}, t.TempDir()) == nil {
				t.Fatal("relevant or mode change accepted", change.Path)
			}
		}
	})
	t.Run("sdk-receipt-semantic", func(t *testing.T) {
		accept := p08soak.TrackingAcceptance{Task: "T006", RunID: "run-fixture", AttemptID: "attempt-fixture", AcceptedCommit: strings.Repeat("a", 40)}
		fixture := map[string]any{"schema_version": 1, "data": map[string]any{"id": accept.RunID, "status": "awaiting_host", "accepted_head": accept.AcceptedCommit, "completed_tasks": []any{"P08/P08-05"}, "attempts": []any{map[string]any{"id": accept.AttemptID, "kind": "implement", "phase_id": "P08", "task_id": "P08-05", "status": "integrated"}}}}
		raw, _ := json.Marshal(fixture)
		if p08soak.SDKAcceptance(raw, accept) != nil {
			t.Fatal("positive SDK receipt")
		}
		for _, bad := range []string{strings.Replace(string(raw), "integrated", "candidate", 1), strings.Replace(string(raw), "awaiting_host", "blocked", 1), strings.Replace(string(raw), "P08-05", "P08-06", 1), strings.Replace(string(raw), accept.AcceptedCommit, strings.Repeat("b", 40), 1)} {
			if p08soak.SDKAcceptance([]byte(bad), accept) == nil {
				t.Fatal("wrong SDK acceptance accepted")
			}
		}
	})
	t.Run("exact-impact-envelope", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Log("POSIX file-mode source-transition positive fixture; Windows mode/ACL semantics remain covered separately")
			return
		}
		original, _ := filepath.EvalSymlinks(t.TempDir())
		current, _ := filepath.EvalSymlinks(t.TempDir())
		out, _ := filepath.EvalSymlinks(t.TempDir())
		os.Chmod(out, 0700)
		for _, root := range []string{original, current} {
			cmd := exec.Command("git", "init", "-q", root)
			if cmd.Run() != nil {
				t.Fatal("isolated git fixture")
			}
			os.MkdirAll(filepath.Join(root, "docs/testing"), 0755)
			os.WriteFile(filepath.Join(root, "go.mod"), []byte("module synthetic\n"), 0644)
			os.WriteFile(filepath.Join(root, "main.go"), []byte("package synthetic\n"), 0644)
			os.WriteFile(filepath.Join(root, "docs/testing/note.md"), []byte("old\n"), 0644)
		}
		old, oldRaw, e := p08soak.Snapshot(context.Background(), original)
		if e != nil {
			t.Fatal(e)
		}
		os.WriteFile(filepath.Join(out, "source-snapshot.json"), oldRaw, 0600)
		os.WriteFile(filepath.Join(current, "docs/testing/note.md"), []byte("reviewed new\n"), 0644)
		now, nowRaw, e := p08soak.Snapshot(context.Background(), current)
		if e != nil {
			t.Fatal(e)
		}
		input := filepath.Join(out, "input.json")
		proof := filepath.Join(out, "proof.json")
		rawlog := filepath.Join(out, "original.stdout")
		for _, p := range []string{input, proof, rawlog} {
			os.WriteFile(p, []byte("synthetic-validator-only"), 0600)
		}
		ih, _ := p08soak.HashFile(input)
		ph, _ := p08soak.HashFile(proof)
		rh, _ := p08soak.HashFile(rawlog)
		hash := strings.Repeat("a", 64)
		in := p08soak.Input{OriginalRoot: original, Output: out, HarnessSHA: candidate.Digest(oldRaw), CandidateID: "synthetic", RecordSHA: hash, EnvironmentSHA: hash}
		start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		checks := []p08soak.FreshCheck{}
		for i, argv := range p08soak.FreshCommands() {
			out := filepath.Join(out, fmt.Sprintf("fresh-%d.stdout", i))
			errout := out + ".stderr"
			var b bytes.Buffer
			if i == 0 {
				for _, pkg := range []string{"github.com/ZaneL1u/share-your-terminal/tests/native", "github.com/ZaneL1u/share-your-terminal/tests/integration"} {
					for _, ev := range []map[string]any{{"Action": "start", "Package": pkg}, {"Action": "run", "Package": pkg, "Test": "TestP08LongSessionHarness"}, {"Action": "pass", "Package": pkg, "Test": "TestP08LongSessionHarness"}, {"Action": "pass", "Package": pkg}} {
						raw, _ := json.Marshal(ev)
						b.Write(raw)
						b.WriteByte('\n')
					}
				}
			} else {
				b.WriteString("go run ./tools/checkrepo\nRepository contract, Go formatting, and local documentation links passed.\ngo vet ./...\ngo test -p=1 -count=1 -timeout=10m ./...\n? synthetic [no test files]\ngo run ./tools/checktests -phase P01\nP01: all required contracts and observed subcases executed and passed.\ngit diff --check\n")
			}
			os.WriteFile(out, b.Bytes(), 0600)
			os.WriteFile(errout, nil, 0600)
			checks = append(checks, p08soak.FreshCheck{Argv: argv, CWD: current, HarnessSHA: candidate.Digest(nowRaw), EnvironmentSHA: hash, Started: start.Format(time.RFC3339Nano), Finished: start.Add(time.Second).Format(time.RFC3339Nano), Elapsed: int64(time.Second), TreeUnchanged: true, GOFLAGS: map[bool]string{true: "-json", false: ""}[i == 0], Stdout: out, Stderr: errout, OutSHA: candidate.Digest(b.Bytes()), ErrSHA: candidate.Digest(nil)})
		}
		impact := p08soak.Impact{Schema: 1, OriginalInputSHA: ih, OriginalProofSHA: ph, OriginalRawSHA: rh, OriginalHarnessSHA: in.HarnessSHA, CurrentHarnessSHA: candidate.Digest(nowRaw), CandidateID: in.CandidateID, RecordSHA: hash, EnvironmentSHA: hash, Changes: p08soak.Differences(old, now), FreshChecks: checks, Tracking: []p08soak.TrackingAcceptance{}}
		path := filepath.Join(out, "impact.json")
		write := func(p p08soak.Impact) { b, _ := json.Marshal(p); os.WriteFile(path, b, 0600) }
		write(impact)
		if e := p08soak.ValidateTransition(t.Context(), in, input, current, path); e != nil {
			t.Fatal("positive exact reviewed documentation impact", e)
		}
		if p08soak.ValidateTransition(t.Context(), in, input, current, "") == nil {
			t.Fatal("unreviewed source change accepted")
		}
		for _, kind := range []string{"old-hash", "new-hash", "omit", "extra", "mode", "input", "proof", "raw", "environment", "checks", "echo-check", "old-check-harness", "check-tree", "check-overflow", "check-raw-hash", "check-elapsed"} {
			t.Run(kind, func(t *testing.T) {
				b, _ := json.Marshal(impact)
				var bad p08soak.Impact
				json.Unmarshal(b, &bad)
				switch kind {
				case "old-hash":
					bad.Changes[0].OldSHA = hash
				case "new-hash":
					bad.Changes[0].NewSHA = hash
				case "omit":
					bad.Changes = nil
				case "extra":
					bad.Changes = append(bad.Changes, p08soak.Change{Path: "unreported"})
				case "mode":
					bad.Changes[0].NewMode = 0755
				case "input":
					bad.OriginalInputSHA = hash
				case "proof":
					bad.OriginalProofSHA = hash
				case "raw":
					bad.OriginalRawSHA = hash
				case "environment":
					bad.EnvironmentSHA = "wrong"
				case "checks":
					bad.FreshChecks = nil
				case "echo-check":
					bad.FreshChecks[0].Argv = []string{"echo", "PASS"}
				case "old-check-harness":
					bad.FreshChecks[0].HarnessSHA = hash
				case "check-tree":
					bad.FreshChecks[0].TreeUnchanged = false
				case "check-overflow":
					bad.FreshChecks[1].Overflow = true
				case "check-raw-hash":
					bad.FreshChecks[1].OutSHA = hash
				case "check-elapsed":
					bad.FreshChecks[0].Elapsed = 0
				}
				write(bad)
				if p08soak.ValidateTransition(t.Context(), in, input, current, path) == nil {
					t.Fatal("tampered/omitted/extra transition accepted")
				}
			})
		}
		write(impact)
		os.WriteFile(filepath.Join(current, "extra.go"), []byte("package evil\n"), 0644)
		if p08soak.ValidateTransition(t.Context(), in, input, current, path) == nil {
			t.Fatal("unreported source addition accepted")
		}
		os.Remove(filepath.Join(current, "extra.go"))
		os.WriteFile(filepath.Join(original, "go.mod"), []byte("modified original\n"), 0644)
		if p08soak.ValidateTransition(t.Context(), in, input, current, path) == nil {
			t.Fatal("mutable original source accepted")
		}
	})
}
