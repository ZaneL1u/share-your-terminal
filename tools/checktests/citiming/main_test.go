package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

const syntheticEvents = `{"Time":"2026-10-08T00:00:00Z","Action":"start","Package":"synthetic"}
{"Time":"2026-10-08T00:00:01Z","Action":"run","Package":"synthetic","Test":"TestSynthetic"}
{"Time":"2026-10-08T00:00:01Z","Action":"output","Package":"synthetic","Test":"TestSynthetic","Output":"synthetic-private-content\n"}
{"Time":"2026-10-08T00:00:03Z","Action":"pass","Package":"synthetic","Test":"TestSynthetic","Elapsed":2}
{"Time":"2026-10-08T00:00:04Z","Action":"pass","Package":"synthetic","Elapsed":4}
`

func TestTimingClosedCommands(t *testing.T) {
	for mode, want := range map[string][]string{
		"suite":  {"test", "-json", "-p=1", "-count=1", "-race", "-timeout=10m", "./..."},
		"direct": {"test", "-json", "-p=1", "-count=1", "-race", "-timeout=10m", "-v", "./tests/integration", "-run", "^TestP04SFTPTransfer$/^real-0-and-1GiB-two-way$"},
	} {
		got, e := testArgs(mode)
		if e != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(mode, got, e)
		}
	}
	if _, e := testArgs("reduced"); e == nil {
		t.Fatal("accepted arbitrary mode")
	}
}

func TestTimingCollectPreservesEventsWithoutContent(t *testing.T) {
	var events, output bytes.Buffer
	cases, e := collect(strings.NewReader(syntheticEvents), &events, &output)
	if e != nil || !validCompletion(cases, "suite") {
		t.Fatal(cases, e)
	}
	if strings.Contains(events.String(), "private-content") || !strings.Contains(output.String(), "private-content") {
		t.Fatal("content storage/output contract")
	}
	if len(cases) != 2 || cases[1].Outcome != "pass" || cases[1].Elapsed == nil || *cases[1].Elapsed != 2 || cases[1].End == nil {
		t.Fatal(cases)
	}
	var event testEvent
	for _, line := range strings.Split(strings.TrimSpace(events.String()), "\n") {
		if json.Unmarshal([]byte(line), &event) != nil {
			t.Fatal("not JSON")
		}
	}
	if validCompletion(cases, "direct") {
		t.Fatal("direct missing real case accepted")
	}
}

func TestTimingIncompleteFailureAndBounds(t *testing.T) {
	for name, input := range map[string]string{
		"timeout": strings.Split(syntheticEvents, `{"Time":"2026-10-08T00:00:03Z"`)[0],
		"fail":    strings.ReplaceAll(syntheticEvents, `"Action":"pass"`, `"Action":"fail"`),
		"missing": "", "skip": strings.ReplaceAll(syntheticEvents, `"Action":"pass"`, `"Action":"skip"`),
	} {
		t.Run(name, func(t *testing.T) {
			cases, e := collect(strings.NewReader(input), &bytes.Buffer{}, &bytes.Buffer{})
			if e != nil {
				t.Fatal(e)
			}
			if validCompletion(cases, "suite") {
				t.Fatal("incomplete accepted")
			}
		})
	}
	for _, input := range []string{"malformed\n", syntheticEvents + syntheticEvents, strings.Repeat("x", (1<<20)+1) + "\n", strings.Replace(syntheticEvents, `"Elapsed":2`, `"Elapsed":-2`, 1)} {
		if _, e := collect(strings.NewReader(input), &bytes.Buffer{}, &bytes.Buffer{}); e == nil {
			t.Fatal("invalid input accepted")
		}
	}
	dst := &bytes.Buffer{}
	w := &boundedWriter{dst, 2}
	if _, e := w.Write([]byte("abc")); e == nil || dst.Len() != 0 {
		t.Fatal("limit not enforced")
	}
	if _, e := w.Write([]byte("ab")); e != nil {
		t.Fatal(e)
	}
	if _, e := w.Write([]byte("c")); e == nil {
		t.Fatal("cumulative limit")
	}
}

func TestTimingProcessHelper(t *testing.T) {
	if os.Getenv("SYT_TIMING_SYNTHETIC_HELPER") != "1" {
		return
	}
	_, _ = os.Stdout.WriteString(syntheticEvents)
	os.Exit(7)
}

func TestTimingFailurePropagationAndJoinedProcess(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestTimingProcessHelper$")
	cmd.Env = append(os.Environ(), "SYT_TIMING_SYNTHETIC_HELPER=1")
	var events, output bytes.Buffer
	cases, code, e := run(cmd, &events, &output)
	if code != 7 || e != nil || !validCompletion(cases, "suite") || cmd.ProcessState == nil || !cmd.ProcessState.Exited() {
		t.Fatal(code, e, cmd.ProcessState)
	}
	// Collector failure drains and joins without swallowing the original nonzero exit.
	cmd = exec.Command(os.Args[0], "-test.run=^TestTimingProcessHelper$")
	cmd.Env = append(os.Environ(), "SYT_TIMING_SYNTHETIC_HELPER=1")
	_, code, e = run(cmd, &boundedWriter{&bytes.Buffer{}, 1}, &bytes.Buffer{})
	if code != 7 || e == nil || cmd.ProcessState == nil {
		t.Fatal(code, e)
	}
}

func TestTimingMixedPlatformSkipRetainsActualPass(t *testing.T) {
	cases := []caseTiming{{Test: "TestActual", Outcome: "pass"}, {Test: "TestOtherPlatform", Outcome: "skip"}}
	if !validCompletion(cases, "suite") {
		t.Fatal("expected mixed platform skips changed")
	}
	cases[0].Outcome = "skip"
	if validCompletion(cases, "suite") {
		t.Fatal("all skipped suite accepted")
	}
}
