package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP06PrebuiltPair(t *testing.T) {
	d := t.TempDir()
	a := filepath.Join(d, "integration")
	b := filepath.Join(d, "e2e")
	for _, p := range []string{a, b} {
		if e := os.WriteFile(p, []byte("synthetic"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if validateP06PrebuiltFlags("P06", a, b, "", "") != nil {
		t.Fatal("pair refused")
	}
	for _, v := range [][5]string{{"P06", a, "", "", ""}, {"P06", a, a, "", ""}, {"P05", a, b, "", ""}, {"P06", a, b, a, ""}, {"P06", "relative", b, "", ""}, {"P06", a, b, "", a}} {
		if validateP06PrebuiltFlags(v[0], v[1], v[2], v[3], v[4]) == nil {
			t.Fatal("invalid pair admitted", v)
		}
	}
	alias := filepath.Join(d, "alias")
	if e := os.Link(a, alias); e != nil {
		t.Fatal(e)
	}
	if validateP06PrebuiltFlags("P06", a, alias, "", "") == nil {
		t.Fatal("alias admitted")
	}
}

func TestP06RegistryEventsStrict(t *testing.T) {
	req := checkresult.Registry("P06")
	events := []map[string]string{}
	for pkg, names := range req {
		events = append(events, map[string]string{"Action": "start", "Package": pkg})
		for _, name := range names {
			events = append(events, map[string]string{"Action": "run", "Package": pkg, "Test": name}, map[string]string{"Action": "pass", "Package": pkg, "Test": name})
		}
		events = append(events, map[string]string{"Action": "pass", "Package": pkg})
	}
	encode := func(es []map[string]string) *bytes.Buffer {
		var b bytes.Buffer
		for _, e := range es {
			json.NewEncoder(&b).Encode(e)
		}
		return &b
	}
	if _, e := validateRegistry(encode(events), req); e != nil {
		t.Fatal(e)
	}
	for _, mutation := range []string{"zero", "skip", "fail", "duplicate", "wrong-package", "wrong-root", "incomplete"} {
		t.Run(mutation, func(t *testing.T) {
			copyEvents := make([]map[string]string, len(events))
			for i, v := range events {
				copyEvents[i] = map[string]string{}
				for k, w := range v {
					copyEvents[i][k] = w
				}
			}
			switch mutation {
			case "zero":
				copyEvents = nil
			case "skip", "fail":
				copyEvents[2]["Action"] = mutation
			case "duplicate":
				copyEvents = append(copyEvents[:2], append([]map[string]string{copyEvents[1]}, copyEvents[2:]...)...)
			case "wrong-package":
				copyEvents[1]["Package"] = "wrong"
			case "wrong-root":
				copyEvents[1]["Test"] = "TestP06Forged"
			case "incomplete":
				copyEvents = copyEvents[:len(copyEvents)-1]
			}
			if _, e := validateRegistry(encode(copyEvents), req); e == nil {
				t.Fatal("invalid events admitted")
			}
		})
	}
}

func TestP06ObservationFailedCaseBinding(t *testing.T) {
	marker := "P06_PTY_OBSERVATION exit=37 has_exit=true error=false cleanup=false bytes=50 marker=true osc52=false title=false dcs=false class=unclassified stage=remote-command contrast_exit=0 contrast_has_exit=false contrast_marker=false"
	for _, variation := range []string{"good", "wrong-package", "wrong-case", "missing-run", "no-failure", "duplicate", "unknown"} {
		pkg, name := checkresult.E2EPackage, "TestP06TerminalProfiles/C-system-OpenSSH-hostile-PTY-capture"
		if variation == "wrong-package" {
			pkg = checkresult.NativePackage
		}
		if variation == "wrong-case" {
			name = "TestP06SafeDisplay"
		}
		var raw bytes.Buffer
		event := func(action, output string) {
			json.NewEncoder(&raw).Encode(map[string]string{"Action": action, "Package": pkg, "Test": name, "Output": output})
		}
		if variation != "missing-run" {
			event("run", "")
		}
		record := marker
		if variation == "unknown" {
			record += " extra=true"
		}
		event("output", record+"\n")
		if variation == "duplicate" {
			event("output", record+"\n")
		}
		if variation != "no-failure" {
			event("fail", "")
		}
		scanner := bufio.NewScanner(strings.NewReader(raw.String()))
		observer := &p06ObservationReader{scanner: scanner}
		io.Copy(io.Discard, observer)
		valid := observer.failed && !observer.invalid && observer.record != ""
		if valid != (variation == "good") {
			t.Fatal("PTY observation not bound to exact valid failed case", variation)
		}
	}
}

func TestP06ProducerComparisonObserverCombination(t *testing.T) {
	record := "P06_PTY_OBSERVATION exit=4294901760 has_exit=true error=false cleanup=false bytes=184 marker=false osc52=false title=true dcs=false class=unclassified stage=local-environment contrast_exit=37 contrast_has_exit=true contrast_marker=true"
	pkg, name := checkresult.E2EPackage, "TestP06TerminalProfiles/C-system-OpenSSH-hostile-PTY-capture"
	var raw bytes.Buffer
	for _, e := range []map[string]string{{"Action": "run", "Package": pkg, "Test": "TestP06TerminalProfiles"}, {"Action": "run", "Package": pkg, "Test": name}, {"Action": "output", "Package": pkg, "Test": name, "Output": "    terminal_profiles_test.go:500: " + record + "\n"}, {"Action": "fail", "Package": pkg, "Test": name}} {
		json.NewEncoder(&raw).Encode(e)
	}
	scanner := bufio.NewScanner(&raw)
	observer := &p06ObservationReader{scanner: scanner}
	io.Copy(io.Discard, observer)
	if observer.invalid || !observer.failed || observer.record != record || observer.caseName != name {
		t.Fatal("actual producer-prefixed comparison lost by bound observer")
	}
}

func TestP06PressureFailureObservation(t *testing.T) {
	const name = "TestP06StopUnderLoad/compiled-host-real-console-stop-with-output-backpressure"
	for _, variant := range []string{"valid", "missing-run", "duplicate", "wrong-case", "unknown", "missing-fail"} {
		t.Run(variant, func(t *testing.T) {
			var b bytes.Buffer
			emit := func(action, output string) {
				n := name
				if variant == "wrong-case" {
					n = "TestP06StopUnderLoad"
				}
				raw, _ := json.Marshal(map[string]string{"Action": action, "Package": checkresult.E2EPackage, "Test": n, "Output": output})
				b.Write(raw)
				b.WriteByte('\n')
			}
			if variant != "missing-run" {
				emit("run", "")
			}
			message := "    tui_test.go:1: OS RSS observation unavailable\n"
			if variant == "unknown" {
				message = "private unknown failure\n"
			}
			emit("output", message)
			if variant == "duplicate" {
				emit("output", message)
			}
			if variant != "missing-fail" {
				emit("fail", "")
			}
			o := &p06ObservationReader{scanner: bufio.NewScanner(&b)}
			_, e := io.Copy(io.Discard, o)
			if e != nil {
				t.Fatal(e)
			}
			accepted := o.stopRan && o.stopFailed && !o.stopInvalid && o.stopRecord != ""
			if accepted != (variant == "valid") {
				t.Fatal(variant, accepted)
			}
		})
	}
}

func TestP06DiagnosticTimeoutTraceIsBoundedAndRedacted(t *testing.T) {
	var lines []string
	o := &p06ObservationReader{trace: func(s string) { lines = append(lines, s) }}
	for _, line := range []string{
		"terminal_profiles_test.go:450: P06_C_STAGE ssh-streams",
		"panic: test timed out after 2m0s",
		"goroutine 53 [chan receive]:",
		"github.com/ZaneL1u/share-your-terminal/internal/process.(*Handle).RunStreams(0x123, secret)",
		"C:/private/session-secret/internal/process/process.go:360 +0x12",
		"terminal_profiles_test.go:321: arbitrary-secret-output",
	} {
		o.observeTrace(line)
	}
	got := strings.Join(lines, "\n")
	if !strings.Contains(got, "stage=ssh-streams") || !strings.Contains(got, "frame=github.com/ZaneL1u/share-your-terminal/internal/process.(*Handle).RunStreams") || !strings.Contains(got, "source=process.go:360") || !strings.Contains(got, "source=terminal_profiles_test.go:321") || strings.Contains(got, "secret") || strings.Contains(got, "0x123") || strings.Contains(got, "private") {
		t.Fatal("diagnostic call-site redaction failed", got)
	}
	for range 10000 {
		o.observeTrace("goroutine 53 [chan receive]:")
	}
	if o.traceBytes > 16384 {
		t.Fatal("unbounded diagnostic")
	}
}
