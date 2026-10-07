package result

import (
	"sort"
	"strings"
	"testing"
)

func TestP06EnvelopeAndPairClosure(t *testing.T) {
	cases := Registry("P06")
	for _, names := range cases {
		sort.Strings(names)
	}
	r := Result{1, "P06", true, cases}
	if Validate(r, "P06") != nil {
		t.Fatal("positive registry")
	}
	for _, mutation := range []string{"wrong-phase", "bad-schema", "false", "missing-package", "missing-root", "duplicate"} {
		copy := Result{r.SchemaVersion, r.Phase, r.Passed, map[string][]string{}}
		for pkg, names := range cases {
			copy.Cases[pkg] = append([]string(nil), names...)
		}
		switch mutation {
		case "wrong-phase":
			copy.Phase = "P05"
		case "bad-schema":
			copy.SchemaVersion = 2
		case "false":
			copy.Passed = false
		case "missing-package":
			delete(copy.Cases, E2EPackage)
		case "missing-root":
			copy.Cases[E2EPackage] = copy.Cases[E2EPackage][1:]
		case "duplicate":
			copy.Cases[IntegrationPackage] = append(copy.Cases[IntegrationPackage], copy.Cases[IntegrationPackage][0])
		}
		if Validate(copy, "P06") == nil {
			t.Fatal("incomplete envelope accepted", mutation)
		}
	}
}

func TestP06ClosedPTYObservation(t *testing.T) {
	good := "P06_PTY_OBSERVATION exit=0 has_exit=false error=false cleanup=false bytes=0 marker=false osc52=false title=false dcs=false class=unclassified stage=remote-command contrast_exit=0 contrast_has_exit=false contrast_marker=false"
	if P06PTYObservation(good) != good {
		t.Fatal("legitimate zero/false observation rejected")
	}
	for _, bad := range []string{strings.Replace(good, " has_exit=false", "", 1), strings.Replace(good, " has_exit=false", " has_exit=null", 1), good + " unknown=true", strings.Replace(good, " bytes=0", " bytes=0 bytes=0", 1), strings.Replace(good, "exit=0", "exit=4294967296", 1), strings.Replace(good, "bytes=0", "bytes=65537", 1), good + "\nraw-output"} {
		if P06PTYObservation(bad) != "" {
			t.Fatal("malformed/unknown/duplicate observation admitted")
		}
	}
}

func TestP06ExactLocalEnvironmentComparisonRecord(t *testing.T) {
	record := "P06_PTY_OBSERVATION exit=4294901760 has_exit=true error=false cleanup=false bytes=184 marker=false osc52=false title=true dcs=false class=unclassified stage=local-environment contrast_exit=37 contrast_has_exit=true contrast_marker=true"
	if P06PTYObservation(record) != record {
		t.Fatal("closed actual-format comparison not propagated")
	}
}

func TestP06PressureClosedStage(t *testing.T) {
	if got := P06StopFailure("    file.go:1: OS RSS observation unavailable\n"); got != "P06_STOP_FAILURE stage=rss-observe" {
		t.Fatal(got)
	}
	for _, raw := range []string{"", "P06_STOP_FAILURE", "P06_STOP_FAILURE stage=unknown", "P06_STOP_FAILURE stage=rss-observe stage=output", "P06_STOP_FAILURE stage=rss-observe secret=true"} {
		if P06StopFailureRecord(raw) != "" {
			t.Fatal("unknown accepted")
		}
	}
	if P06StopFailure("private raw content") != "" {
		t.Fatal("raw accepted")
	}
}

func TestP06PressureOutputFields(t *testing.T) {
	good := "P06_PRESSURE_OUTPUT bytes=0 resumed=false after_bytes=0 joined=true exit=0 has_exit=false error=true unknown=true cancelled=false admission_ms=0 stop_ms=0"
	if P06PressureOutput(good) != good {
		t.Fatal("explicit zero rejected")
	}
	fields := strings.Fields(good)
	for i := 1; i < len(fields); i++ {
		bad := append([]string{}, fields[:i]...)
		bad = append(bad, fields[i+1:]...)
		if P06PressureOutput(strings.Join(bad, " ")) != "" {
			t.Fatal("missing admitted")
		}
	}
	for _, bad := range []string{good + " bytes=0", good + " secret=x", strings.Replace(good, "bytes=0", "bytes=104857601", 1), strings.Replace(good, "joined=true", "joined=null", 1), strings.Replace(good, "exit=0", "exit=4294967296", 1)} {
		if P06PressureOutput(bad) != "" {
			t.Fatal("invalid admitted")
		}
	}
}

func TestP06AdmissionFailureFields(t *testing.T) {
	good := "P06_ADMISSION_FAILURE existing_ms=0 channel_ms=0 connection_ms=1 total_ms=1001"
	if P06AdmissionFailure(good) != good {
		t.Fatal("explicit zero lost")
	}
	fields := strings.Fields(good)
	for i := 1; i < len(fields); i++ {
		bad := append([]string{}, fields[:i]...)
		bad = append(bad, fields[i+1:]...)
		if P06AdmissionFailure(strings.Join(bad, " ")) != "" {
			t.Fatal("missing")
		}
	}
	for _, bad := range []string{good + " total_ms=1", good + " unknown=true", strings.Replace(good, "existing_ms=0", "existing_ms=null", 1), strings.Replace(good, "existing_ms=0", "existing_ms=600001", 1)} {
		if P06AdmissionFailure(bad) != "" {
			t.Fatal("unknown")
		}
	}
}
