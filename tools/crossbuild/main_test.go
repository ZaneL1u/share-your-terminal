package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestOutputPath(t *testing.T) {
	path, err := outputPath(nil)
	if err != nil || path != defaultOutput {
		t.Fatalf("default output = %q, %v", path, err)
	}
	explicit := filepath.Join(t.TempDir(), "reports", "cross.json")
	path, err = outputPath([]string{"-output", explicit})
	if err != nil || path != explicit {
		t.Fatalf("explicit output = %q, %v", path, err)
	}
	for _, args := range [][]string{{"-unknown"}, {"positional"}, {"-output"}, {"-output", ""}, {"-output", "   "}, {"-output", explicit, "extra"}} {
		if _, err := outputPath(args); err == nil {
			t.Fatalf("accepted invalid flags %q", args)
		}
	}
}

func TestHistoricalReportRejected(t *testing.T) {
	// The command runs from the repository root. Use a temporary working
	// directory so this test cannot touch the repository's historical file.
	t.Chdir(t.TempDir())
	history := filepath.Join("docs", "testing", "p01-cross-build.json")
	absolute, err := filepath.Abs(history)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{history, absolute, filepath.Join("docs", "testing", "..", "testing", "p01-cross-build.json")} {
		if _, err := outputPath([]string{"-output", path}); err == nil {
			t.Fatalf("accepted historical output %q", path)
		}
	}
}

func TestWriteReport(t *testing.T) {
	t.Chdir(t.TempDir())
	r := report{Generator: "test generator", Kind: "cross-build only", Go: "go1.26.11", Flags: []string{"CGO_ENABLED=0", "-trimpath"}, Dependencies: "example.invalid/module v1.0.0\n", Artifacts: []artifact{{Target: "windows/amd64", Binary: "syt", Bytes: 123, SHA256: "synthetic-digest", BuildInfo: "synthetic build info\n", Native: "pending: cross-build only"}}}
	for _, path := range []string{defaultOutput, filepath.Join(t.TempDir(), "explicit", "report.json")} {
		if err := writeReport(path, r); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) == 0 || data[len(data)-1] != '\n' {
			t.Fatal("report missing final newline")
		}
		var decoded report
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(decoded, r) {
			t.Fatalf("report metadata changed: %#v", decoded)
		}
	}
	if _, err := os.Stat("docs/testing/p01-cross-build.json"); !os.IsNotExist(err) {
		t.Fatal("serialization touched historical report")
	}
}
