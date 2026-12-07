package toolchain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourcePatchDirective(t *testing.T) {
	for _, text := range []string{"", "go 1.26\n", "go 1.26.11 extra\n", "go 1.26.11\ngo 1.26.11\n", "go go1.26.11\n"} {
		if _, err := ParseVersion([]byte(text)); err == nil {
			t.Fatal("ambiguous or non-patch directive accepted")
		}
	}
	if got, err := ParseVersion([]byte("module synthetic.invalid\n\ngo 1.26.11\n")); err != nil || got != "1.26.11" {
		t.Fatal(got, err)
	}
}

func TestExactActualVersion(t *testing.T) {
	if !Matches("go version "+Name()+" darwin/arm64\n", "darwin", "arm64") {
		t.Fatal("exact version rejected")
	}
	for _, output := range []string{"go version go1.26.6 darwin/arm64", "go version " + Name() + " windows/amd64", "prefix go version " + Name() + " darwin/arm64", "go version " + Name() + " darwin/arm64 extra", "go version " + Name() + "0 darwin/arm64", "go version " + Name() + " darwin/arm64\ngo version " + Name() + " darwin/arm64"} {
		if Matches(output, "darwin", "arm64") {
			t.Fatal("inexact version accepted")
		}
	}
}

func TestLaunchersFollowAuthoritativeSource(t *testing.T) {
	if Version() != "1.26.11" {
		t.Fatal("security patch source changed")
	}
	root := filepath.Join("..", "..")
	read := func(path string) string {
		t.Helper()
		b, e := os.ReadFile(filepath.Join(root, path))
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	makefile := read("Makefile")
	if !strings.Contains(makefile, `export GOTOOLCHAIN := go$(shell awk '$$1 == "go" {print $$2}' go.mod)`) {
		t.Fatal("Make toolchain not derived from go.mod")
	}
	workflow := read(".github/workflows/verify.yml")
	if strings.Count(workflow, "go-version-file: go.mod") != 4 || strings.Contains(workflow, "go-version:") || !strings.Contains(workflow, "GOTOOLCHAIN: "+Name()) {
		t.Fatal("CI toolchain differs from source")
	}
	script := read("tests/integration/nativep02/remote.ps1")
	if strings.Count(script, "$env:GOTOOLCHAIN='"+Name()+"'") != 2 || !strings.Contains(script, "$goVersion -ne 'go version "+Name()+" windows/amd64'") {
		t.Fatal("source-bound remote script toolchain differs")
	}
}
