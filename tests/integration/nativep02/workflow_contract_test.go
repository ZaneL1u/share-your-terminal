package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeWorkflowRetainsCompleteAcceptance(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	workflow := read(".github/workflows/verify.yml")
	for _, required := range []string{
		"os: [ubuntu-latest, macos-15-intel, windows-latest]", "fail-fast: false", "contents: read",
		"persist-credentials: false", "ref: ${{ github.event.pull_request.head.sha || github.sha }}", "fetch-depth: 0", "go-version-file: go.mod", "cache: false",
		"go run ./tools/checkrepo", "go vet ./...", "go run ./tools/checktests -phase P01", "git diff --check",
		"go test -p=1 -count=1 -race -timeout=10m ./tests/integration/nativep02 -run '^TestNativeOwnedTraceReadBoundaries$' -v",
		"go run ./tools/checktests/citiming -mode suite -output dist/ci-timing/suite",
		"go run ./tools/checktests/citiming -mode direct -output dist/ci-timing/direct",
		"go run ./tools/crossbuild", "go run golang.org/x/vuln/cmd/govulncheck@v1.8.0 ./...",
		"shell: pwsh", "Actual PS7 required", "TestPS7InheritedModuleBoundary", "-phase P03-PS7 -host local -source . -output $proof",
		"-phase P03-PS7 -source . -evidence-file $proof -json", "if: always()", "if-no-files-found: error", "include-hidden-files: true",
	} {
		if !strings.Contains(workflow, required) {
			t.Fatalf("mandatory workflow setting absent: %s", required)
		}
	}
	// The go matrix runs the whole race suite package by package (-p=1, at most
	// 10 minutes each); hosted runners need more than 20 minutes for it.
	if strings.Count(workflow, "runs-on:") != 4 || strings.Count(workflow, "timeout-minutes: 20") != 3 || strings.Count(workflow, "timeout-minutes: 60") != 1 || strings.Count(workflow, "runs-on: windows-latest") != 2 {
		t.Fatal("full six-job matrix contract changed")
	}
	if strings.Contains(workflow, "macos-latest") || strings.Contains(workflow, "self-hosted") || strings.Contains(workflow, "macos-15-intel-large") {
		t.Fatal("unsupported macOS runner contract")
	}
	timing := read("tools/checktests/citiming/main.go")
	for _, required := range []string{`"test", "-json", "-p=1", "-count=1", "-race", "-timeout=10m"`, `append(args, "./...")`, `"^TestP04SFTPTransfer$/^real-0-and-1GiB-two-way$"`} {
		if !strings.Contains(timing, required) {
			t.Fatal("full suite/direct data selector or whole-package budget changed")
		}
	}
	transfer := read("tests/integration/sftp_test.go")
	for _, required := range []string{`"real-0-and-1GiB-two-way"`, `"大 文件 1GiB"), 1<<30)`, `"空 文件 zero"), 0)`, `!bytes.Equal(got.Sum(nil), want.Sum(nil))`, `!bytes.Equal(hash.Sum(nil), want.Sum(nil))`} {
		if !strings.Contains(transfer, required) {
			t.Fatal("original zero/1GiB transfers changed")
		}
	}
}
