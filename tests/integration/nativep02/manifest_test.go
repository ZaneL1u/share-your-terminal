package main

import (
	"bytes"
	"context"
	"encoding/json"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestStagedManifestWithoutGit(t *testing.T) {
	root := t.TempDir()
	b := []byte("synthetic source")
	if e := os.WriteFile(filepath.Join(root, "go.mod"), b, 0600); e != nil {
		t.Fatal(e)
	}
	m := manifest{"", 1, strings.Repeat("a", 40), true, []sourceFile{{"go.mod", digest(b)}}}
	if e := verify(root, m); e != nil {
		t.Fatal(e)
	}
	dest := t.TempDir()
	if e := stage(root, dest, m); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dest, "go.mod"), []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if verify(dest, m) == nil {
		t.Fatal("changed source accepted")
	}
}
func TestManifestBoundaries(t *testing.T) {
	for _, p := range []string{"../escape", "/absolute", "a/../escape", ".git/config", "a\\escape", ".", "C:/escape", "file:stream"} {
		if safeRelative(p) {
			t.Fatal("unsafe path accepted")
		}
	}
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "source")
	os.WriteFile(outside, []byte("outside"), 0600)
	if e := os.Symlink(outside, filepath.Join(root, "link")); e == nil {
		if _, e := regularFile(root, "link"); e == nil {
			t.Fatal("symlink accepted")
		}
	}
	if !excluded("docs/testing/p02-native-macos.json") || excluded("tests/integration/nativep02/manifest.go") {
		t.Fatal("exclusion boundary")
	}
}

func TestHostConfiguration(t *testing.T) {
	good := []byte(`{"schema_version":1,"hosts":{"windows-legacy":{"ssh_host":"synthetic-host","ssh_user":"Test User","batch_mode":true}}}`)
	if _, e := parseHosts(good); e != nil {
		t.Fatal(e)
	}
	for _, raw := range []string{`{}`, `{"schema_version":2,"hosts":{}}`, `{"schema_version":1,"hosts":{"other":{}}}`, strings.Replace(string(good), `true`, `false`, 1), strings.Replace(string(good), `synthetic-host`, `-malicious`, 1), string(good) + `{}`, strings.Replace(string(good), `"batch_mode":true`, `"batch_mode":true,"private_key":"refused"`, 1)} {
		if _, e := parseHosts([]byte(raw)); e == nil {
			t.Fatal("invalid host accepted")
		}
	}
}
func TestCanonicalFailurePropagation(t *testing.T) {
	cases := checkresult.Registry("P02")
	for _, names := range cases {
		sort.Strings(names)
	}
	good, _ := json.Marshal(gateResult{SchemaVersion: 1, Phase: "P02", Passed: true, Cases: cases})
	if _, e := parseGate(good, nil); e != nil {
		t.Fatal(e)
	}
	for _, b := range [][]byte{nil, []byte(`{}`), []byte(`{"schema_version":1,"phase":"P02","passed":true,"cases":{}}`), []byte(strings.Replace(string(good), `true`, `false`, 1)), append(good, '{')} {
		if _, e := parseGate(b, nil); e == nil {
			t.Fatal("bad canonical envelope accepted")
		}
	}
	if _, e := parseGate(good, errEvidence); e == nil {
		t.Fatal("nonzero canonical exit accepted")
	}
}

func TestExtraSourceRejected(t *testing.T) {
	root := t.TempDir()
	b := []byte("source")
	os.WriteFile(filepath.Join(root, "go.mod"), b, 0600)
	m := manifest{"", 1, strings.Repeat("a", 40), true, []sourceFile{{"go.mod", digest(b)}}}
	os.Mkdir(filepath.Join(root, "dist"), 0700)
	os.WriteFile(filepath.Join(root, "dist", "evil.go"), b, 0600)
	if rejectExtraSource(root, m) == nil {
		t.Fatal("undeclared code accepted")
	}
}

func TestNativeResultSchema(t *testing.T) {
	result := nativeResult{SchemaVersion: 1, Host: "local", OS: "darwin", Arch: "arm64", SourceSHA256: strings.Repeat("a", 64), Passed: true, Commands: []commandRecord{{[]string{"go", "run", "./tools/checktests", "-phase", "P02", "-json"}, "<frozen-source>", true}}}
	b, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	var v map[string]any
	if json.Unmarshal(b, &v) != nil {
		t.Fatal("invalid result")
	}
	for _, forbidden := range []string{"ssh_host", "ssh_user", "invitation", "private_key", "route_id", "bundle"} {
		if _, ok := v[forbidden]; ok {
			t.Fatal("forbidden report field")
		}
	}
	var round nativeResult
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&round) != nil || round.SourceSHA256 != result.SourceSHA256 || !round.Passed {
		t.Fatal("result schema roundtrip")
	}
}
func TestFrozenBuildEnvironment(t *testing.T) {
	t.Setenv("GOFLAGS", "-overlay=untrusted.json")
	t.Setenv("GOWORK", "untrusted.work")
	t.Setenv("GOENV", "untrusted.env")
	vars := map[string]string{}
	for _, v := range environment() {
		k, value, _ := strings.Cut(v, "=")
		vars[k] = value
	}
	if vars["GOWORK"] != "off" || vars["GOENV"] != "off" || vars["GOFLAGS"] != "-mod=readonly -buildvcs=false" || vars["GOTOOLCHAIN"] != "go1.26.10" {
		t.Fatal("external build substitution accepted")
	}
}

func TestCaseInsensitiveBuildEnvironment(t *testing.T) {
	t.Setenv("syt_public_url", "forbidden")
	t.Setenv("goos", "other")
	t.Setenv("goarch", "other")
	for _, v := range environment() {
		name, _, _ := strings.Cut(v, "=")
		name = strings.ToUpper(name)
		if strings.HasPrefix(name, "SYT_") || name == "GOOS" || name == "GOARCH" {
			t.Fatal("ambient mixed-case environment retained")
		}
	}
}
func TestBoundedCapturedCommand(t *testing.T) {
	if os.Getenv("P02_OUTPUT_CHILD") == "1" {
		for range 1024 {
			os.Stdout.Write(make([]byte, 8192))
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, e := capture(ctx, "", append(os.Environ(), "P02_OUTPUT_CHILD=1"), nil, os.Args[0], "-test.run=^TestBoundedCapturedCommand$")
	if e == nil || len(raw) > outputLimit {
		t.Fatal("unbounded subprocess output accepted")
	}
}
func TestOwnedRemovalRefusesReplacement(t *testing.T) {
	parent := t.TempDir()
	path := filepath.Join(parent, "owned")
	os.Mkdir(path, 0700)
	remove := ownedRemoval(path)
	os.Rename(path, filepath.Join(parent, "original"))
	os.Mkdir(path, 0700)
	if remove() == nil {
		t.Fatal("replaced path removed")
	}
	if _, e := os.Stat(path); e != nil {
		t.Fatal("replacement not preserved")
	}
}

func TestOwnedRemovalRefusesNonDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ordinary-file")
	if err := os.WriteFile(path, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if ownedRemoval(path)() == nil {
		t.Fatal("non-directory removed as owned stage")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("non-directory not preserved")
	}
}

func TestReturnedNativeEvidenceClosedSchema(t *testing.T) {
	m := manifest{SchemaVersion: 1, Commit: strings.Repeat("a", 40), Dirty: true, Files: []sourceFile{{"go.mod", strings.Repeat("b", 64)}}}
	cases := checkresult.Registry("P02")
	for _, names := range cases {
		sort.Strings(names)
	}
	r := nativeResult{SchemaVersion: 1, Host: "local", OS: "windows", Arch: "amd64", OSVersion: "synthetic", Go: "go version go1.26.10 windows/amd64", PowerShell: "5.1", OpenSSH: "OpenSSH_for_Windows_synthetic", Commit: m.Commit, Dirty: m.Dirty, SourceSHA256: digest(manifestBytes(m)), Passed: true, Gate: gateResult{SchemaVersion: 1, Phase: "P02", Passed: true, Cases: cases}}
	r.Commands = append(r.Commands, commandRecord{[]string{"go", "mod", "verify"}, "<frozen-source>", true})
	for _, name := range []string{"syt", "syt-server", "checktests"} {
		pkg := "./cmd/" + name
		if name == "checktests" {
			pkg = "./tools/checktests"
		}
		r.Artifacts = append(r.Artifacts, artifact{name, strings.Repeat("c", 64)})
		r.Commands = append(r.Commands, commandRecord{[]string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "<private-binaries>/" + name, pkg}, "<frozen-source>", true})
	}
	r.Commands = append(r.Commands, commandRecord{[]string{"<private-binaries>/checktests", "-phase", "P02", "-json"}, "<frozen-source>", true}, commandRecord{append([]string{"go"}, nativeTestArgs()...), "<frozen-source>", true})
	good, _ := json.Marshal(r)
	if _, e := decodeResult(good, m, true); e != nil {
		t.Fatal(e)
	}
	for name, change := range map[string]func(*nativeResult){"schema": func(v *nativeResult) { v.SchemaVersion = 0 }, "missing-gate": func(v *nativeResult) { v.Gate = gateResult{} }, "missing-case": func(v *nativeResult) { v.Gate.Cases = map[string][]string{} }, "artifact": func(v *nativeResult) { v.Artifacts = nil }, "command": func(v *nativeResult) { v.Commands = nil }, "wrong-source": func(v *nativeResult) { v.SourceSHA256 = strings.Repeat("e", 64) }} {
		t.Run(name, func(t *testing.T) {
			var v nativeResult
			json.Unmarshal(good, &v)
			change(&v)
			b, _ := json.Marshal(v)
			if _, e := decodeResult(b, m, true); e == nil {
				t.Fatal("incomplete native evidence accepted")
			}
		})
	}
	if _, e := decodeResult(append(good, '{'), m, true); e == nil {
		t.Fatal("trailing JSON accepted")
	}
}
