package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

var p08Stages = []string{"harness", "candidate", "native", "security", "long-run", "audit", "delivery"}

func p08Available(stage string) error {
	inventory := checkresult.P08Inventory(stage)
	if len(inventory) == 0 {
		return errors.New("P08 stage unavailable/incomplete")
	}
	for pkg, names := range inventory {
		dir := strings.TrimPrefix(pkg, "github.com/ZaneL1u/share-your-terminal/")
		found := map[string]int{}
		files, e := filepath.Glob(filepath.Join(dir, "*_test.go"))
		if e != nil {
			return e
		}
		for _, name := range files {
			file, e := parser.ParseFile(token.NewFileSet(), name, nil, 0)
			if e != nil {
				return e
			}
			for _, decl := range file.Decls {
				if f, ok := decl.(*ast.FuncDecl); ok && f.Recv == nil {
					found[f.Name.Name]++
				}
			}
		}
		for _, name := range names {
			if !strings.Contains(name, "/") && found[name] != 1 {
				return errors.New("P08 stage unavailable/incomplete: required real implementation absent")
			}
		}
	}
	return nil
}

// p08ExternalInput resolves only the explicit coordinator handoff. No fallback,
// glob, newest-file discovery or source label replacement is permitted.
func p08ExternalInput(stage string) error {
	if stage == "harness" {
		return nil
	}
	if stage == "long-run" && os.Getenv("SYT_P08_LONG_RUN_ENABLE") != "1" {
		return errors.New("P08 selected long-run requires explicit enablement and actual evidence")
	}
	path := os.Getenv("SYT_P08_HANDOFF_" + strings.ToUpper(strings.ReplaceAll(stage, "-", "_")))
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("P08 selected stage requires explicit absolute handoff")
	}
	_, source, _, e := p07Source(".")
	if e != nil {
		return e
	}
	environment, _ := json.Marshal(struct{ OS, Arch, Go string }{runtime.GOOS, runtime.GOARCH, runtime.Version()})
	_, e = checkresult.LoadP08Handoff(path, stage, os.Getenv("SA_VERIFY_WAVE_ID"), source, checkresult.PS7Digest(environment))
	return e
}
func executeP08(stage string, machine bool) error {
	stages := []string{stage}
	full := stage == ""
	if full {
		stages = append([]string(nil), p08Stages...)
	}
	// Preflight the complete prescribed implementation set before executing any
	// full-P08 stage. Early harness never invokes candidate/native/soak checks.
	for _, selected := range stages {
		if e := p08Available(selected); e != nil {
			return e
		}
		if e := p08ExternalInput(selected); e != nil {
			return e
		}
	}

	output := os.Getenv("SA_VERIFY_OUTPUT_DIR")
	if output != "" && !filepath.IsAbs(output) {
		return errors.New("P08 output parent must be absolute")
	}
	if output == "" {
		output = os.TempDir()
	}
	owned, e := os.MkdirTemp(output, "p08-harness-")
	if e != nil {
		return e
	}
	wave := os.Getenv("SA_VERIFY_WAVE_ID")
	if wave == "" {
		var nonce [16]byte
		if _, e = rand.Read(nonce[:]); e != nil {
			return e
		}
		wave = "local-" + hex.EncodeToString(nonce[:])
	}
	files, before, _, e := p07Source(".")
	if e != nil {
		return e
	}
	snapshot, _ := json.Marshal(struct {
		Wave   string          `json:"wave_id"`
		Source string          `json:"source_hash"`
		Files  []p07SourceFile `json:"files"`
		OS     string          `json:"os"`
		Arch   string          `json:"arch"`
		Go     string          `json:"go"`
	}{wave, before, files, runtime.GOOS, runtime.GOARCH, runtime.Version()})
	if e = os.WriteFile(filepath.Join(owned, "source.json"), snapshot, 0600); e != nil {
		return e
	}
	results := map[string]map[string][]string{}
	for _, selected := range stages {
		cases, e := executeP08Stage(selected, owned, wave)
		if e != nil {
			return e
		}
		results[selected] = cases
	}
	_, after, _, e := p07Source(".")
	if e != nil || after != before {
		return errors.New("P08 source changed during selected acceptance")
	}
	if machine {
		return json.NewEncoder(os.Stdout).Encode(struct {
			Schema   int                            `json:"schema_version"`
			Phase    string                         `json:"phase"`
			Stage    string                         `json:"stage"`
			Passed   bool                           `json:"passed"`
			Full     bool                           `json:"full_p08"`
			Stages   map[string]map[string][]string `json:"stages"`
			Evidence string                         `json:"evidence_directory"`
			Wave     string                         `json:"wave_id"`
			Source   string                         `json:"source_hash"`
		}{1, "P08", stage, true, full, results, owned, wave, before})
	}
	fmt.Println("P08 selected exact inventory passed; full_p08=", full)
	return nil
}
func executeP08Stage(stage, output, wave string) (map[string][]string, error) {
	duration := 12 * time.Minute
	timeout := "10m"
	// long-run validates the sealed real >24h observation; it never reruns
	// TestP08LongSession in a repeated SDK verification wave.
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	inventory := checkresult.P08Inventory(stage)
	combined := map[string][]string{}
	packages := []string{}
	for pkg := range inventory {
		packages = append(packages, pkg)
	}
	sort.Strings(packages)
	for _, pkg := range packages {
		command := "go"
		var roots []string
		for _, name := range inventory[pkg] {
			if !strings.Contains(name, "/") {
				roots = append(roots, name)
			}
		}
		args := []string{"test", "-json", "-p=1", "-count=1", "-race", "-timeout=" + timeout, pkg, "-run", "^(" + strings.Join(roots, "|") + ")$"}
		if stage == "harness" && pkg == checkresult.AdminE2EPackage {
			command = "npm"
			args = []string{"run", "--silent", "test:browser"}
		}
		cmd := exec.CommandContext(ctx, command, args...)
		diagnostics := &p08Diagnostics{}
		cmd.Stderr = diagnostics
		cmd.WaitDelay = 5 * time.Second
		cmd.Env = p08ChildEnv(stage, output, wave)
		pipe, e := cmd.StdoutPipe()
		if e != nil {
			return nil, e
		}
		if e = cmd.Start(); e != nil {
			return nil, e
		}

		label := strings.ReplaceAll(strings.TrimPrefix(pkg, "github.com/ZaneL1u/share-your-terminal/"), "/", "-")
		logPath := filepath.Join(output, stage+"-"+label+".jsonl")
		logFile, logErr := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if logErr != nil {
			cmd.Process.Kill()
			cmd.Wait()
			return nil, logErr
		}
		recorded := io.TeeReader(io.LimitReader(pipe, (64<<20)+1), logFile)
		got, e := checkresult.ValidateP08EventsForPackage(recorded, stage, pkg)
		_, recordErr := io.Copy(io.Discard, recorded)
		info, statErr := logFile.Stat()
		closeErr := logFile.Close()
		if statErr == nil && info.Size() > 64<<20 {
			recordErr = errors.New("P08 raw event bound exceeded")
		}

		_, drain := io.Copy(io.Discard, pipe)
		wait := cmd.Wait()
		stderrErr := os.WriteFile(logPath+".stderr", diagnostics.data, 0600)
		if diagnostics.overflow {
			stderrErr = errors.Join(stderrErr, errors.New("P08 stderr bound exceeded"))
		}
		exit := -1
		if cmd.ProcessState != nil {
			exit = cmd.ProcessState.ExitCode()
		}
		logBytes, readErr := os.ReadFile(logPath)
		meta, _ := json.Marshal(struct {
			Argv    []string `json:"argv"`
			Stage   string   `json:"stage"`
			Package string   `json:"package"`
			Wave    string   `json:"wave_id"`
			Exit    int      `json:"exit_status"`
			SHA256  string   `json:"events_sha256"`
		}{append([]string{command}, args...), stage, pkg, wave, exit, checkresult.PS7Digest(logBytes)})
		metaErr := errors.Join(readErr, os.WriteFile(logPath+".command.json", meta, 0600))

		if e = errors.Join(e, recordErr, statErr, closeErr, metaErr, stderrErr, drain, wait); e != nil {
			return nil, fmt.Errorf("P08 selected acceptance failed; raw events %s: %w", logPath, e)
		}
		combined[pkg] = got[pkg]
	}
	return combined, nil
}

func p08ChildEnv(stage, output, wave string) []string {
	fixed := map[string]string{"SYT_P08_SELECTED_STAGE": stage, "SA_VERIFY_OUTPUT_DIR": output, "SA_VERIFY_WAVE_ID": wave}
	if stage != "harness" {
		key := "SYT_P08_HANDOFF_" + strings.ToUpper(strings.ReplaceAll(stage, "-", "_"))
		fixed[key] = os.Getenv(key)
	}
	if stage == "long-run" {
		fixed["SYT_P08_LONG_RUN_ENABLE"] = "1"
	}
	// Keep ordinary tool/runtime/proxy settings; no ambient product configuration,
	// personal browser state, secret files, Node injection or acceptance overrides.
	allowed := map[string]bool{}
	for _, key := range []string{"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TMP", "TEMP", "SystemRoot", "SYSTEMROOT", "WINDIR", "ComSpec", "COMSPEC", "PATHEXT", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "PROGRAMDATA", "GOTOOLCHAIN", "GOPATH", "GOMODCACHE", "GOCACHE", "GOPROXY", "GOSUMDB", "GOPRIVATE", "GONOSUMDB", "GONOPROXY", "LANG", "TZ", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "PLAYWRIGHT_BROWSERS_PATH", "SYT_TEST_CERTUTIL"} {
		allowed[key] = true
	}
	var env []string
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if allowed[key] || strings.HasPrefix(key, "LC_") {
			env = append(env, entry)
		}
	}
	for key, value := range fixed {
		env = append(env, key+"="+value)
	}
	return env
}

// p08Diagnostics drains stderr without blocking children or retaining unbounded
// compiler/runtime output. Overflow makes selected acceptance fail.
type p08Diagnostics struct {
	data     []byte
	overflow bool
}

func (b *p08Diagnostics) Write(p []byte) (int, error) {
	n := len(p)
	room := (64 << 10) - len(b.data)
	if len(p) > room {
		p = p[:room]
		b.overflow = true
	}
	b.data = append(b.data, p...)
	return n, nil
}
