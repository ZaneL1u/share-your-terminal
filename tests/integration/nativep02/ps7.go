package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
)

// runPS7 is supplemental. It never changes the canonical five-root P03 gate.
// Failure reports retain unavailable/inapplicable status and are not pass proofs.
func runPS7(ctx context.Context, o options) (err error) {
	if o.host != "local" || o.manifest != "" || !filepath.IsAbs(o.output) {
		return errEvidence
	}
	root, e := filepath.Abs(o.source)
	if e != nil {
		return e
	}
	before, e := checkresult.PS7FreezeClean(root)
	if e != nil {
		return e
	}
	if !ignoredOutput(ctx, root, o.output) {
		return errEvidence
	}
	p := checkresult.PS7Proof{SchemaVersion: 1, Phase: "P03-PS7", OS: runtime.GOOS, Arch: runtime.GOARCH, Commit: before.Commit, Source: before, SourceBeforeSHA256: checkresult.PS7SourceDigest(before), Applicable: runtime.GOOS == "windows"}
	defer func() {
		after, e := checkresult.PS7FreezeClean(root)
		if e == nil {
			p.SourceAfterSHA256 = checkresult.PS7SourceDigest(after)
		}
		if e != nil || p.SourceAfterSHA256 != p.SourceBeforeSHA256 {
			err = errors.Join(err, errEvidence)
		}
		p.Passed = err == nil && p.Applicable
		if os.MkdirAll(filepath.Dir(o.output), 0700) != nil {
			err = errors.Join(err, errEvidence)
			return
		}
		b, _ := json.MarshalIndent(p, "", "  ")
		if os.WriteFile(o.output, b, 0600) != nil {
			err = errors.Join(err, errEvidence)
		}
	}()
	if !p.Applicable {
		return errors.New("P03-PS7 inapplicable: non-Windows")
	}
	if _, e = exec.LookPath("pwsh.exe"); e != nil {
		p.Applicable = false
		return errors.New("P03-PS7 inapplicable: pwsh unavailable")
	}
	osVersion, _, elevated, e := nativePlatform(ctx)
	p.OSVersion = osVersion
	if e != nil {
		return e
	}
	p.Privilege = "non-elevated"
	if elevated {
		p.Privilege = "elevated"
	}
	rawGo, e := command(ctx, root, environment(), "go", "version")
	if e != nil || !toolchain.Matches(string(rawGo), runtime.GOOS, runtime.GOARCH) {
		return nativeCommandError("PS7 Go toolchain discovery failed", rawGo, e)
	}
	p.Go = strings.TrimSpace(string(rawGo))
	for _, f := range before.Files {
		if f.Path == "tests/integration/ps7_shell_test.go" {
			p.ScriptSHA256 = f.SHA256
		}
		if f.Path == "tests/integration/nativep02/ps7.go" {
			p.DispatcherSourceSHA256 = f.SHA256
		}
	}
	executable, e := os.Executable()
	if e != nil {
		return e
	}
	dispatcher, e := os.ReadFile(executable)
	if e != nil {
		return e
	}
	p.DispatcherSHA256 = checkresult.PS7Digest(dispatcher)
	dir, e := privateTemp()
	if e != nil {
		return e
	}
	remove := ownedRemoval(dir)
	defer func() { e := remove(); p.Cleanup = e == nil; err = errors.Join(err, e) }()
	for _, name := range []string{"syt", "syt-server"} {
		path := filepath.Join(dir, name+".exe")
		if raw, e := command(ctx, root, environment("CGO_ENABLED=0"), "go", "build", "-trimpath", "-buildvcs=false", "-o", path, "./cmd/"+name); e != nil {
			return nativeCommandError("PS7 public binary build failed", raw, e)
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		p.PublicBinaries = append(p.PublicBinaries, checkresult.PS7File{Path: name, SHA256: checkresult.PS7Digest(b)})
	}
	env, e := raceEnvironment(ctx, root, dir)
	if e != nil {
		return e
	}
	env = append(env, "SYT_PS7_REQUIRED=1")
	envBytes, _ := json.Marshal(env)
	p.EnvironmentSHA256 = checkresult.PS7Digest(envBytes)
	args := checkresult.PS7TestArguments()
	invocation, _ := json.Marshal(args)
	p.InvocationSHA256 = checkresult.PS7Digest(invocation)
	raw, runErr := command(ctx, root, env, "go", args...)
	p.Cases, e = checkresult.ValidateEvents(bytes.NewReader(raw), map[string][]string{checkresult.PS7Package: {checkresult.PS7Root}})
	// Logs contain only closed proof vocabulary and version numbers. Raw output is
	// transient and deliberately excluded from the saved result.
	parent := regexp.MustCompile(`P03_PS7_PARENT version=(7\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)`).FindAllSubmatch(raw, -1)
	child := regexp.MustCompile(`P03_PS5_CHILD version=(5\.1\.[0-9]+\.[0-9]+)`).FindAllSubmatch(raw, -1)
	if len(parent) == 1 {
		p.ParentVersion = string(parent[0][1])
	}
	for _, v := range child {
		p.ChildVersions = append(p.ChildVersions, string(v[1]))
	}
	if runErr != nil || e != nil {
		return nativeCommandError("P03-PS7 actual public-host baseline failed", raw, errors.Join(runErr, e))
	}
	observed := p.Cases[checkresult.PS7Package]
	expected := checkresult.PS7RequiredCases()
	if strings.Join(observed, "\x00") != strings.Join(expected, "\x00") || len(parent) != 1 || len(child) != len(checkresult.PS7Modes) {
		return errEvidence
	}
	return nil
}
