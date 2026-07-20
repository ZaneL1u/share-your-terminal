package main

import (
	"bytes"
	"context"
	"errors"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

type nativeTestBuild struct {
	name, pkg string
	race      bool
}

func nativeTestBuilds(phase string) []nativeTestBuild {
	if phase == "P06" {
		return []nativeTestBuild{{"integration", "./tests/integration", true}, {"e2e", "./tests/e2e", true}, {"native", "./tests/native", true}}
	}
	if phase == "P05" {
		return []nativeTestBuild{{"bootstrap", "./tests/bootstrap", true}, {"native", "./tests/native", true}}
	}
	if phase == "P04" {
		return []nativeTestBuild{{"integration", "./tests/integration", false}, {"native", "./tests/native", true}, {"integration-race", "./tests/integration", true}, {"nativep02-race", "./tests/integration/nativep02", true}}
	}
	return []nativeTestBuild{{"integration", "./tests/integration", true}, {"native", "./tests/native", true}}
}
func nativeBinaryPath(bin, name string) string {
	path := filepath.Join(bin, name+".test")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	return path
}
func nativeRequiredPhase(phase string) map[string][]string {
	if phase == "P06" {
		return checkresult.P06NativeRegistry()
	}
	if phase == "P04" {
		return map[string][]string{"github.com/ZaneL1u/share-your-terminal/tests/native": {"TestP04NativeActivityClosure"}}
	}
	return nativeRequired()
}
func p04RaceRequired() map[string][]string {
	return map[string][]string{checkresult.IntegrationPackage: {"TestP04DownloadConfinement", "TestP04ActivityE2E", "TestP04BoundedObserver", "TestP04InterruptedWrite"}}
}
func nativeHelperRequired(osName string) map[string][]string {
	names := []string{"TestTraceBoundaryDiagnosticsClosed"}
	if osName == "windows" {
		names = append(names, "TestNativeOwnedTraceReadBoundaries")
	}
	return map[string][]string{"github.com/ZaneL1u/share-your-terminal/tests/integration/nativep02": names}
}
func nativeRootPattern(registry map[string][]string) string {
	names := []string{}
	for _, v := range registry {
		names = append(names, v...)
	}
	sort.Strings(names)
	return "^(" + strings.Join(names, "|") + ")$"
}
func runP04Supplemental(ctx context.Context, root, bin string, env []string, r *nativeResult) error {
	for _, spec := range []struct {
		name, cwd   string
		required    map[string][]string
		destination *[]string
	}{{"integration-race", root, p04RaceRequired(), &r.RaceCases}, {"nativep02-race", filepath.Join(root, "tests", "integration", "nativep02"), nativeHelperRequired(runtime.GOOS), &r.NativeHelperCases}} {
		pkg := ""
		for key := range spec.required {
			pkg = key
		}
		args := []string{"tool", "test2json", "-t", "-p", pkg, nativeBinaryPath(bin, spec.name), "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=" + nativeRootPattern(spec.required)}
		raw, e := command(ctx, spec.cwd, env, "go", args...)
		r.CommandSHA256 = append(r.CommandSHA256, commandDigest(spec.cwd, "go", args))
		cases, validation := checkresult.ValidateEvents(bytes.NewReader(raw), spec.required)
		e = errors.Join(e, validation)
		visible := append([]string{"go"}, args...)
		visible[6] = "<private-binaries>/" + spec.name + ".test"
		cwd := "<frozen-source>"
		if spec.name == "nativep02-race" {
			cwd += "/tests/integration/nativep02"
		}
		r.Commands = append(r.Commands, commandRecord{visible, cwd, e == nil})
		if e != nil {
			recordNativeCommandFailure(r, raw, e)
			return errors.New("source-bound P04 native supplemental behavior failed")
		}
		*spec.destination = cases[pkg]
	}
	return nil
}
