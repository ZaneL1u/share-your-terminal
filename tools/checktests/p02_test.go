package main

import (
	"context"
	"os"
	"sort"
	"strings"
	"testing"

	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

func p02Events() []event {
	events := []event{}
	packages := []string{}
	for pkg := range phases["P02"] {
		packages = append(packages, pkg)
	}
	sort.Strings(packages)
	for _, pkg := range packages {
		events = append(events, event{"start", pkg, ""})
		for _, root := range phases["P02"][pkg] {
			events = append(events, event{"run", pkg, root}, event{"run", pkg, root + "/observed"}, event{"pass", pkg, root + "/observed"}, event{"pass", pkg, root})
		}
		events = append(events, event{"pass", pkg, ""})
	}
	return events
}
func TestP02DiagnosticsStrictRegistry(t *testing.T) {
	good := p02Events()
	cases, e := validateRegistry(strings.NewReader(stream(good...)), phases["P02"])
	if e != nil {
		t.Fatal(e)
	}
	if e = checkresult.Validate(Result{SchemaVersion: 1, Phase: "P02", Passed: true, Cases: cases}, "P02"); e != nil {
		t.Fatal(e)
	}
	index := -1
	for i, event := range good {
		if event.Action == "run" && event.Test == "TestP02TargetLocalDiagnostics" {
			index = i
			break
		}
	}
	if index < 0 {
		t.Fatal("new root absent from required P02 registry")
	}
	variants := map[string]string{"bad-json": "{", "zero-matches": stream(event{"start", integrationPackage, ""}, event{"pass", integrationPackage, ""})}
	missing := append([]event(nil), good[:index]...)
	missing = append(missing, good[index+4:]...)
	variants["absent-root"] = stream(missing...)
	for label, action := range map[string]string{"root-skip": "skip", "root-fail": "fail"} {
		v := append([]event(nil), good...)
		v[index+3].Action = action
		variants[label] = stream(v...)
	}
	for label, action := range map[string]string{"child-skip": "skip", "incomplete-child": "output"} {
		v := append([]event(nil), good...)
		v[index+2].Action = action
		variants[label] = stream(v...)
	}
	badPackage := append([]event(nil), good...)
	badPackage[index].Package = contractPackage
	variants["bad-package"] = stream(badPackage...)
	for label, raw := range variants {
		t.Run(label, func(t *testing.T) {
			if _, e := validateRegistry(strings.NewReader(raw), phases["P02"]); e == nil {
				t.Fatal("invalid diagnostics evidence accepted")
			}
		})
	}
}
func TestP02DiagnosticsNonzeroChildExit(t *testing.T) {
	if os.Getenv("SYT_P02_DIAGNOSTIC_GATE_HELPER") == "1" {
		_, _ = os.Stdout.WriteString(stream(p02Events()...))
		os.Exit(7)
	}
	t.Setenv("SYT_P02_DIAGNOSTIC_GATE_HELPER", "1")
	if _, e := executeRegistry(context.Background(), os.Args[0], []string{"-test.run=^TestP02DiagnosticsNonzeroChildExit$"}, phases["P02"]); e == nil {
		t.Fatal("nonzero process exit accepted despite pass events")
	}
}
