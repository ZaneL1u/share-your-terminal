package result

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

type event struct{ Action, Package, Test, Output string }
type packageState struct {
	started, finished bool
	tests             map[string]string
}

// ValidateEvents validates actual Go events, including observed slash ancestry.
func ValidateEvents(r io.Reader, required map[string][]string) (cases map[string][]string, err error) {
	var diagnostics []string
	fixture := map[string][]string{}
	invalidFixture := map[string]bool{}
	native := map[string][]string{}
	invalidNative := map[string]bool{}
	defer func() {
		if err != nil && len(diagnostics) > 0 {
			err = fmt.Errorf("%w; %s", err, strings.Join(diagnostics, "; "))
		}
	}()
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), 1024*1024)
	packages := map[string]*packageState{}
	for name := range required {
		packages[name] = &packageState{tests: map[string]string{}}
	}
	for s.Scan() {
		var e event
		if CheckJSON(s.Bytes()) != nil || json.Unmarshal(s.Bytes(), &e) != nil {
			return nil, errors.New("malformed test JSON")
		}

		if e.Action == "output" && strings.HasPrefix(e.Test, "TestP04") && len(diagnostics) < 32 {
			diagnostics = append(diagnostics, DownloadDiagnostics(e.Output)...)
		}
		p := packages[e.Package]
		if p == nil {
			return nil, errors.New("unexpected test package")
		}
		if p.finished {
			return nil, errors.New("events after package completion")
		}
		if e.Test == "" {
			switch e.Action {
			case "start":
				if p.started {
					return nil, errors.New("duplicate package start")
				}
				p.started = true
			case "output":
				if !p.started {
					return nil, errors.New("output before package start")
				}
			case "pass":
				if !p.started {
					return nil, errors.New("package pass without start")
				}
				for _, state := range p.tests {
					if state != "pass" {
						return nil, errors.New("package completed with running case")
					}
				}
				p.finished = true
			default:
				return nil, fmt.Errorf("unsuccessful package action: %s", e.Action)
			}
			continue
		}
		if !p.started {
			return nil, errors.New("test before package start")
		}
		top, _, _ := strings.Cut(e.Test, "/")
		allowed := false
		for _, name := range required[e.Package] {
			if name == top {
				allowed = true
			}
		}
		if !allowed {
			return nil, errors.New("unexpected test case")
		}
		// Go can emit flat slash-named subtests without intermediate parent
		// events (t.Run("a/b")). Check the root and every actually observed
		// ancestor; never manufacture an unobserved TestRoot/a event.
		if strings.Contains(e.Test, "/") && p.tests[top] != "run" {
			return nil, errors.New("subcase outside running parent")
		}
		for ancestor := e.Test; strings.Contains(ancestor, "/"); {
			ancestor = ancestor[:strings.LastIndex(ancestor, "/")]
			if state, seen := p.tests[ancestor]; seen && state != "run" {
				return nil, errors.New("subcase outside running parent")
			}
		}
		switch e.Action {
		case "run":
			if p.tests[e.Test] != "" {
				return nil, errors.New("duplicate test run")
			}
			p.tests[e.Test] = "run"
		case "pass":
			if p.tests[e.Test] != "run" {
				return nil, errors.New("test pass without run")
			}
			for name, state := range p.tests {
				if strings.HasPrefix(name, e.Test+"/") && state != "pass" {
					return nil, errors.New("parent completed with running subcase")
				}
			}
			p.tests[e.Test] = "pass"
		case "fail":
			if p.tests[e.Test] != "run" {
				return nil, errors.New("test fail without run")
			}
			err = fmt.Errorf("unsuccessful test action: %s (%s)", e.Test, e.Action)
			if !invalidFixture[e.Package+"\x00"+e.Test] && CompleteCaseFixtureDiagnostics(e.Package, e.Test, fixture[e.Package+"\x00"+e.Test]) {
				err = &FixtureFailure{Package: e.Package, Case: e.Test, Markers: fixture[e.Package+"\x00"+e.Test], cause: err}
			}
			if closedNativeCase(e.Package, e.Test) {
				var markers []string
				if !invalidNative[e.Test] {
					markers = native[e.Test]
				}
				err = &NativeFailure{packageName: e.Package, caseName: e.Test, markers: markers, cause: err}
			}
			return nil, err
		case "output", "pause", "cont":
			if p.tests[e.Test] != "run" {
				return nil, errors.New("event outside running test")
			}
			if e.Action == "output" && (strings.Contains(e.Output, "_FIXTURE ") || strings.Contains(e.Output, "P03_STOP ") || strings.Contains(e.Output, "P03_TEARDOWN ") || strings.Contains(e.Output, "P04_PUBLIC_PTY")) {
				records := CaseFixtureDiagnostics(e.Package, e.Test, e.Output)
				if e.Package == IntegrationPackage && e.Test == publicPTYCase {
					records = publicPTYMarkers(e.Output, true)
				}
				combined := append(append([]string(nil), fixture[e.Package+"\x00"+e.Test]...), records...)
				if len(records) == 0 || len(combined) > fixtureMarkerLimit(e.Package, e.Test) || e.Test == publicPTYCase && !validPublicPTYMarkers(combined) {
					invalidFixture[e.Package+"\x00"+e.Test] = true
				} else {
					fixture[e.Package+"\x00"+e.Test] = append(fixture[e.Package+"\x00"+e.Test], records...)
				}
			}

			if e.Action == "output" && closedNativeCase(e.Package, e.Test) && (strings.Contains(e.Output, "P04_DOWNLOAD") || strings.Contains(e.Output, "P04_CLEANUP") || strings.Contains(e.Output, "P04_ACTIVITY")) {
				records := nativeCaseMarkers(e.Test, e.Output)
				combined := append(append([]string(nil), native[e.Test]...), records...)
				if len(records) == 0 || !validNativeMarkers(e.Test, combined) {
					invalidNative[e.Test] = true
					native[e.Test] = nil
				} else if !invalidNative[e.Test] {
					native[e.Test] = combined
				}
			}

		default:
			return nil, fmt.Errorf("unsuccessful test action: %s (%s)", e.Test, e.Action)
		}
	}
	if s.Err() != nil {
		return nil, errors.New("incomplete test JSON")
	}
	result := map[string][]string{}
	for pkg, p := range packages {
		if !p.finished {
			return nil, errors.New("incomplete test execution")
		}
		for _, name := range required[pkg] {
			if p.tests[name] != "pass" {
				return nil, errors.New("missing required case")
			}
		}
		for name, state := range p.tests {
			if state != "pass" {
				return nil, errors.New("incomplete case")
			}
			result[pkg] = append(result[pkg], name)
		}
		sort.Strings(result[pkg])
	}
	if e := ValidateP07Subcases(result, required); e != nil {
		return nil, e
	}
	return result, nil
}
