package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func stream(events ...event) string {
	var b strings.Builder
	for _, e := range events {
		data, _ := json.Marshal(e)
		b.Write(data)
		b.WriteByte('\n')
	}
	return b.String()
}
func ev(action, test string) event {
	return event{Action: action, Package: contractPackage, Test: test}
}
func goodEvents() []event {
	result := []event{ev("start", "")}
	for _, name := range requiredP01 {
		result = append(result, ev("run", name), ev("run", name+"/assertion"), ev("pass", name+"/assertion"), ev("pass", name))
	}
	return append(result, ev("pass", ""))
}
func TestValidateStreams(t *testing.T) {
	good := goodEvents()
	if err := validate(strings.NewReader(stream(good...)), requiredP01); err != nil {
		t.Fatal(err)
	}
	variants := map[string]string{"empty": "", "malformed": "{", "incomplete": stream(good[:len(good)-1]...), "compile-only": stream(ev("start", ""), ev("pass", "")), "missing": stream(good[:len(good)-5]...) + stream(ev("pass", "")), "pass-without-run": stream(ev("start", ""), ev("pass", requiredP01[0]), ev("pass", "")), "trailing": stream(good...) + "{}\n"}
	for _, action := range []string{"skip", "fail"} {
		for _, index := range []int{3, 4, len(good) - 1} {
			v := append([]event(nil), good...)
			v[index].Action = action
			variants[action+string(rune('a'+index))] = stream(v...)
		}
	}
	v := append([]event(nil), good...)
	v[0].Package = "another/package"
	variants["wrong-package"] = stream(v...)
	v = append([]event(nil), good...)
	v[3].Action = "output"
	variants["incomplete-subcase"] = stream(v...)
	for name, data := range variants {
		t.Run(name, func(t *testing.T) {
			if validate(strings.NewReader(data), requiredP01) == nil {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
}
func TestNonzeroExitCannotPass(t *testing.T) {
	if os.Getenv("SYT_CHECKTESTS_HELPER") == "1" {
		_, _ = os.Stdout.WriteString(stream(goodEvents()...))
		os.Exit(7)
	}
	t.Setenv("SYT_CHECKTESTS_HELPER", "1")
	if err := execute(context.Background(), os.Args[0], []string{"-test.run=^TestNonzeroExitCannotPass$"}, requiredP01); err == nil {
		t.Fatal("nonzero exit accepted")
	}
}

func TestRegistryInterleavedAndNegativeBoundaries(t *testing.T) {
	registry := map[string][]string{contractPackage: {"TestP02AdminDTO"}, integrationPackage: {"TestP02InvitationEpoch"}}
	eventFor := func(action, pkg, name string) event { return event{Action: action, Package: pkg, Test: name} }
	good := []event{eventFor("start", contractPackage, ""), eventFor("start", integrationPackage, ""), eventFor("run", contractPackage, "TestP02AdminDTO"), eventFor("run", integrationPackage, "TestP02InvitationEpoch"), eventFor("pass", contractPackage, "TestP02AdminDTO"), eventFor("pass", integrationPackage, "TestP02InvitationEpoch"), eventFor("pass", integrationPackage, ""), eventFor("pass", contractPackage, "")}
	if _, e := validateRegistry(strings.NewReader(stream(good...)), registry); e != nil {
		t.Fatal(e)
	}
	variants := map[string][]event{}
	for _, index := range []int{0, 2, 4, 6} {
		v := append([]event(nil), good[:index+1]...)
		v = append(v, good[index:]...)
		variants["duplicate-"+string(rune('a'+index))] = v
	}
	for name, index := range map[string]int{"wrong-package": 2, "spoof-result": 4} {
		v := append([]event(nil), good...)
		v[index].Package = integrationPackage
		variants[name] = v
	}
	variants["test-before-package"] = append([]event{good[2]}, good...)
	variants["package-before-test-complete"] = []event{good[0], good[2], good[7]}
	variants["unobserved-subcase"] = []event{good[0], good[2], eventFor("pass", contractPackage, "TestP02AdminDTO/child")}
	variants["missing-package"] = []event{good[0], good[2], good[4], good[7]}
	variants["incomplete-package"] = good[:len(good)-1]
	for name, v := range variants {
		t.Run(name, func(t *testing.T) {
			if _, e := validateRegistry(strings.NewReader(stream(v...)), registry); e == nil {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
	for _, raw := range []string{stream(good...) + "{", stream(good...) + "null\n", stream(good...) + "{}\n"} {
		if _, e := validateRegistry(strings.NewReader(raw), registry); e == nil {
			t.Fatal("truncated/invalid evidence accepted")
		}
	}
}

func TestP03StrictRegistry(t *testing.T) {
	required := phases["P03"]
	names := required[integrationPackage]
	if len(required) != 1 || len(names) != 5 {
		t.Fatal("P03 registry must own exactly five roots")
	}
	good := []event{{Action: "start", Package: integrationPackage}}
	for _, name := range names {
		good = append(good, event{"run", integrationPackage, name}, event{"run", integrationPackage, name + "/flat/slash"}, event{"pass", integrationPackage, name + "/flat/slash"}, event{"pass", integrationPackage, name})
	}
	good = append(good, event{Action: "pass", Package: integrationPackage})
	if _, err := validateRegistry(strings.NewReader(stream(good...)), required); err != nil {
		t.Fatal(err)
	}
	variants := map[string]string{"zero-match": stream(event{Action: "start", Package: integrationPackage}, event{Action: "pass", Package: integrationPackage}), "truncated": stream(good[:len(good)-1]...), "malformed": stream(good...) + "{"}
	for name, action := range map[string]string{"skip": "skip", "running": "output", "unexpected": "alien"} {
		v := append([]event(nil), good...)
		v[3].Action = action
		variants[name] = stream(v...)
	}
	v := append([]event(nil), good...)
	v[1].Package = contractPackage
	variants["wrong-package"] = stream(v...)
	v = append([]event(nil), good...)
	v = append(v[:2], append([]event{good[1]}, v[2:]...)...)
	variants["duplicate"] = stream(v...)
	v = append([]event(nil), good...)
	v[1].Test = "TestUnknown"
	variants["unexpected-root"] = stream(v...)
	variants["missing-root"] = stream(append(good[:len(good)-5], good[len(good)-1])...)
	variants["ended-observed-parent"] = stream(event{"start", integrationPackage, ""}, event{"run", integrationPackage, names[0]}, event{"run", integrationPackage, names[0] + "/a"}, event{"pass", integrationPackage, names[0] + "/a"}, event{"run", integrationPackage, names[0] + "/a/b"})
	for name, raw := range variants {
		t.Run(name, func(t *testing.T) {
			if _, err := validateRegistry(strings.NewReader(raw), required); err == nil {
				t.Fatal("invalid P03 evidence accepted")
			}
		})
	}
}

func TestActualFlatSlashEvents(t *testing.T) {
	if os.Getenv("SYT_FLAT_EVENT_HELPER") == "1" {
		t.Run("a/b", func(t *testing.T) {})
		return
	}
	t.Setenv("SYT_FLAT_EVENT_HELPER", "1")
	cmd := exec.Command("go", "tool", "test2json", "-t", "-p", integrationPackage, os.Args[0], "-test.v=test2json", "-test.run=^TestActualFlatSlashEvents$")
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"Test":"TestActualFlatSlashEvents/a"`)) {
		t.Fatal("fixture unexpectedly emitted an intermediate parent")
	}
	if _, err = validateRegistry(bytes.NewReader(raw), map[string][]string{integrationPackage: {"TestActualFlatSlashEvents"}}); err != nil {
		t.Fatal(err)
	}
}

func TestP03FixtureFailureCaseBinding(t *testing.T) {
	root := "TestP03ProcessCleanup"
	marker := "P03_FIXTURE source=activity-events stage=exit result_available=false code=-1 class=none elapsed_ms=5000 authenticated=0 started_available=true started=true bytes_available=true bytes=2097152 has_exit=false"
	body := "P03_STOP stage=exit observed_available=true observed=false timers_available=false timers=0 elapsed_ms=5000"
	teardown := "P03_TEARDOWN stage=complete service_result_available=true service_ok=true http_joined=true cleanup_failed_available=false cleanup_failed=false"
	earlierMarker := "P03_FIXTURE source=activity-events stage=complete result_available=true code=1 class=none elapsed_ms=10 authenticated=0 started_available=true started=true bytes_available=true bytes=2097162 has_exit=true"
	for _, failed := range []string{root + "/target-stop/pty", root + "/connection-drop/pty"} {
		for _, early := range []string{root + "/channel-close/pty", root + "/target-stop/pty"} {
			if early == failed {
				continue
			}
			for _, current := range []bool{false, true} {
				t.Run(failed+"/after/"+early+map[bool]string{false: "/earlier-only", true: "/current-bound"}[current], func(t *testing.T) {
					var raw strings.Builder
					emit := func(action, test, output string) {
						b, _ := json.Marshal(struct{ Action, Package, Test, Output string }{action, integrationPackage, test, output})
						raw.Write(b)
						raw.WriteByte('\n')
					}
					earlyOutput := earlierMarker
					if strings.Contains(early, "target-stop") {
						earlyOutput += "\n" + body + "\n" + teardown
					}
					emit("start", "", "")
					emit("run", root, "")
					emit("run", early, "")
					emit("output", early, earlyOutput)
					emit("pass", early, "")
					emit("run", failed, "")
					if current {
						emit("output", failed, marker+"\n"+body+"\n"+teardown)
					}
					emit("fail", failed, "")
					emit("fail", root, "")
					emit("fail", "", "")
					_, e := validateRegistry(strings.NewReader(raw.String()), map[string][]string{integrationPackage: {root}})
					if e == nil {
						t.Fatal("failed case accepted")
					}
					if current {
						for _, record := range []string{"FIXTURE_BOUND package=" + integrationPackage + " case=" + failed, marker, body, teardown} {
							if !strings.Contains(e.Error(), record) {
								t.Fatal("checker lost exact current-case binding")
							}
						}
					} else {
						for _, record := range []string{"FIXTURE_BOUND", "P03_FIXTURE ", "P03_STOP ", "P03_TEARDOWN "} {
							if strings.Contains(e.Error(), record) {
								t.Fatal("checker forwarded earlier case marker")
							}
						}
					}
				})
			}
		}
	}
}
