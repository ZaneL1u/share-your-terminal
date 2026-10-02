package main

import (
	"encoding/json"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"strings"
	"testing"
)

func TestP04StrictRegistryAndEnvelope(t *testing.T) {
	required := phases["P04"]
	names := required[integrationPackage]
	if len(required) != 1 || len(names) != 5 {
		t.Fatal("exact P04 roots")
	}
	good := []event{{Action: "start", Package: integrationPackage}}
	for _, name := range names {
		good = append(good, event{"run", integrationPackage, name}, event{"run", integrationPackage, name + "/assertion"}, event{"pass", integrationPackage, name + "/assertion"}, event{"pass", integrationPackage, name})
	}
	good = append(good, event{Action: "pass", Package: integrationPackage})
	cases, e := validateRegistry(strings.NewReader(stream(good...)), required)
	if e != nil {
		t.Fatal(e)
	}
	result := Result{SchemaVersion: 1, Phase: "P04", Passed: true, Cases: cases}
	if checkresult.Validate(result, "P04") != nil {
		t.Fatal("valid envelope")
	}
	variants := map[string]string{"zero-match": stream(event{"start", integrationPackage, ""}, event{"pass", integrationPackage, ""}), "truncated": stream(good[:len(good)-1]...), "malformed": stream(good...) + "{", "after-finish": stream(good...) + stream(event{"output", integrationPackage, names[0]})}
	for label, action := range map[string]string{"skip": "skip", "running": "output", "unknown-action": "alien"} {
		v := append([]event(nil), good...)
		v[3].Action = action
		variants[label] = stream(v...)
	}
	for label, index := range map[string]int{"duplicate-root": 1, "duplicate-subcase": 2, "duplicate-package": 0} {
		v := append([]event(nil), good[:index+1]...)
		v = append(v, good[index:]...)
		variants[label] = stream(v...)
	}
	v := append([]event(nil), good...)
	v[1].Package = contractPackage
	variants["wrong-package"] = stream(v...)
	v = append([]event(nil), good...)
	v[1].Test = "TestUnknown"
	variants["wrong-root"] = stream(v...)
	v = append([]event(nil), good...)
	v[3].Test = names[0] + "/unobserved"
	variants["wrong-subcase"] = stream(v...)
	variants["missing-root"] = stream(append(good[:len(good)-5], good[len(good)-1])...)
	variants["out-of-order"] = stream(event{"run", integrationPackage, names[0]}, event{"start", integrationPackage, ""})
	for label, raw := range variants {
		t.Run(label, func(t *testing.T) {
			if _, e := validateRegistry(strings.NewReader(raw), required); e == nil {
				t.Fatal("invalid P04 events accepted")
			}
		})
	}
	raw, _ := json.Marshal(result)
	for label, change := range map[string]func(*Result){"unknown-phase": func(r *Result) { r.Phase = "P99" }, "wrong-phase": func(r *Result) { r.Phase = "P03" }, "failed": func(r *Result) { r.Passed = false }, "missing-package": func(r *Result) { r.Cases = nil }, "duplicate": func(r *Result) {
		r.Cases[integrationPackage] = append(r.Cases[integrationPackage], r.Cases[integrationPackage][0])
	}, "fabricated": func(r *Result) { r.Cases[integrationPackage] = []string{"TestFabricated"} }, "missing-root": func(r *Result) { r.Cases[integrationPackage] = r.Cases[integrationPackage][1:] }} {
		t.Run(label+"-envelope", func(t *testing.T) {
			var r Result
			json.Unmarshal(raw, &r)
			change(&r)
			if checkresult.Validate(r, "P04") == nil {
				t.Fatal("invalid P04 envelope accepted")
			}
		})
	}
	if checkresult.Registry("P99") != nil || checkresult.Validate(result, "P99") == nil {
		t.Fatal("unknown phase accepted")
	}
}
