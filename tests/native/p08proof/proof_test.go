package p08proof

import (
	"encoding/json"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"strings"
	"testing"
)

// These synthetic records test rejection semantics, never native acceptance.
func TestRawNativeInventory(t *testing.T) {
	type event struct{ Action, Package, Test string }
	events := []event{{Action: "start", Package: model.NativePackage}}
	events = append(events, event{"run", model.NativePackage, "TestP08NativeHost"})
	var appendCase func(string)
	appendCase = func(name string) {
		full := "TestP08NativeHost/" + name
		events = append(events, event{"run", model.NativePackage, full})
		for _, child := range EventCases("darwin") {
			if strings.LastIndex(child, "/") >= 0 && child[:strings.LastIndex(child, "/")] == name {
				appendCase(child)
			}
		}
		events = append(events, event{"pass", model.NativePackage, full})
	}
	for _, name := range HostCases("darwin") {
		appendCase(name)
	}
	events = append(events, event{"pass", model.NativePackage, "TestP08NativeHost"}, event{Action: "pass", Package: model.NativePackage})
	encode := func(events []event) []byte {
		raw := []byte{}
		for _, e := range events {
			b, _ := json.Marshal(e)
			raw = append(raw, b...)
			raw = append(raw, '\n')
		}
		return raw
	}
	if ValidateEvents(encode(events), "darwin") != nil {
		t.Fatal("closed inventory rejected")
	}
	cases := map[string][]event{"zero": events[:1], "missing-child": append(append([]event{}, events[:3]...), events[5:]...), "duplicate": append(append([]event{}, events...), events[1]), "missing-package-completion": events[:len(events)-1]}
	for name, mutate := range map[string]func([]event){"skip": func(e []event) { e[2].Action = "skip" }, "wrong-package": func(e []event) { e[2].Package = "other" }, "wrong-case": func(e []event) { e[2].Test = "TestOther" }, "fail": func(e []event) { e[2].Action = "fail" }} {
		copyEvents := append([]event{}, events...)
		mutate(copyEvents)
		cases[name] = copyEvents
	}
	for name, events := range cases {
		t.Run(name, func(t *testing.T) {
			if ValidateEvents(encode(events), "darwin") == nil {
				t.Fatal("invalid actual event sequence accepted")
			}
		})
	}
	if ValidateEvents(encode(events), "windows") == nil {
		t.Fatal("macOS event inventory accepted as Windows")
	}
}
