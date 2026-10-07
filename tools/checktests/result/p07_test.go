package result

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func p07EventStream(events []event) string {
	var b strings.Builder
	for _, e := range events {
		raw, _ := json.Marshal(e)
		b.Write(raw)
		b.WriteByte('\n')
	}
	return b.String()
}
func p07GoodEvents() []event {
	out := []event{}
	registry := P07Registry()
	for _, pkg := range []string{IntegrationPackage, AdminE2EPackage} {
		out = append(out, event{Action: "start", Package: pkg})
		for _, root := range registry[pkg] {
			out = append(out, event{Action: "run", Package: pkg, Test: root})
			for _, child := range P07RequiredChildren()[root] {
				name := root + "/" + child
				out = append(out, event{Action: "run", Package: pkg, Test: name}, event{Action: "pass", Package: pkg, Test: name})
			}
			out = append(out, event{Action: "pass", Package: pkg, Test: root})
		}
		out = append(out, event{Action: "pass", Package: pkg})
	}
	return out
}
func TestP07ClosedEventRegistry(t *testing.T) {
	good := p07GoodEvents()
	cases, e := ValidateEvents(strings.NewReader(p07EventStream(good)), P07Registry())
	if e != nil || Validate(Result{1, "P07", true, cases}, "P07") != nil {
		t.Fatal("full catalogue rejected", e)
	}
	bad := map[string]string{"absent": "", "zero-match": p07EventStream([]event{{Action: "start", Package: IntegrationPackage}, {Action: "pass", Package: IntegrationPackage}}), "truncated": p07EventStream(good) + `{"Action":`, "unclosed": p07EventStream(good[:len(good)-1]), "duplicate-key": strings.Replace(p07EventStream(good), `"Action":"start"`, `"Action":"start","Action":"start"`, 1)}
	for _, kind := range []string{"duplicate", "wrong-package", "skipped", "out-of-order", "missing-subcase", "running-child", "unknown-root", "missing-frozen-root", "missing-frozen-child", "frozen-skip", "frozen-running-child", "root-only", "missing-shutdown-root", "missing-shutdown-child", "shutdown-skip", "shutdown-running-child", "shutdown-duplicate-child", "shutdown-wrong-package", "shutdown-root-only"} {
		events := append([]event(nil), good...)
		switch kind {
		case "duplicate":
			events = append(events[:2], append([]event{events[1]}, events[2:]...)...)
		case "wrong-package":
			events[0].Package = "unrelated/package"
		case "skipped":
			events[2].Action = "skip"
		case "out-of-order":
			events[1].Action = "pass"
		case "missing-subcase":
			for i, e := range events {
				if strings.Contains(e.Test, "/dispatcher-contract") {
					events = append(events[:i], events[i+2:]...)
					break
				}
			}
		case "running-child":
			for i, e := range events {
				if strings.Contains(e.Test, "/dispatcher-contract") && e.Action == "pass" {
					events[i].Action = "output"
					break
				}
			}
		case "unknown-root":
			events[1].Test = "TestP07Forged"
		case "missing-shutdown-root", "missing-shutdown-child", "shutdown-root-only":
			filtered := []event{}
			for _, ev := range events {
				remove := false
				switch kind {
				case "missing-shutdown-root":
					remove = strings.HasPrefix(ev.Test, "TestP07ShutdownObservation")
				case "missing-shutdown-child":
					remove = ev.Test == "TestP07ShutdownObservation/observer-before-control-return"
				default:
					remove = strings.HasPrefix(ev.Test, "TestP07ShutdownObservation/")
				}
				if !remove {
					filtered = append(filtered, ev)
				}
			}
			events = filtered
		case "shutdown-skip", "shutdown-running-child", "shutdown-duplicate-child", "shutdown-wrong-package":
			for i, ev := range events {
				if ev.Test == "TestP07ShutdownObservation/budget-not-reset" && ev.Action == "pass" {
					switch kind {
					case "shutdown-skip":
						events[i].Action = "skip"
					case "shutdown-running-child":
						events[i].Action = "output"
					case "shutdown-duplicate-child":
						events = append(events[:i+1], append([]event{{Action: "run", Package: ev.Package, Test: ev.Test}, ev}, events[i+1:]...)...)
					default:
						events[i-1].Package = "unrelated/package"
						events[i].Package = "unrelated/package"
					}
					break
				}
			}
		case "missing-frozen-root", "missing-frozen-child", "root-only":
			filtered := []event{}
			for _, ev := range events {
				remove := false
				if kind == "missing-frozen-root" {
					remove = strings.HasPrefix(ev.Test, "TestP07FrozenSourceInventory")
				} else if kind == "missing-frozen-child" {
					remove = ev.Test == "TestP07FrozenSourceInventory/archive-without-git"
				} else {
					remove = strings.Contains(ev.Test, "/")
				}
				if !remove {
					filtered = append(filtered, ev)
				}
			}
			events = filtered
		case "frozen-skip", "frozen-running-child":
			for i, ev := range events {
				if ev.Test == "TestP07FrozenSourceInventory/archive-without-git" && ev.Action == "pass" {
					if kind == "frozen-skip" {
						events[i].Action = "skip"
					} else {
						events[i].Action = "output"
					}
					break
				}
			}

		}
		bad[kind] = p07EventStream(events)
	}
	for name, data := range bad {
		t.Run(name, func(t *testing.T) {
			if _, e := ValidateEvents(strings.NewReader(data), P07Registry()); e == nil {
				t.Fatal("invalid P07 events accepted")
			}
		})
	}
}
func p07NativeFixture() P07NativeProof {
	h := strings.Repeat("a", 64)
	p := P07NativeProof{SchemaVersion: 2, Wave: "wave-current", SourceBefore: h, SourceAfter: h, ProfileSHA256: h, ScriptSHA256: h, LocalBinarySHA256: h, WindowsBinarySHA256: h, Local: P07NativeEvents{"darwin", "arm64", "go1.26.10", false, P07EndpointCases("darwin")}, Windows: P07NativeEvents{"windows", "amd64", "go1.26.10", true, P07EndpointCases("windows")}, LocalOSVersion: "26.0", WindowsOSVersion: "10.0.19045", WindowsGoSHA256: h, Limitations: []string{"ordinary user deferred"}, Passed: true, Suites: map[string]P07NativeSuite{}}
	for _, label := range []string{"darwin-account", "windows-account", "darwin-config", "windows-config"} {
		reg := P07NativeSuiteRegistry(label)
		pkg := ""
		cases := []string{}
		for name, roots := range reg {
			pkg = name
			cases = append(cases, roots...)
		}
		cases = append(cases, P07NativeRequiredSubcases(label)...)
		sort.Strings(cases)
		osName, _, _ := strings.Cut(label, "-")
		arch := "arm64"
		if osName == "windows" {
			arch = "amd64"
		}
		p.Suites[label] = P07NativeSuite{Package: pkg, Argv: append([]string{"go"}, P07NativeArguments(label, label+".test")...), BinaryFile: label + ".test", BinarySHA256: h, EventsFile: label + ".jsonl", EventsSHA256: h, OS: osName, Arch: arch, Go: "go1.26.10", Elevated: osName == "windows", Cases: cases}
	}
	return p
}
func TestP07NativeProofRejectsMissingForgedStale(t *testing.T) {
	good := p07NativeFixture()
	source := strings.Repeat("a", 64)
	if ValidateP07NativeProof(good, "wave-current", source) != nil {
		t.Fatal("complete synthetic shape rejected")
	}
	for _, kind := range []string{"v1", "wave", "source", "source-after", "host", "binary", "toolchain", "privilege", "account", "config", "pipe-subcase", "ACL-subcase", "occupied", "duplicate-case", "escape", "argv"} {
		t.Run(kind, func(t *testing.T) {
			raw, _ := json.Marshal(good)
			p, e := DecodeP07NativeProof(raw)
			if e != nil {
				t.Fatal(e)
			}
			suite := p.Suites["windows-config"]
			switch kind {
			case "v1":
				p.SchemaVersion = 1
			case "wave":
				p.Wave = "old"
			case "source":
				p.SourceBefore = strings.Repeat("b", 64)
			case "source-after":
				p.SourceAfter = strings.Repeat("b", 64)
			case "host":
				p.ProfileSHA256 = ""
			case "binary":
				suite.BinarySHA256 = ""
			case "toolchain":
				suite.Go = "go1.26.6"
			case "privilege":
				suite.Elevated = false
			case "account":
				delete(p.Suites, "windows-account")
			case "config":
				delete(p.Suites, "darwin-config")
			case "pipe-subcase":
				p.Windows.Cases = p.Windows.Cases[1:]
			case "ACL-subcase":
				suite.Cases = suite.Cases[:len(suite.Cases)-1]
			case "occupied":
				for i, c := range suite.Cases {
					if c == "TestP07OccupiedAtomicWrite" {
						suite.Cases = append(suite.Cases[:i], suite.Cases[i+1:]...)
						break
					}
				}
			case "duplicate-case":
				suite.Cases = append(suite.Cases, suite.Cases[len(suite.Cases)-1])
			case "escape":
				suite.EventsFile = "../old.jsonl"
			case "argv":
				suite.Argv[len(suite.Argv)-1] = "-test.run=^NoMatches$"
			}
			if kind != "config" {
				p.Suites["windows-config"] = suite
			}
			if ValidateP07NativeProof(p, "wave-current", source) == nil {
				t.Fatal("forged native proof accepted")
			}
		})
	}
	raw, _ := json.Marshal(good)
	for name, b := range map[string][]byte{"unknown": []byte(strings.Replace(string(raw), `"schema_version":2`, `"unknown":true,"schema_version":2`, 1)), "duplicate": []byte(strings.Replace(string(raw), `"passed":true`, `"passed":true,"passed":true`, 1)), "missing-false": []byte(strings.Replace(string(raw), `"Elevated":false,`, "", 1)), "trailing": append(append([]byte(nil), raw...), []byte(`{}`)...), "null": []byte(`null`)} {
		t.Run(name, func(t *testing.T) {
			if _, e := DecodeP07NativeProof(b); e == nil {
				t.Fatal("non-closed native envelope accepted")
			}
		})
	}
}

func TestP07FrozenSourceContext(t *testing.T) {
	t.Run("overfull-directory", p07FrozenOverfullDirectory)
	root := t.TempDir()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.WriteFile(filepath.Join(root, "file"), []byte("original"), 0600))
	info, e := os.Stat(filepath.Join(root, "file"))
	must(e)
	c := FrozenContext{Version: 1, Phase: "P02", Commit: strings.Repeat("a", 40), Root: root, Source: PS7Digest([]byte("manifest")), Files: []FrozenFile{{Path: "file", SHA256: PS7Digest([]byte("original")), Size: 8, Mode: uint32(info.Mode().Perm())}}}
	c.Inventory = FrozenInventoryDigest(c.Files)
	t.Run("independent-inventory", func(t *testing.T) {
		raw := []byte(fmt.Sprintf(`[{"p":"file","h":"%x","s":8,"m":%d}]`, sha256.Sum256([]byte("original")), info.Mode().Perm()))
		if FrozenInventoryDigest(c.Files) != fmt.Sprintf("%x", sha256.Sum256(raw)) {
			t.Fatal("inventory digest stream")
		}
	})
	for _, boundary := range []string{"read-before", "read-after", "read-after-restored-time"} {
		t.Run(boundary, func(t *testing.T) {
			must(os.WriteFile(filepath.Join(root, "file"), []byte("original"), 0600))
			info, e := os.Stat(filepath.Join(root, "file"))
			must(e)
			changed := false
			// The hook is an internal synchronous boundary, not a timing retry. Bytes
			// mutate while the real pinned reader is active on each side of its read.
			_, e = frozenSource(root, c, func(stage string) {
				if (stage == boundary || boundary == "read-after-restored-time" && stage == "read-after") && !changed {
					changed = true
					must(os.WriteFile(filepath.Join(root, "file"), []byte("mutated!"), 0600))
					if boundary == "read-after-restored-time" {
						must(os.Chtimes(filepath.Join(root, "file"), info.ModTime(), info.ModTime()))
					}
				}
			})
			if !changed || e == nil {
				t.Fatal("read mutation accepted")
			}
		})
	}
	t.Run("settings", func(t *testing.T) {
		if _, present, e := FrozenSettings(nil); present || e != nil {
			t.Fatal("absent context must select Git")
		}
		for _, entry := range []string{"SA_FROZEN_FILE=", "sa_frozen_file=value", "SA_FROZEN_UNKNOWN=value"} {
			if _, _, e := FrozenSettings([]string{entry}); e == nil {
				t.Fatal("invalid explicit context")
			}
		}
	})
}

func p07FrozenOverfullDirectory(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "authorized")
	if e := os.WriteFile(file, []byte("authorized"), 0600); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(file)
	if e != nil {
		t.Fatal(e)
	}
	c := FrozenContext{Files: []FrozenFile{{Path: "authorized", SHA256: PS7Digest([]byte("authorized")), Size: 10, Mode: uint32(info.Mode().Perm())}}}
	// More than one directory batch, with inaccessible ordinary extras. The
	// rejection must occur in the name-only phase before any source byte read.
	for i := 0; i < 8193; i++ {
		if e := os.WriteFile(filepath.Join(root, fmt.Sprintf("extra-%04d", i)), nil, 0000); e != nil {
			t.Fatal(e)
		}
	}
	read := false
	if _, e := frozenSource(root, c, func(string) { read = true }); e == nil || read {
		t.Fatal("overfull directory read extra/source bytes or accepted")
	}
}
