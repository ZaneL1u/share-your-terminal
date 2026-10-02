package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP05PrebuiltFlagClosure(t *testing.T) {
	d := t.TempDir()
	a, b := filepath.Join(d, "bootstrap.test"), filepath.Join(d, "native.test")
	for _, p := range []string{a, b} {
		if e := os.WriteFile(p, []byte("bound-test"), 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, tc := range []struct {
		name, phase, integration, bootstrap, native string
		accept                                      bool
	}{{"paired", "P05", "", a, b, true}, {"ordinary", "P05", "", "", "", true}, {"missing-native", "P05", "", a, "", false}, {"missing-bootstrap", "P05", "", "", b, false}, {"wrong-phase", "P04", "", a, b, false}, {"ambiguous", "P05", a, a, b, false}, {"same-file", "P05", "", a, a, false}, {"relative", "P05", "", "bootstrap.test", b, false}, {"absent", "P05", "", a, filepath.Join(d, "missing"), false}, {"directory", "P05", "", a, d, false}} {
		t.Run(tc.name, func(t *testing.T) {
			if (validatePrebuiltFlags(tc.phase, tc.integration, tc.bootstrap, tc.native) == nil) != tc.accept {
				t.Fatal("prebuilt invocation boundary")
			}
		})
	}
	alias := filepath.Join(d, "alias")
	if e := os.Link(a, alias); e == nil && validatePrebuiltFlags("P05", "", a, alias) == nil {
		t.Fatal("aliased pair accepted")
	}
}

func TestP05FailureProducerBoundaries(t *testing.T) {
	for _, tc := range []struct{ label, pkg, root, child string }{
		{"bootstrap", checkresult.BootstrapPackage, "TestP05CacheLease", "reverify-and-active-cleanup/acquire-cold/error-path"},
		{"native", checkresult.NativePackage, "TestP05NativeOneLine", "powershell.exe-cache-link-replacement-refused"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var b bytes.Buffer
			for _, event := range []map[string]string{{"Action": "start", "Package": tc.pkg}, {"Action": "run", "Package": tc.pkg, "Test": tc.root}, {"Action": "run", "Package": tc.pkg, "Test": tc.root + "/" + tc.child}, {"Action": "fail", "Package": tc.pkg, "Test": tc.root + "/" + tc.child}} {
				json.NewEncoder(&b).Encode(event)
			}
			_, err := validateRegistry(&b, map[string][]string{tc.pkg: {tc.root}})
			d := p05ValidationFailure(tc.label, err)
			if d.Category != "test-failed" || d.Root != tc.root || d.Case != tc.root+"/"+tc.child || !d.CaseAvailable {
				t.Fatal("validated identity lost")
			}
			unknown := p05ValidationFailure(tc.label, errors.New("unsuccessful test action: "+tc.root+"/SYNTHETIC_SECRET (fail)"))
			if !unknown.RootAvailable || unknown.CaseAvailable || unknown.Case != "" || strings.Contains(checkresult.EncodeP05Failure(unknown), "SYNTHETIC_SECRET") {
				t.Fatal("unknown suffix retained")
			}
			other := "native"
			if tc.label == "native" {
				other = "bootstrap"
			}
			mismatch := p05ValidationFailure(other, err)
			if mismatch.RootAvailable || mismatch.CaseAvailable {
				t.Fatal("wrong package attributed")
			}
			auto := p05ValidationFailure("unavailable", err)
			if auto.Package != tc.label || auto.Case != d.Case {
				t.Fatal("ordinary P05 attribution unavailable")
			}
		})
	}
	for _, message := range []string{"malformed test JSON", "unexpected test package", "duplicate test run", "test fail without run", "secret-input"} {
		d := p05ValidationFailure("bootstrap", errors.New(message))
		if d.Category != "event-invalid" || d.RootAvailable || d.CaseAvailable {
			t.Fatal("invalid events identified")
		}
	}
	for _, message := range []string{"incomplete test JSON", "incomplete test execution", "missing required case", "incomplete case"} {
		if p05ValidationFailure("native", errors.New(message)).Category != "event-incomplete" {
			t.Fatal("incomplete category")
		}
	}
	skipped := p05ValidationFailure("native", errors.New("unsuccessful test action: TestP05NativeOneLine (skip)"))
	if skipped.Category != "test-skipped" || skipped.Case != "TestP05NativeOneLine" {
		t.Fatal("skip diagnostic")
	}
	_, err := executeP05Registry(context.Background(), filepath.Join(t.TempDir(), "absent"), nil, checkresult.Registry("P05"), "bootstrap")
	var failure *p05ExecutionFailure
	if !errors.As(err, &failure) || failure.diagnostic.Category != "execution-start-failed" {
		t.Fatal("start boundary")
	}
	for _, phase := range []string{"P01", "P02", "P03", "P04"} {
		if phases[phase] == nil || checkresult.Registry(phase) == nil {
			t.Fatal("old registry changed")
		}
	}
}

func TestP05NoTTYAuthoritativeObservation(t *testing.T) {
	root := "TestP05NativeOneLine"
	name := root + "/powershell.exe-no-tty-exact-refusal"
	output := "    bootstrap_test.go:70: P05_NO_TTY exit=other-nonzero stdout_empty=true stderr_empty=false stderr_exact=false stderr_refusal_present=true initializer_marked=false bootstrap_requested=false manifest_requested=false signature_requested=false stderr_shape=arbitrary-extra\n"
	makeEvent := func(action, test, out string) map[string]string {
		return map[string]string{"Action": action, "Package": checkresult.NativePackage, "Test": test, "Output": out}
	}
	for _, tc := range []string{"valid", "duplicate", "truncated-marker", "unknown-enum", "null-bool", "wrong-case", "wrong-package", "unvalidated-output", "unread-suffix", "different-fail", "no-fail", "stage-null", "shape-unknown", "shape-null", "shape-missing"} {
		t.Run(tc, func(t *testing.T) {
			events := []map[string]string{makeEvent("start", "", ""), makeEvent("run", root, ""), makeEvent("run", name, ""), makeEvent("output", name, output), makeEvent("fail", name, "")}
			switch tc {
			case "duplicate":
				events = append(events[:4], append([]map[string]string{makeEvent("output", name, output)}, events[4:]...)...)
			case "truncated-marker":
				events[3]["Output"] = strings.TrimSuffix(output, "\n")
			case "unknown-enum":
				events[3]["Output"] = strings.Replace(output, "other-nonzero", "secret", 1)
			case "shape-unknown":
				events[3]["Output"] = strings.Replace(output, "stderr_shape=arbitrary-extra", "stderr_shape=secret", 1)
			case "shape-null":
				events[3]["Output"] = strings.Replace(output, "stderr_shape=arbitrary-extra", "stderr_shape=null", 1)
			case "shape-missing":
				events[3]["Output"] = strings.Replace(output, " stderr_shape=arbitrary-extra", "", 1)
			case "stage-null":
				events[3]["Output"] = strings.Replace(output, "initializer_marked=false", "initializer_marked=null", 1)
			case "null-bool":
				events[3]["Output"] = strings.Replace(output, "stdout_empty=true", "stdout_empty=null", 1)
			case "wrong-case":
				events[3]["Test"] = root + "/SYNTHETIC_SECRET"
			case "wrong-package":
				events[3]["Package"] = checkresult.BootstrapPackage
			case "unvalidated-output":
				events[3]["Action"] = "unexpected"
			case "unread-suffix":
				events = append(events[:3], makeEvent("fail", name, ""), makeEvent("output", name, output))
			case "different-fail":
				events[4]["Test"] = root
			case "no-fail":
				events[4]["Action"] = "pass"
				events = append(events, makeEvent("pass", root, ""), makeEvent("pass", "", ""))
			}
			var b bytes.Buffer
			for _, event := range events {
				json.NewEncoder(&b).Encode(event)
			}
			observer := newP05EventObserver(&b)
			_, err := validateRegistry(observer, map[string][]string{checkresult.NativePackage: {root}})
			d := p05ValidationFailure("native", err)
			observer.attach(&d)
			if (d.NoTTY != nil) != (tc == "valid") {
				t.Fatal("observation not bound to authoritative failure")
			}
			if tc == "valid" && (d.NoTTY.Exit != "other-nonzero" || !d.NoTTY.StdoutEmpty || d.NoTTY.StderrExact || !d.NoTTY.StderrRefusalPresent) {
				t.Fatal("scalar observations changed")
			}
		})
	}
}

func TestP05LifecycleAuthoritativeBinding(t *testing.T) {
	root := "TestP05NativeOneLine"
	name := root + "/powershell.exe-explicit-yes-SSH-stop-reconnect-no-replay"
	output := "    bootstrap_test.go:160: P05_LIFECYCLE stage=bundle-ready\n"
	event := func(action, test, out string) map[string]string {
		return map[string]string{"Action": action, "Package": checkresult.NativePackage, "Test": test, "Output": out}
	}
	for _, variant := range []string{"valid", "duplicate", "unknown", "null", "truncated", "wrong-case", "wrong-package", "unvalidated", "unread-suffix", "different-fail", "nonfail"} {
		t.Run(variant, func(t *testing.T) {
			events := []map[string]string{event("start", "", ""), event("run", root, ""), event("run", name, ""), event("output", name, output), event("fail", name, "")}
			switch variant {
			case "duplicate":
				events = append(events[:4], event("output", name, output), event("fail", name, ""))
			case "unknown":
				events[3]["Output"] = strings.Replace(output, "bundle-ready", "unknown", 1)
			case "null":
				events[3]["Output"] = strings.Replace(output, "bundle-ready", "null", 1)
			case "truncated":
				events[3]["Output"] = strings.TrimSuffix(output, "\n")
			case "wrong-case":
				events[3]["Test"] = root + "/powershell.exe-no-tty-exact-refusal"
			case "wrong-package":
				events[3]["Package"] = checkresult.BootstrapPackage
			case "unvalidated":
				events[3]["Action"] = "unknown"
			case "unread-suffix":
				events = append(events[:3], event("fail", name, ""), event("output", name, output))
			case "different-fail":
				events[4]["Test"] = root
			case "nonfail":
				events[4]["Action"] = "pass"
				events = append(events, event("pass", root, ""), event("pass", "", ""))
			}
			var b bytes.Buffer
			for _, e := range events {
				json.NewEncoder(&b).Encode(e)
			}
			observer := newP05EventObserver(&b)
			_, err := validateRegistry(observer, map[string][]string{checkresult.NativePackage: {root}})
			d := p05ValidationFailure("native", err)
			observer.attach(&d)
			if (d.Lifecycle != nil) != (variant == "valid") {
				t.Fatal("lifecycle not bound to authoritative failed case")
			}
			if variant == "valid" && d.Lifecycle.Stage != "bundle-ready" {
				t.Fatal("closed stage lost")
			}
		})
	}
}

func TestP05TerminalAuthoritativeBinding(t *testing.T) {
	root := "TestP05NativeOneLine"
	name := root + "/powershell.exe-real-terminal-consent/zh-CN-empty"
	output := "    bootstrap_test.go:350: P05_TERMINAL stage=locale prompt_seen=true input_sent=true result_available=true has_exit=true exit=expected3 refusal_present=true zh_prompt_present=false timeout=false\n"
	event := func(action, test, out string) map[string]string {
		return map[string]string{"Action": action, "Package": checkresult.NativePackage, "Test": test, "Output": out}
	}
	for _, variant := range []string{"valid", "duplicate", "unknown", "null", "truncated", "wrong-case", "wrong-package", "skip", "unvalidated", "unread-suffix", "different-fail", "nonfail"} {
		t.Run(variant, func(t *testing.T) {
			events := []map[string]string{event("start", "", ""), event("run", root, ""), event("run", name, ""), event("output", name, output), event("fail", name, "")}
			switch variant {
			case "duplicate":
				events = append(events[:4], event("output", name, output), event("fail", name, ""))
			case "unknown":
				events[3]["Output"] = strings.Replace(output, "stage=locale", "stage=secret", 1)
			case "null":
				events[3]["Output"] = strings.Replace(output, "has_exit=true", "has_exit=null", 1)
			case "truncated":
				events[3]["Output"] = strings.TrimSuffix(output, "\n")
			case "wrong-case":
				events[3]["Test"] = root + "/powershell.exe-no-tty-exact-refusal"
			case "wrong-package":
				events[3]["Package"] = checkresult.BootstrapPackage
			case "skip":
				events[4]["Action"] = "skip"
			case "unvalidated":
				events[3]["Action"] = "unknown"
			case "unread-suffix":
				events = append(events[:3], event("fail", name, ""), event("output", name, output))
			case "different-fail":
				events[4]["Test"] = root
			case "nonfail":
				events[4]["Action"] = "pass"
				events = append(events, event("pass", root, ""), event("pass", "", ""))
			}
			var b bytes.Buffer
			for _, e := range events {
				json.NewEncoder(&b).Encode(e)
			}
			observer := newP05EventObserver(&b)
			_, err := validateRegistry(observer, map[string][]string{checkresult.NativePackage: {root}})
			d := p05ValidationFailure("native", err)
			observer.attach(&d)
			if (d.Terminal != nil) != (variant == "valid") {
				t.Fatal("terminal observation not bound to failed exact case")
			}
		})
	}
}

func TestP05ConcurrentAuthoritativeBinding(t *testing.T) {
	root := "TestP05NativeOneLine"
	name := root + "/pwsh.exe-concurrent-cold-download-once"
	output := "    bootstrap_test.go:420: P05_CONCURRENT stage=join completed=one first_exit=nonzero first_code=other first_stdout=empty first_stderr=nonempty second_exit=unavailable second_code=unavailable second_stdout=unavailable second_stderr=unavailable timeout=false download_delta=one cleanup=true\n"
	event := func(action, test, out string) map[string]string {
		return map[string]string{"Action": action, "Package": checkresult.NativePackage, "Test": test, "Output": out}
	}
	for _, variant := range []string{"valid", "duplicate", "unknown", "null", "truncated", "wrong-case", "wrong-package", "skip", "unvalidated", "unread-suffix", "different-fail", "nonfail"} {
		t.Run(variant, func(t *testing.T) {
			events := []map[string]string{event("start", "", ""), event("run", root, ""), event("run", name, ""), event("output", name, output), event("fail", name, "")}
			switch variant {
			case "duplicate":
				events = append(events[:4], event("output", name, output), event("fail", name, ""))
			case "unknown":
				events[3]["Output"] = strings.Replace(output, "stage=join", "stage=secret", 1)
			case "null":
				events[3]["Output"] = strings.Replace(output, "cleanup=true", "cleanup=null", 1)
			case "truncated":
				events[3]["Output"] = strings.TrimSuffix(output, "\n")
			case "wrong-case":
				events[3]["Test"] = root + "/powershell.exe-no-tty-exact-refusal"
			case "wrong-package":
				events[3]["Package"] = checkresult.BootstrapPackage
			case "skip":
				events[4]["Action"] = "skip"
			case "unvalidated":
				events[3]["Action"] = "unknown"
			case "unread-suffix":
				events = append(events[:3], event("fail", name, ""), event("output", name, output))
			case "different-fail":
				events[4]["Test"] = root
			case "nonfail":
				events[4]["Action"] = "pass"
				events = append(events, event("pass", root, ""), event("pass", "", ""))
			}
			var b bytes.Buffer
			for _, e := range events {
				json.NewEncoder(&b).Encode(e)
			}
			observer := newP05EventObserver(&b)
			_, err := validateRegistry(observer, map[string][]string{checkresult.NativePackage: {root}})
			d := p05ValidationFailure("native", err)
			observer.attach(&d)
			if (d.Concurrent != nil) != (variant == "valid") {
				t.Fatal("concurrent observation not bound to failed exact case")
			}
		})
	}
}

func TestP05RedirectedUnknownFailureStaysFailedAndPrivate(t *testing.T) {
	name := "TestP05NativeOneLine/local-console-contract/redirected-local-input/en-Yes"
	var b bytes.Buffer
	for _, e := range []map[string]string{{"Action": "start", "Package": checkresult.NativePackage}, {"Action": "run", "Package": checkresult.NativePackage, "Test": "TestP05NativeOneLine"}, {"Action": "run", "Package": checkresult.NativePackage, "Test": name}, {"Action": "output", "Package": checkresult.NativePackage, "Test": name, "Output": "synthetic-secret-failure\n"}, {"Action": "fail", "Package": checkresult.NativePackage, "Test": name}} {
		json.NewEncoder(&b).Encode(e)
	}
	preserved := append([]byte(nil), b.Bytes()...)
	_, e := validateRegistry(bytes.NewReader(preserved), map[string][]string{checkresult.NativePackage: {"TestP05NativeOneLine"}})
	if e == nil {
		t.Fatal("failed redirected child accepted")
	}
	diagnostic := p05ValidationFailure("native", e)
	if diagnostic.Category != "test-failed" || diagnostic.CaseAvailable || diagnostic.Case != "" || strings.Contains(checkresult.EncodeP05Failure(diagnostic), "synthetic-secret") {
		t.Fatal("unknown failed child promoted/disclosed")
	}
	// The complete bounded synthetic event transcript remains independent of the
	// redacted diagnostic; redaction never rewrites or accepts failed evidence.
	if len(preserved) > 4096 || !bytes.Contains(preserved, []byte("synthetic-secret-failure")) || !bytes.Contains(preserved, []byte(`"Action":"fail"`)) {
		t.Fatal("bounded original synthetic failure evidence lost")
	}
}

func TestP05HeadlessVersionEventClosure(t *testing.T) {
	for _, shell := range []string{"powershell.exe", "pwsh.exe", "sh"} {
		for _, action := range []string{"pass", "skip", "fail", "incomplete"} {
			t.Run(shell+"/"+action, func(t *testing.T) {
				pkg := checkresult.NativePackage
				root := "TestP05NativeOneLine"
				child := root + "/" + shell + "-headless-version-exact-result"
				events := []map[string]string{{"Action": "start", "Package": pkg}, {"Action": "run", "Package": pkg, "Test": root}, {"Action": "run", "Package": pkg, "Test": child}}
				if action != "incomplete" {
					events = append(events, map[string]string{"Action": action, "Package": pkg, "Test": child})
				}
				events = append(events, map[string]string{"Action": "pass", "Package": pkg, "Test": root}, map[string]string{"Action": "pass", "Package": pkg})
				var raw bytes.Buffer
				for _, e := range events {
					json.NewEncoder(&raw).Encode(e)
				}
				cases, e := validateRegistry(&raw, map[string][]string{pkg: {root}})
				if action == "pass" {
					if e != nil || len(cases[pkg]) != 2 {
						t.Fatal("completed headless event rejected")
					}
				} else if e == nil {
					t.Fatal("incomplete headless event accepted")
				}
			})
		}
	}
}
