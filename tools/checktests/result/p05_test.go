package result

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

func p05Events(t *testing.T, mutate func([]map[string]string) []map[string]string) []byte {
	t.Helper()
	events := []map[string]string{}
	r := Registry("P05")
	for _, pkg := range []string{BootstrapPackage, NativePackage} {
		events = append(events, map[string]string{"Action": "start", "Package": pkg})
		for _, name := range r[pkg] {
			events = append(events, map[string]string{"Action": "run", "Package": pkg, "Test": name}, map[string]string{"Action": "pass", "Package": pkg, "Test": name})
		}
		events = append(events, map[string]string{"Action": "pass", "Package": pkg})
	}
	if mutate != nil {
		events = mutate(events)
	}
	var b bytes.Buffer
	for _, v := range events {
		if e := json.NewEncoder(&b).Encode(v); e != nil {
			t.Fatal(e)
		}
	}
	return b.Bytes()
}
func TestP05RegistryAndEventClosure(t *testing.T) {
	registry := Registry("P05")
	if len(registry) != 2 || len(registry[BootstrapPackage]) != 4 || len(registry[NativePackage]) != 1 {
		t.Fatal("P05 roots not exact")
	}
	cases, e := ValidateEvents(bytes.NewReader(p05Events(t, nil)), registry)
	if e != nil {
		t.Fatal(e)
	}
	r := Result{1, "P05", true, cases}
	if e = Validate(r, "P05"); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"empty", "skip", "wrong-package", "duplicate-root", "incomplete", "missing-native", "false-envelope", "stale-phase"} {
		t.Run(name, func(t *testing.T) {
			switch name {
			case "false-envelope":
				r.Passed = false
				if Validate(r, "P05") == nil {
					t.Fatal("false accepted")
				}
				r.Passed = true
				return
			case "stale-phase":
				r.Phase = "P04"
				if Validate(r, "P05") == nil {
					t.Fatal("stale accepted")
				}
				r.Phase = "P05"
				return
			}
			raw := p05Events(t, func(v []map[string]string) []map[string]string {
				switch name {
				case "empty":
					return nil
				case "skip":
					v[2]["Action"] = "skip"
				case "wrong-package":
					v[0]["Package"] = IntegrationPackage
				case "duplicate-root":
					v = append(v[:3], append([]map[string]string{v[1], v[2]}, v[3:]...)...)
				case "incomplete":
					v = v[:len(v)-1]
				case "missing-native":
					v = v[:10]
				}
				return v
			})
			if _, e := ValidateEvents(bytes.NewReader(raw), registry); e == nil {
				t.Fatal("invalid P05 events accepted")
			}
		})
	}
	names := append([]string(nil), cases[NativePackage]...)
	names = append(names, names[0])
	sort.Strings(names)
	r.Cases[NativePackage] = names
	if Validate(r, "P05") == nil {
		t.Fatal("duplicate envelope accepted")
	}
}

func TestP05FailureDiagnosticClosure(t *testing.T) {
	base := P05Failure{SchemaVersion: 1, Phase: "P05", Package: "bootstrap", Category: "test-failed", RootAvailable: true, Root: "TestP05CacheLease", CaseAvailable: true, Case: "TestP05CacheLease/reverify-and-active-cleanup/acquire-cold/error-path"}
	marker := EncodeP05Failure(base)
	if got := DecodeP05Failure([]byte(marker + "\n")); got != base {
		t.Fatal("closed positive rejected")
	}
	native := P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: "TestP05NativeOneLine/pwsh.exe-real-terminal-consent/en-Yes"}
	if DecodeP05Failure([]byte(EncodeP05Failure(native)+"\n")) != native {
		t.Fatal("native identity rejected")
	}
	for _, category := range []string{"test-failed", "test-skipped", "event-invalid", "event-incomplete", "execution-timeout", "execution-cancelled", "execution-start-failed", "execution-failed"} {
		d := P05Unavailable()
		d.Package = "bootstrap"
		d.Category = category
		if DecodeP05Failure([]byte(EncodeP05Failure(d)+"\n")) != d {
			t.Fatal("category rejected", category)
		}
	}
	for _, name := range []string{"true", "phase", "package", "category", "root", "case", "root-mismatch", "case-without-root", "absent-root-value", "absent-case-value"} {
		t.Run(name, func(t *testing.T) {
			d := base
			switch name {
			case "true":
				d.Passed = true
			case "phase":
				d.Phase = "P04"
			case "package":
				d.Package = "integration"
			case "category":
				d.Category = "raw-error"
			case "root":
				d.Root = "TestSecret"
			case "case":
				d.Case += "/secret"
			case "root-mismatch":
				d.Root = "TestP05Consent"
			case "case-without-root":
				d.RootAvailable = false
			case "absent-root-value":
				d.RootAvailable = false
				d.CaseAvailable = false
				d.Case = ""
			case "absent-case-value":
				d.CaseAvailable = false
			}
			raw, _ := json.Marshal(d)
			line := P05FailurePrefix + base64.StdEncoding.EncodeToString(raw)
			if DecodeP05Failure([]byte(line+"\n")) != P05Unavailable() {
				t.Fatal("invalid accepted")
			}
		})
	}
	raw, _ := json.Marshal(base)
	for _, candidate := range []string{"", marker + "\n" + marker, marker[:len(marker)-1], P05FailurePrefix + strings.Repeat("A", 2048), "prefix " + marker, P05FailurePrefix + base64.StdEncoding.EncodeToString([]byte(`{"schema_version":1}`)), P05FailurePrefix + base64.StdEncoding.EncodeToString(append(raw, raw...)), P05FailurePrefix + base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"passed":false`, `"passed":null`, 1))), P05FailurePrefix + base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"root_available":true`, `"root_available":null`, 1))), P05FailurePrefix + base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"case_available":true`, `"case_available":null`, 1))), P05FailurePrefix + base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"passed":false`, `"unknown":false`, 1))), P05FailurePrefix + base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"passed":false`, `"passed":false,"passed":false`, 1)))} {
		if DecodeP05Failure([]byte(candidate+"\n")) != P05Unavailable() {
			t.Fatal("invalid marker accepted")
		}
	}
	if DecodeP05Failure([]byte(marker)) != P05Unavailable() {
		t.Fatal("unterminated marker accepted")
	}
	if DecodeP05Failure(bytes.Repeat([]byte("x"), (1<<20)+1)) != P05Unavailable() {
		t.Fatal("oversized command accepted")
	}
	if Validate(Result{1, "P05", false, map[string][]string{}}, "P05") == nil {
		t.Fatal("failure promoted to gate")
	}
}

func TestP05NoTTYSchemaClosure(t *testing.T) {
	name := "TestP05NativeOneLine/powershell.exe-no-tty-exact-refusal"
	d := P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: name, NoTTY: &P05NoTTY{Exit: "other-nonzero", StdoutEmpty: true, StderrRefusalPresent: true, StderrShape: "arbitrary-extra"}}
	marker := EncodeP05Failure(d)
	decoded := DecodeP05Failure([]byte(marker + "\n"))
	if decoded.NoTTY == nil || *decoded.NoTTY != *d.NoTTY {
		t.Fatal("observation roundtrip")
	}
	for _, stage := range []string{"initializer", "bootstrap", "manifest", "signature"} {
		v := *d.NoTTY
		switch stage {
		case "initializer":
			v.InitializerMarked = true
		case "bootstrap":
			v.BootstrapRequested = true
		case "manifest":
			v.ManifestRequested = true
		case "signature":
			v.SignatureRequested = true
		}
		candidate := d
		candidate.NoTTY = &v
		got := DecodeP05Failure([]byte(EncodeP05Failure(candidate) + "\n"))
		if got.NoTTY == nil || *got.NoTTY != v {
			t.Fatal("stage boolean lost", stage)
		}
	}

	output := "    bootstrap_test.go:70: P05_NO_TTY exit=other-nonzero stdout_empty=true stderr_empty=false stderr_exact=false stderr_refusal_present=true initializer_marked=false bootstrap_requested=false manifest_requested=false signature_requested=false stderr_shape=arbitrary-extra\n"
	if ParseP05NoTTYOutput(NativePackage, name, output) == nil {
		t.Fatal("fixed output refused")
	}
	for _, text := range []string{strings.TrimSuffix(output, "\n"), output + output, "secret " + output, strings.Replace(output, "exit=other-nonzero", "exit=19", 1), strings.Replace(output, "stderr_empty=false", "stderr_empty=null", 1), strings.Repeat("x", 513)} {
		if ParseP05NoTTYOutput(NativePackage, name, text) != nil {
			t.Fatal("unbounded or invalid output accepted")
		}
	}
	if ParseP05NoTTYOutput(BootstrapPackage, name, output) != nil || ParseP05NoTTYOutput(NativePackage, name+"/secret", output) != nil {
		t.Fatal("wrong identity accepted")
	}
	for _, exit := range []string{"expected3", "zero", "other-nonzero", "unavailable"} {
		v := *d.NoTTY
		v.Exit = exit
		candidate := d
		candidate.NoTTY = &v
		if ValidateP05Failure(candidate) != nil {
			t.Fatal("closed exit rejected")
		}
	}
	for _, change := range []string{"package", "case", "category", "enum", "contradiction", "all-passed", "shape-unknown", "shape-empty", "shape-contradiction"} {
		candidate := d
		v := *d.NoTTY
		candidate.NoTTY = &v
		switch change {
		case "package":
			candidate.Package = "bootstrap"
		case "case":
			candidate.Case = "TestP05NativeOneLine/powershell.exe-cached-version-no-redownload"
		case "category":
			candidate.Category = "execution-failed"
		case "shape-unknown":
			v.StderrShape = "secret"
		case "shape-empty":
			v.StderrShape = ""
		case "shape-contradiction":
			v.StderrShape = "exact"
		case "enum":
			v.Exit = "raw-code"
		case "contradiction":
			v.StderrExact = true
			v.StderrEmpty = true
		case "all-passed":
			v.Exit = "expected3"
			v.StderrExact = true
		}
		if ValidateP05Failure(candidate) == nil {
			t.Fatal("invalid observation accepted")
		}
	}
	raw, _ := json.Marshal(d)
	for _, key := range []string{"stdout_empty", "stderr_empty", "stderr_exact", "stderr_refusal_present", "initializer_marked", "bootstrap_requested", "manifest_requested", "signature_requested", "stderr_shape"} {
		var fields map[string]any
		json.Unmarshal(raw, &fields)
		fields["no_tty"].(map[string]any)[key] = nil
		b, _ := json.Marshal(fields)
		if DecodeP05Failure([]byte(P05FailurePrefix+base64.StdEncoding.EncodeToString(b)+"\n")).NoTTY != nil {
			t.Fatal("null observation boolean accepted")
		}
	}
	for _, value := range []string{"null", `{}`, `{"exit":"other-nonzero"}`} {
		var fields map[string]json.RawMessage
		json.Unmarshal(raw, &fields)
		fields["no_tty"] = json.RawMessage(value)
		b, _ := json.Marshal(fields)
		if DecodeP05Failure([]byte(P05FailurePrefix+base64.StdEncoding.EncodeToString(b)+"\n")) != P05Unavailable() {
			t.Fatal("incomplete observation accepted")
		}
	}
}

func TestP05NoTTYStderrShapeDiagnostic(t *testing.T) {
	refusal := "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n"
	object := `<Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T><T>System.Object</T></TN><MS><I64 N="SourceId">1</I64><PR N="Record"><AV>Preparing modules for first use.</AV><AI>0</AI><Nil/><PI>-1</PI><PC>-1</PC><T>Completed</T><SR>-1</SR><SD> </SD></PR></MS></Obj>`
	opening := `<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">`
	valid := "#< CLIXML\r\n" + opening + object + "</Objs>"
	reference := strings.Replace(object, `RefId="0"`, `RefId="1"`, 1)
	begin := strings.Index(reference, "<TN ")
	end := strings.Index(reference, "</TN>") + len("</TN>")
	reference = reference[:begin] + `<TNRef RefId="0"/>` + reference[end:]
	for _, tc := range []struct{ name, raw, want string }{
		{"exact", refusal, "exact"},
		{"valid-before", valid + refusal, "exact-refusal-plus-progress-clixml"},
		{"valid-after", refusal + valid, "exact-refusal-plus-progress-clixml"},
		{"valid-header-between", "#< CLIXML\r\n" + refusal + opening + object + "</Objs>", "exact-refusal-plus-progress-clixml"},
		{"valid-type-reference", refusal + "#< CLIXML\n" + opening + object + reference + "</Objs>", "exact-refusal-plus-progress-clixml"},
		{"duplicate-refusal", refusal + refusal + valid, "altered-or-duplicate-refusal"},
		{"altered-refusal", strings.Replace(refusal, "granted", "GRANTED", 1) + valid, "altered-or-duplicate-refusal"},
		{"arbitrary", refusal + "synthetic extra bytes", "arbitrary-extra"},
		{"over-limit", refusal + strings.Repeat("x", 1<<20), "arbitrary-extra"},
		{"truncated", refusal + strings.TrimSuffix(valid, "</Objs>"), "invalid-clixml"},
		{"duplicate-root", refusal + valid + valid, "invalid-clixml"},
		{"outside-text", refusal + valid + "extra", "invalid-clixml"},
		{"fake-progress-text", refusal + "#< CLIXML\n" + opening + `<S S="progress">arbitrary</S></Objs>`, "invalid-clixml"},
		{"wrong-namespace", refusal + strings.Replace(valid, "powershell/2004/04", "powershell/other", 1), "invalid-clixml"},
		{"wrong-version", refusal + strings.Replace(valid, "1.1.0.1", "1.0", 1), "invalid-clixml"},
		{"empty-root", refusal + "#< CLIXML\n" + opening + "</Objs>", "invalid-clixml"},
		{"duplicate-object", refusal + "#< CLIXML\n" + opening + object + object + "</Objs>", "invalid-clixml"},
		{"invalid-source", refusal + strings.Replace(valid, `<I64 N="SourceId">1`, `<I64 N="SourceId">arbitrary`, 1), "invalid-clixml"},
		{"invalid-record", refusal + strings.Replace(valid, "<PC>-1</PC>", "<PC>arbitrary</PC>", 1), "invalid-clixml"},
		{"missing-record", refusal + strings.Replace(valid, "<Nil/>", "", 1), "invalid-clixml"},
		{"nested-error", refusal + strings.Replace(valid, "<SD> </SD>", `<SD><S S="error">bad</S></SD>`, 1), "invalid-clixml"},
		{"error-stream", refusal + strings.Replace(valid, `S="progress"`, `S="error"`, 1), "exact-refusal-plus-nonprogress-clixml"},
		{"mixed-stream", refusal + "#< CLIXML\n" + opening + object + `<S S="error">bad</S></Objs>`, "exact-refusal-plus-nonprogress-clixml"},
		{"duplicate-attribute", refusal + strings.Replace(valid, `S="progress"`, `S="progress" S="progress"`, 1), "invalid-clixml"},
		{"comment", refusal + strings.Replace(valid, "<MS>", "<MS><!--arbitrary-->", 1), "invalid-clixml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyP05NoTTYStderr([]byte(tc.raw)); got != tc.want {
				t.Fatalf("shape=%s expected=%s", got, tc.want)
			}
		})
	}
}

func TestP05LifecycleSchemaClosure(t *testing.T) {
	name := "TestP05NativeOneLine/powershell.exe-explicit-yes-SSH-stop-reconnect-no-replay"
	d := P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: name, Lifecycle: &P05Lifecycle{Stage: "bundle-ready"}}
	got := DecodeP05Failure([]byte(EncodeP05Failure(d) + "\n"))
	if got.Lifecycle == nil || *got.Lifecycle != *d.Lifecycle {
		t.Fatal("closed lifecycle roundtrip failed")
	}
	output := "    bootstrap_test.go:160: P05_LIFECYCLE stage=bundle-ready\n"
	if ParseP05LifecycleOutput(NativePackage, name, output) == nil {
		t.Fatal("authored stage rejected")
	}
	for _, text := range []string{strings.TrimSuffix(output, "\n"), output + output, "raw " + output, strings.Replace(output, "bundle-ready", "unknown", 1), strings.Replace(output, "bundle-ready", "null", 1), strings.Repeat("x", 161)} {
		if ParseP05LifecycleOutput(NativePackage, name, text) != nil {
			t.Fatal("invalid marker accepted")
		}
	}
	if ParseP05LifecycleOutput(BootstrapPackage, name, output) != nil || ParseP05LifecycleOutput(NativePackage, name+"/unknown", output) != nil {
		t.Fatal("wrong marker identity accepted")
	}
	for _, failure := range []string{"package", "case", "category", "stage", "passed", "root"} {
		changed := d
		v := *d.Lifecycle
		changed.Lifecycle = &v
		switch failure {
		case "package":
			changed.Package = "bootstrap"
		case "case":
			changed.Case = "TestP05NativeOneLine/powershell.exe-no-tty-exact-refusal"
		case "category":
			changed.Category = "test-skipped"
		case "stage":
			v.Stage = "unknown"
		case "passed":
			changed.Passed = true
		case "root":
			changed.CaseAvailable = false
			changed.Case = ""
		}
		if ValidateP05Failure(changed) == nil {
			t.Fatal("invalid lifecycle accepted")
		}
	}
	raw, _ := json.Marshal(d)
	for _, value := range []string{"null", `{}`, `{"stage":null}`, `{"stage":"unknown"}`, `{"stage":"bundle-ready","extra":false}`, `{"stage":"bundle-ready","stage":"ssh-exact"}`} {
		var fields map[string]json.RawMessage
		json.Unmarshal(raw, &fields)
		fields["lifecycle"] = json.RawMessage(value)
		b, _ := json.Marshal(fields)
		if DecodeP05Failure([]byte(P05FailurePrefix+base64.StdEncoding.EncodeToString(b)+"\n")) != P05Unavailable() {
			t.Fatal("null/unknown/duplicate lifecycle schema accepted")
		}
	}
}

func TestP05TerminalSchemaClosure(t *testing.T) {
	name := "TestP05NativeOneLine/powershell.exe-real-terminal-consent/zh-CN-empty"
	v := P05Terminal{Stage: "locale", PromptSeen: true, InputSent: true, ResultAvailable: true, HasExit: true, Exit: "expected3", RefusalPresent: true}
	d := P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: name, Terminal: &v}
	decoded := DecodeP05Failure([]byte(EncodeP05Failure(d) + "\n"))
	if decoded.Terminal == nil || *decoded.Terminal != v {
		t.Fatal("terminal roundtrip")
	}
	output := "    bootstrap_test.go:350: P05_TERMINAL stage=locale prompt_seen=true input_sent=true result_available=true has_exit=true exit=expected3 refusal_present=true zh_prompt_present=false timeout=false\n"
	for _, shell := range []string{"sh", "powershell.exe", "pwsh.exe"} {
		for _, sub := range []string{"en-default-No", "zh-CN-empty", "en-EOF", "zh-CN-cancel", "en-Yes", "zh-CN-Yes"} {
			if ParseP05TerminalOutput(NativePackage, "TestP05NativeOneLine/"+shell+"-real-terminal-consent/"+sub, output) == nil {
				t.Fatal("authored terminal catalogue refused")
			}
		}
	}
	for _, key := range []string{"stage", "prompt_seen", "input_sent", "result_available", "has_exit", "exit", "refusal_present", "zh_prompt_present", "timeout"} {
		raw, _ := json.Marshal(d)
		var fields map[string]any
		json.Unmarshal(raw, &fields)
		fields["terminal"].(map[string]any)[key] = nil
		b, _ := json.Marshal(fields)
		if DecodeP05Failure([]byte(P05FailurePrefix+base64.StdEncoding.EncodeToString(b)+"\n")) != P05Unavailable() {
			t.Fatal("null terminal value accepted")
		}
	}
	for _, failure := range []string{"stage", "exit", "available", "input", "category", "case", "passed"} {
		changed := d
		value := v
		changed.Terminal = &value
		switch failure {
		case "stage":
			value.Stage = "secret"
		case "exit":
			value.Exit = "secret"
		case "available":
			value.ResultAvailable = false
		case "input":
			value.PromptSeen = false
		case "category":
			changed.Category = "test-skipped"
		case "case":
			changed.Case = "TestP05NativeOneLine/powershell.exe-no-tty-exact-refusal"
		case "passed":
			changed.Passed = true
		}
		if ValidateP05Failure(changed) == nil {
			t.Fatal("invalid terminal observation accepted")
		}
	}
}

func TestP05ConsoleDiagnosticClosure(t *testing.T) {
	const base = "TestP05NativeOneLine/local-console-contract"
	for _, child := range []string{"", "/empty", "/unsupported-Unicode", "/input-bound", "/non-key-pending-context-cancel", "/nonTTY-denied"} {
		if !P05FailureCase("native", base+child) {
			t.Fatal("owned console case unavailable")
		}
	}
	for _, name := range []string{base + "/SYNTHETIC_SECRET", "TestP05NativeConsent", base + "/unsupported-Unicode/extra"} {
		if P05FailureCase("native", name) {
			t.Fatal("unowned console diagnostic accepted")
		}
	}
	if P05FailureCase("bootstrap", base+"/empty") {
		t.Fatal("console case attributed to wrong package")
	}
}

func TestP05ConcurrentSchemaClosure(t *testing.T) {
	name := "TestP05NativeOneLine/pwsh.exe-concurrent-cold-download-once"
	v := P05Concurrent{Stage: "join", Completed: "one", FirstExit: "nonzero", FirstCode: "other", FirstStdout: "empty", FirstStderr: "nonempty", SecondExit: "unavailable", SecondCode: "unavailable", SecondStdout: "unavailable", SecondStderr: "unavailable", DownloadDelta: "one", Cleanup: true}
	d := P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: name, Concurrent: &v}
	decoded := DecodeP05Failure([]byte(EncodeP05Failure(d) + "\n"))
	if decoded.Concurrent == nil || *decoded.Concurrent != v {
		t.Fatal("concurrent roundtrip")
	}
	output := "    bootstrap_test.go:420: P05_CONCURRENT stage=join completed=one first_exit=nonzero first_code=other first_stdout=empty first_stderr=nonempty second_exit=unavailable second_code=unavailable second_stdout=unavailable second_stderr=unavailable timeout=false download_delta=one cleanup=true\n"

	for _, shell := range []string{"sh", "powershell.exe", "pwsh.exe"} {
		if ParseP05ConcurrentOutput(NativePackage, "TestP05NativeOneLine/"+shell+"-concurrent-cold-download-once", output) == nil {
			t.Fatal("authored concurrent case rejected")
		}
	}
	for _, key := range []string{"stage", "completed", "first_exit", "first_code", "first_stdout", "first_stderr", "second_exit", "second_code", "second_stdout", "second_stderr", "timeout", "download_delta", "cleanup"} {
		raw, _ := json.Marshal(d)
		var fields map[string]any
		json.Unmarshal(raw, &fields)
		fields["concurrent"].(map[string]any)[key] = nil
		b, _ := json.Marshal(fields)
		if DecodeP05Failure([]byte(P05FailurePrefix+base64.StdEncoding.EncodeToString(b)+"\n")) != P05Unavailable() {
			t.Fatal("null concurrent field accepted")
		}
	}
	for _, bad := range []string{strings.Replace(output, "completed=one", "completed=two", 1), strings.Replace(output, "first_exit=nonzero", "first_exit=SECRET", 1), strings.Replace(output, "cleanup=true", "cleanup=null", 1), strings.TrimSuffix(output, "\n"), output + output, strings.Repeat("x", 641)} {
		if ParseP05ConcurrentOutput(NativePackage, name, bad) != nil {
			t.Fatal("malformed concurrent observation accepted")
		}
	}
	for _, variant := range []string{"package", "category", "case", "code", "stream", "count", "count-stage", "timeout-stage"} {
		changed := d
		vv := v
		changed.Concurrent = &vv
		switch variant {
		case "package":
			changed.Package = "bootstrap"
		case "category":
			changed.Category = "test-skipped"
		case "case":
			changed.Case = "TestP05NativeOneLine/pwsh.exe-no-tty-exact-refusal"
		case "code":
			vv.FirstCode = "expected0"
		case "stream":
			vv.SecondStdout = "nonempty"
		case "count":
			vv.Completed = "zero"
		case "count-stage":
			vv.Stage = "count"
		case "timeout-stage":
			vv.Stage = "launch"
			vv.Timeout = true
		}
		if ValidateP05Failure(changed) == nil {
			t.Fatal("unbound concurrent observation accepted")
		}
	}
}

func TestP05ConcurrentDecoderOptionalFieldClosure(t *testing.T) {
	name := "TestP05NativeOneLine/pwsh.exe-concurrent-cold-download-once"
	output := "    bootstrap_test.go:420: P05_CONCURRENT stage=join completed=one first_exit=nonzero first_code=other first_stdout=empty first_stderr=nonempty second_exit=unavailable second_code=unavailable second_stdout=unavailable second_stderr=unavailable timeout=false download_delta=one cleanup=true\n"
	for _, input := range []struct{ pkg, name, output string }{{BootstrapPackage, name, output}, {NativePackage, "TestP05NativeOneLine/pwsh.exe-no-tty-exact-refusal", output}, {NativePackage, name, output + output}, {NativePackage, name, strings.Replace(output, "stage=join", "stage=UNKNOWN", 1)}, {NativePackage, name, strings.TrimSuffix(output, "\n")}, {NativePackage, name, strings.Repeat("x", 641)}} {
		if ParseP05ConcurrentOutput(input.pkg, input.name, input.output) != nil {
			t.Fatal("unbound or malformed concurrent parser input accepted")
		}
	}
	v := P05Concurrent{Stage: "count", Completed: "two", FirstExit: "zero", FirstCode: "expected0", FirstStdout: "nonempty", FirstStderr: "empty", SecondExit: "zero", SecondCode: "expected0", SecondStdout: "nonempty", SecondStderr: "empty", DownloadDelta: "other", Cleanup: true}
	if validateP05Concurrent(v) != nil {
		t.Fatal("actual count failure unavailable")
	}
	for _, variant := range []string{"nonzero", "timeout", "one"} {
		changed := v
		switch variant {
		case "nonzero":
			changed.FirstExit = "nonzero"
			changed.FirstCode = "other"
		case "timeout":
			changed.Timeout = true
		case "one":
			changed.Completed = "one"
		}
		if validateP05Concurrent(changed) == nil {
			t.Fatal("impossible count stage accepted")
		}
	}
	d := P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: name, Concurrent: &v}
	raw, _ := json.Marshal(d)
	duplicate := strings.Replace(string(raw), `"stage":"count"`, `"stage":"count","stage":"join"`, 1)
	marker := P05FailurePrefix + base64.StdEncoding.EncodeToString([]byte(duplicate)) + "\n"
	if DecodeP05Failure([]byte(marker)) != P05Unavailable() {
		t.Fatal("duplicate concurrent JSON accepted")
	}
}

func TestP05RedirectedNestedEventsRemainStrict(t *testing.T) {
	const root = "TestP05NativeOneLine"
	const group = root + "/local-console-contract/redirected-local-input"
	const child = group + "/en-Yes"
	for _, action := range []string{"pass", "fail", "skip", "incomplete", "duplicate"} {
		t.Run(action, func(t *testing.T) {
			var b bytes.Buffer
			events := []map[string]string{{"Action": "start", "Package": NativePackage}, {"Action": "run", "Package": NativePackage, "Test": root}, {"Action": "run", "Package": NativePackage, "Test": root + "/local-console-contract"}, {"Action": "run", "Package": NativePackage, "Test": group}, {"Action": "run", "Package": NativePackage, "Test": child}}
			if action == "duplicate" {
				events = append(events, events[len(events)-1])
			}
			if action != "incomplete" {
				last := action
				if action == "duplicate" {
					last = "pass"
				}
				events = append(events, map[string]string{"Action": last, "Package": NativePackage, "Test": child}, map[string]string{"Action": "pass", "Package": NativePackage, "Test": group}, map[string]string{"Action": "pass", "Package": NativePackage, "Test": root + "/local-console-contract"}, map[string]string{"Action": "pass", "Package": NativePackage, "Test": root}, map[string]string{"Action": "pass", "Package": NativePackage})
			}
			for _, e := range events {
				json.NewEncoder(&b).Encode(e)
			}
			cases, e := ValidateEvents(&b, map[string][]string{NativePackage: {root}})
			if (e == nil) != (action == "pass") {
				t.Fatal("redirected event completion boundary")
			}
			if e == nil {
				seen := false
				for _, c := range cases[NativePackage] {
					if c == child {
						seen = true
					}
				}
				if !seen {
					t.Fatal("completed real child omitted")
				}
			}
		})
	}
}

func TestP05HeadlessVersionEventClosure(t *testing.T) {
	for _, shell := range []string{"powershell.exe", "pwsh.exe", "sh"} {
		for _, action := range []string{"pass", "skip", "fail", "incomplete"} {
			t.Run(shell+"/"+action, func(t *testing.T) {
				pkg := NativePackage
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
				cases, e := ValidateEvents(&raw, map[string][]string{pkg: {root}})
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
