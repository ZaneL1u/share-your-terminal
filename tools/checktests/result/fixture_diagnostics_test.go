package result

import (
	"encoding/json"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"strconv"
	"strings"
	"testing"
)

func TestFixtureDiagnosticsClosed(t *testing.T) {
	good := "P03_FIXTURE source=activity-events stage=saturation result_available=false code=-1 class=none elapsed_ms=5000 authenticated=1 started_available=true started=true bytes_available=true bytes=2048 has_exit=false"
	for _, input := range []string{good + " synthetic-secret", strings.Replace(good, "saturation", "synthetic-secret", 1), strings.Replace(good, "class=none", "class=synthetic-secret", 1), strings.Replace(good, "elapsed_ms=5000", "elapsed_ms=999999", 1), strings.Replace(good, "bytes=2048", "bytes=9999999999", 1), "synthetic-secret"} {
		if len(FixtureDiagnostics(input)) != 0 {
			t.Fatal("untrusted diagnostic forwarded")
		}
	}
	if got := FixtureDiagnostics("synthetic-secret\n fixture_test.go:12: " + good + "\n" + good); len(got) != 1 || got[0] != good {
		t.Fatal("fixed scalar record lost or duplicated")
	}
}
func TestFixtureDiagnosticsForwardedThroughValidator(t *testing.T) {
	marker := "P02_FIXTURE source=managed-wrapper stage=authenticate result_available=true code=1 class=none elapsed_ms=5000 authenticated=0 started_available=false started=false bytes_available=false bytes=0 has_exit=true"
	raw := `{"Action":"start","Package":"` + IntegrationPackage + `"}` + "\n" + `{"Action":"run","Package":"` + IntegrationPackage + `","Test":"TestP02OpenSSHBoundary"}` + "\n" + `{"Action":"run","Package":"` + IntegrationPackage + `","Test":"TestP02OpenSSHBoundary/managed-subprocess-cancel"}` + "\n" + `{"Action":"output","Package":"` + IntegrationPackage + `","Test":"TestP02OpenSSHBoundary/managed-subprocess-cancel","Output":"` + marker + `\n"}` + "\n" + `{"Action":"fail","Package":"` + IntegrationPackage + `","Test":"TestP02OpenSSHBoundary/managed-subprocess-cancel"}` + "\n"
	_, err := ValidateEvents(strings.NewReader(raw), map[string][]string{IntegrationPackage: {"TestP02OpenSSHBoundary"}})
	if err == nil || !strings.Contains(err.Error(), marker) {
		t.Fatal("child result unavailable to native consumer")
	}
	_, err = ValidateEvents(strings.NewReader(strings.Replace(raw, marker, marker+" synthetic-secret", 1)), map[string][]string{IntegrationPackage: {"TestP02OpenSSHBoundary"}})
	if err == nil || strings.Contains(err.Error(), "synthetic-secret") || strings.Contains(err.Error(), "P02_FIXTURE") {
		t.Fatal("unknown fields or secret forwarded")
	}
}

func TestDownloadDiagnosticsClosed(t *testing.T) {
	good := "P04_DOWNLOAD stage=root-open code_source=ntstatus code_available=true code=3221225506 result_available=true bytes=0 completed=false cleanup_refused=false created=false before_publish=false second_stat=false child_available=false child_code=-1 public_failed=false"
	if got := DownloadDiagnostics("fixture_test.go:12: " + good); len(got) != 1 || got[0] != good {
		t.Fatal("fixed native observation lost")
	}
	for _, bad := range []string{good + " secret=synthetic-secret", strings.Replace(good, "root-open", "synthetic-secret", 1), strings.Replace(good, "3221225506", "4294967296", 1), strings.Replace(good, "ntstatus", "unknown", 1), strings.Replace(good, "code_available=true", "code_available=false", 1), strings.Replace(good, "child_code=-1", "child_code=1", 1), "synthetic-secret"} {
		if len(DownloadDiagnostics(bad)) != 0 {
			t.Fatal("unsafe diagnostic forwarded")
		}
	}
}

func TestRootDiagnosticsClosed(t *testing.T) {
	for _, good := range []string{"P04_ROOT components=6 reparse=0 unknown=0", "P04_ROOT components=1 reparse=0 unknown=0"} {
		if len(DownloadDiagnostics(good)) != 1 {
			t.Fatal("fixed root attributes lost")
		}
	}
	for _, bad := range []string{"P04_ROOT components=6 reparse=0 unknown=0 secret=synthetic-secret", "P04_ROOT components=51 reparse=0 unknown=0", "P04_ROOT components=0 reparse=0 unknown=0"} {
		if len(DownloadDiagnostics(bad)) != 0 {
			t.Fatal("invalid root fields forwarded")
		}
	}
}

func TestDownloadCleanupDiagnosticsClosed(t *testing.T) {
	const good = "P04_CLEANUP source_closed=true replacement_kept=true original_removed=true entries=1"
	if got := DownloadDiagnostics(good); len(got) != 1 || got[0] != good {
		t.Fatal("cleanup boundary unavailable")
	}
	for _, bad := range []string{good + " secret=synthetic-secret", strings.Replace(good, "source_closed=true", "source_closed=unknown", 1), strings.Replace(good, "entries=1", "entries=4", 1), strings.Replace(good, "replacement_kept=true", "synthetic-secret=true", 1)} {
		if len(DownloadDiagnostics(bad)) != 0 {
			t.Fatal("unknown or secret cleanup evidence accepted")
		}
	}
}

func TestCompiledObservationStrict(t *testing.T) {
	encode := func(v CompiledObservation) string {
		raw, _ := json.Marshal(v)
		return CompiledObservationPrefix + string(raw) + "\n"
	}
	initial := CompiledObservation{Version: 1, Role: 1}
	active := initial
	active.Phase = 1
	active.Target.Current = session.TargetTransportDiagnostics{Generation: 1, Available: true, Active: true}
	retired := initial
	retired.Phase = 2
	retired.Target.Current.Generation = 1
	retired.Target.Last = session.TargetTransportDiagnostics{Generation: 1, Available: true, Transport: protocol.LocalDiagnostics{Closed: true, FirstOrigin: protocol.OriginReader, SelectedCause: protocol.CauseTransport}}
	set := []string{encode(initial), encode(active), encode(retired)}
	for _, good := range set {
		if _, e := ParseCompiledObservation(good); e != nil {
			t.Fatal(e)
		}
	}
	if e := CompiledObservationSet(set); e != nil {
		t.Fatal(e)
	}
	if e := CheckCompiledPublicMarkers("P04_COMPILED " + strings.Join(set, "P04_COMPILED ")); e != nil {
		t.Fatal(e)
	}
	good := set[1]
	// The removed controller child (role 2, phase 3) is no longer a role, and
	// its retired download record is an unknown field.
	child := encode(CompiledObservation{Version: 1, Role: 2, Phase: 3})
	for _, retired := range []string{child, strings.Replace(good, `"Target":`, `"Download":{"Stage":1},"Target":`, 1)} {
		if _, e := ParseCompiledObservation(retired); e == nil {
			t.Fatal("retired controller record accepted")
		}
	}
	for _, bad := range []string{"", strings.Replace(good, `"Version":1`, `"Version":2`, 1), strings.Replace(good, `"Version":1`, `"Version":1,"Version":1`, 1), strings.Replace(good, `"Version":1,`, "", 1), strings.Replace(good, `"Role":1`, `"Role":2`, 1), strings.Replace(good, `"Role":1`, `"Role":3`, 1), strings.Replace(good, `"Phase":1`, `"Phase":3`, 1), strings.Replace(good, `"Generation":1`, `"Secret":"synthetic-secret","Generation":1`, 1), strings.Replace(good, `"Target":{`, `"Targets":{`, 1), good + strings.Repeat(" ", CompiledObservationMaxSize)} {
		if _, e := ParseCompiledObservation(bad); e == nil {
			t.Fatalf("bad observation accepted: %q", bad)
		}
	}
	for name, bad := range map[string][]string{"partial": set[:2], "single": {good}, "duplicate": {set[0], set[1], set[1], set[2]}, "order": {set[1], set[0], set[2]}, "child": {set[0], set[1], child, set[2]}, "inactive": {set[0], set[0], set[2]}} {
		if CompiledObservationSet(bad) == nil {
			t.Fatal("invalid set accepted: ", name)
		}
	}
}

func bindingEvents(markerCase string, marker string) string {
	return bindingEventsSelected(markerCase, marker, "TestP03ProcessCleanup/target-stop/pty")
}
func bindingEventsSelected(markerCase, marker, failed string) string {
	var b strings.Builder
	emit := func(action, test, output string) {
		raw, _ := json.Marshal(struct{ Action, Package, Test, Output string }{action, IntegrationPackage, test, output})
		b.Write(raw)
		b.WriteByte('\n')
	}
	root := "TestP03ProcessCleanup"
	early := root + "/channel-close/pty"
	if markerCase != failed {
		early = markerCase
	}
	emit("start", "", "")
	emit("run", root, "")
	emit("run", early, "")
	if markerCase == early {
		emit("output", early, marker+"\n")
	}
	emit("pass", early, "")
	emit("run", failed, "")
	if markerCase == failed {
		emit("output", failed, marker+"\n")
	}
	emit("fail", failed, "")
	emit("fail", root, "")
	emit("fail", "", "")
	return b.String()
}
func TestP03FixtureFailureCaseBinding(t *testing.T) {
	for _, failed := range []string{"TestP03ProcessCleanup/target-stop/pty", "TestP03ProcessCleanup/connection-drop/pty"} {
		for _, early := range []string{"TestP03ProcessCleanup/channel-close/pty", "TestP03ProcessCleanup/target-stop/pty"} {
			if early == failed {
				continue
			}
			t.Run(failed+"/after/"+early, func(t *testing.T) {
				marker := "P03_FIXTURE source=activity-events stage=complete result_available=true code=1 class=none elapsed_ms=10 authenticated=0 started_available=true started=true bytes_available=true bytes=2097162 has_exit=true"
				if strings.Contains(early, "target-stop") {
					marker += "\n" + stopBody + "\n" + stopTeardown
				}
				raw := bindingEventsSelected(early, marker, failed)
				_, err := ValidateEvents(strings.NewReader(raw), map[string][]string{IntegrationPackage: {"TestP03ProcessCleanup"}})
				if err == nil {
					t.Fatal("failed case accepted")
				}
				for _, record := range []string{"FIXTURE_BOUND", "P03_FIXTURE ", "P03_STOP ", "P03_TEARDOWN "} {
					if strings.Contains(err.Error(), record) {
						t.Fatal("earlier passing case decorated later failure")
					}
				}
			})
		}
	}
}

const stopBody = "P03_STOP stage=stop-join observed_available=true observed=false timers_available=false timers=0 elapsed_ms=5000"
const stopTeardown = "P03_TEARDOWN stage=complete service_result_available=true service_ok=true http_joined=true cleanup_failed_available=false cleanup_failed=false"
const stopMarker = "P03_FIXTURE source=activity-events stage=stop-join result_available=false code=-1 class=none elapsed_ms=5000 authenticated=0 started_available=true started=true bytes_available=true bytes=2097152 has_exit=false"

func TestP03FixtureDiagnosticBoundaries(t *testing.T) {
	for _, selected := range []string{"TestP03ProcessCleanup/target-stop/pty", "TestP03ProcessCleanup/connection-drop/pty"} {
		t.Run(selected, func(t *testing.T) { testP03FixtureDiagnosticBoundaries(t, selected) })
	}
}
func testP03FixtureDiagnosticBoundaries(t *testing.T, selected string) {
	stopMarker, stopBody := stopMarker, stopBody
	if selected == "TestP03ProcessCleanup/connection-drop/pty" {
		stopMarker = strings.Replace(stopMarker, "stage=stop-join", "stage=exit", 1)
		stopBody = strings.Replace(stopBody, "stage=stop-join", "stage=exit", 1)
	}
	good := stopMarker + "\n" + stopBody + "\n" + stopTeardown
	if !CompleteCaseFixtureDiagnostics(IntegrationPackage, selected, CaseFixtureDiagnostics(IntegrationPackage, selected, good)) {
		t.Fatal("valid complete current failed-case observations rejected")
	}
	_, err := ValidateEvents(strings.NewReader(bindingEventsSelected(selected, good, selected)), map[string][]string{IntegrationPackage: {"TestP03ProcessCleanup"}})
	var failure *FixtureFailure
	if !errors.As(err, &failure) || failure.Package != IntegrationPackage || failure.Case != selected || len(failure.Markers) != 3 {
		t.Fatal("current failed case binding lost")
	}
	encoded, _ := json.Marshal(failure)
	if !strings.Contains(string(encoded), selected) || len(BoundFixtureDiagnostics(err.Error(), []string{selected})) != 3 {
		t.Fatal("machine/text binding lost")
	}
	for name, bad := range map[string]string{
		"wrong-source":        strings.Replace(good, "activity-events", "managed-wrapper", 1),
		"duplicate":           good + "\n" + stopBody,
		"missing-body":        stopMarker + "\n" + stopTeardown,
		"missing-teardown":    stopMarker + "\n" + stopBody,
		"enum":                strings.Replace(good, "stage=", "stage=synthetic-secret-", 1),
		"numeric":             strings.Replace(good, "elapsed_ms=5000", "elapsed_ms=600001", 1),
		"availability":        strings.Replace(good, "result_available=false code=-1", "result_available=false code=1", 1),
		"bool":                strings.Replace(good, "observed=false", "observed=unknown", 1),
		"timers-unavailable":  strings.Replace(good, "timers=0", "timers=1", 1),
		"cleanup-unavailable": strings.Replace(good, "cleanup_failed_available=false cleanup_failed=false", "cleanup_failed_available=false cleanup_failed=true", 1),
		"overflow":            strings.Replace(good, "bytes=2097152", "bytes=4294967296", 1),
		"oversized":           good + strings.Repeat("x", 4096),
		"secret":              good + " secret=synthetic-secret",
	} {
		t.Run(name, func(t *testing.T) {
			_, e := ValidateEvents(strings.NewReader(bindingEventsSelected(selected, bad, selected)), map[string][]string{IntegrationPackage: {"TestP03ProcessCleanup"}})
			var f *FixtureFailure
			if e == nil || errors.As(e, &f) {
				t.Fatal("invalid bound diagnostics accepted")
			}
		})
	}
	for _, pkg := range []string{"wrong/package", ""} {
		if len(CaseFixtureDiagnostics(pkg, selected, good)) != 0 {
			t.Fatal("wrong package accepted")
		}
	}
	if len(CaseFixtureDiagnostics(IntegrationPackage, "TestP03ProcessCleanup/channel-close/pty", good)) != 0 {
		t.Fatal("wrong case accepted")
	}
	t.Run("same-name-other-package-does-not-poison", func(t *testing.T) {
		other := "github.com/ZaneL1u/share-your-terminal/tests/contract"
		root := "TestP03ProcessCleanup"
		var prefix strings.Builder
		for _, e := range []struct{ Action, Package, Test, Output string }{{"start", other, "", ""}, {"run", other, root, ""}, {"run", other, selected, ""}, {"output", other, selected, good}, {"pass", other, selected, ""}, {"pass", other, root, ""}, {"pass", other, "", ""}} {
			b, _ := json.Marshal(e)
			prefix.Write(b)
			prefix.WriteByte('\n')
		}
		_, e := ValidateEvents(strings.NewReader(prefix.String()+bindingEventsSelected(selected, good, selected)), map[string][]string{other: {root}, IntegrationPackage: {root}})
		var f *FixtureFailure
		if !errors.As(e, &f) || f.Package != IntegrationPackage || f.Case != selected || len(f.Markers) != 3 {
			t.Fatal("wrong-package output poisoned valid integration observations")
		}
	})
	if len(BoundFixtureDiagnostics(strings.Repeat("x", 65537), []string{selected})) != 0 {
		t.Fatal("oversized bound input accepted")
	}

	// Late output is rejected by event ancestry/state before collection.
	raw := bindingEventsSelected(selected, good, selected)
	raw = strings.Replace(raw, `"Action":"run","Package":"`+IntegrationPackage+`","Test":"`+selected+`","Output":""`, `"Action":"pass","Package":"`+IntegrationPackage+`","Test":"`+selected+`","Output":""`, 1)
	_, e := ValidateEvents(strings.NewReader(raw), map[string][]string{IntegrationPackage: {"TestP03ProcessCleanup"}})
	if e == nil || strings.Contains(e.Error(), "FIXTURE_BOUND") {
		t.Fatal("out-of-stage marker attached")
	}
	if len(BoundFixtureDiagnostics("--- FAIL: "+selected+"\n"+good, []string{selected})) != 0 {
		t.Fatal("unbound text restored defect")
	}
	if len(BoundFixtureDiagnostics(err.Error(), []string{"TestP03ProcessCleanup/channel-close/pty"})) != 0 {
		t.Fatal("bound marker borrowed by another failure")
	}
}

const nativeDiagnosticPackage = "github.com/ZaneL1u/share-your-terminal/tests/native"
const nativeDiagnosticDownload = "P04_DOWNLOAD stage=cancel code_source=unknown code_available=false code=0 result_available=true bytes=110000 completed=false cleanup_refused=false created=true before_publish=false second_stat=false child_available=false child_code=-1 public_failed=false"

func nativeDiagnosticEvents(pkg, test string, outputs ...string) string {
	var b strings.Builder
	emit := func(action, name, output string) {
		v, _ := json.Marshal(event{Action: action, Package: pkg, Test: name, Output: output})
		b.Write(v)
		b.WriteByte('\n')
	}
	emit("start", "", "")
	root, _, _ := strings.Cut(test, "/")
	emit("run", root, "")
	if test != root {
		emit("run", test, "")
	}
	for _, output := range outputs {
		emit("output", test, output)
	}
	emit("fail", test, "")
	return b.String()
}
func nativeDiagnosticValidate(raw, pkg, test string) error {
	root, _, _ := strings.Cut(test, "/")
	_, err := ValidateEvents(strings.NewReader(raw), map[string][]string{pkg: {root}})
	return err
}

func TestNativeFailureClosedCasesAndOptionalMarkers(t *testing.T) {
	for _, test := range []string{"TestP04NativeActivityClosure", "TestP04NativeActivityClosure/actual-exec-exact-streams-duration-terminal", nativeActivityCase} {
		t.Run(test, func(t *testing.T) {
			err := nativeDiagnosticValidate(nativeDiagnosticEvents(nativeDiagnosticPackage, test, "arbitrary assertion synthetic-secret"), nativeDiagnosticPackage, test)
			var failure *NativeFailure
			if !errors.As(err, &failure) || errors.Unwrap(failure) == nil || failure.Error() != failure.Unwrap().Error() {
				t.Fatal("validated failure or original unwrap lost")
			}
			evidence := failure.Evidence()
			if !strings.Contains(evidence, "identity_available=true package="+nativeDiagnosticPackage+" case="+test) || strings.Contains(evidence, "synthetic-secret") || strings.Contains(evidence, "P04_") {
				t.Fatal("closed identity lost, secret retained or observation fabricated")
			}
		})
	}
	// The retired native downloader's cases (deleted with `syt connect`) are
	// no longer closed: their failures carry no native identity or markers.
	for _, test := range []string{"TestP04NativeDownloadConfinement", "TestP04NativeDownloadConfinement/actual-leaf-replacement", "TestP04NativeTransferCleanup", "TestP04NativeTransferCleanup/cancel-original-temp-cleanup"} {
		err := nativeDiagnosticValidate(nativeDiagnosticEvents(nativeDiagnosticPackage, test, "    download_test.go:204: "+nativeDiagnosticDownload+"\n"), nativeDiagnosticPackage, test)
		var failure *NativeFailure
		if err == nil || errors.As(err, &failure) {
			t.Fatal("retired native download case got closed metadata", test)
		}
	}
}

func TestNativeFailureMarkerRejections(t *testing.T) {
	// No closed case other than the activity PTY case emits markers: retired
	// download and cleanup markers, valid or malformed, are never retained.
	cleanup := "P04_CLEANUP source_closed=true replacement_kept=true original_removed=false entries=2"
	for _, test := range []string{"TestP04NativeActivityClosure", "TestP04NativeActivityClosure/actual-exec-exact-streams-duration-terminal", nativeActivityCase} {
		for name, outputs := range map[string][]string{
			"download":        {nativeDiagnosticDownload},
			"download-source": {"    download_test.go:204: " + nativeDiagnosticDownload},
			"cleanup":         {cleanup},
			"suffix-secret":   {nativeDiagnosticDownload + " secret=synthetic-secret"},
			"prefix-secret":   {"synthetic-secret " + nativeDiagnosticDownload},
			"missing-marker":  {"P04_DOWNLOAD"},
			"oversized":       {nativeDiagnosticDownload + strings.Repeat(" ", 4096)},
		} {
			t.Run(test+"/"+name, func(t *testing.T) {
				err := nativeDiagnosticValidate(nativeDiagnosticEvents(nativeDiagnosticPackage, test, outputs...), nativeDiagnosticPackage, test)
				var failure *NativeFailure
				if !errors.As(err, &failure) || !strings.Contains(failure.Evidence(), "identity_available=true") || strings.Contains(failure.Evidence(), "P04_") || strings.Contains(failure.Evidence(), "synthetic-secret") {
					t.Fatal("invalid scalar metadata retained or validated identity lost")
				}
			})
		}
	}
}

func TestNativeFailureBindingStateAndFirstFail(t *testing.T) {
	test := nativeActivityCase
	root := "TestP04NativeActivityClosure"
	outputs := activityDiagnosticPrefix(1, true)
	valid := nativeDiagnosticEvents(nativeDiagnosticPackage, test, outputs...)
	for _, pair := range [][2]string{{IntegrationPackage, test}, {nativeDiagnosticPackage, root + "/unknown"}, {nativeDiagnosticPackage, "TestP04Unknown"}, {nativeDiagnosticPackage, test + "/secret"}} {
		err := nativeDiagnosticValidate(nativeDiagnosticEvents(pair[0], pair[1], outputs...), pair[0], pair[1])
		var failure *NativeFailure
		if err == nil || errors.As(err, &failure) {
			t.Fatal("unknown package or case got closed metadata")
		}
	}
	for name, raw := range map[string]string{
		"no-start":          strings.Replace(valid, `{"Action":"start","Package":"`+nativeDiagnosticPackage+`","Test":"","Output":""}`+"\n", "", 1),
		"no-run":            strings.Replace(valid, `{"Action":"run","Package":"`+nativeDiagnosticPackage+`","Test":"`+test+`","Output":""}`+"\n", "", 1),
		"output-before-run": strings.Replace(valid, `"Action":"run","Package":"`+nativeDiagnosticPackage+`","Test":"`+test+`"`, `"Action":"output","Package":"`+nativeDiagnosticPackage+`","Test":"`+test+`"`, 1),
		"finished-parent":   strings.Replace(valid, `"Action":"run","Package":"`+nativeDiagnosticPackage+`","Test":"`+test+`"`, `"Action":"pass","Package":"`+nativeDiagnosticPackage+`","Test":"`+root+`"`, 1),
		"duplicate-run":     strings.Replace(valid, `"Action":"output"`, `"Action":"run"`, 1),
		"malformed-prefix":  "synthetic-secret\n" + valid,
	} {
		t.Run(name, func(t *testing.T) {
			err := nativeDiagnosticValidate(raw, nativeDiagnosticPackage, test)
			var failure *NativeFailure
			if err == nil || errors.As(err, &failure) {
				t.Fatal("invalid prefix produced native metadata")
			}
		})
	}
	firstErr := nativeDiagnosticValidate(valid, nativeDiagnosticPackage, test)
	// A malformed secret suffix is deliberately unread by FIRSTFAIL.
	suffixErr := nativeDiagnosticValidate(valid+"malformed synthetic-secret\n", nativeDiagnosticPackage, test)
	var first, suffix *NativeFailure
	if !errors.As(firstErr, &first) || !errors.As(suffixErr, &suffix) || first.Evidence() != suffix.Evidence() || firstErr.Error() != suffixErr.Error() {
		t.Fatal("first-fail inspected or claimed trailing events")
	}
	passed := strings.ReplaceAll(nativeDiagnosticEvents(nativeDiagnosticPackage, root), `"Action":"fail"`, `"Action":"pass"`)
	packagePass, _ := json.Marshal(event{Action: "pass", Package: nativeDiagnosticPackage})
	cases, err := ValidateEvents(strings.NewReader(passed+string(packagePass)+"\n"), map[string][]string{nativeDiagnosticPackage: {root}})
	if err != nil || len(cases[nativeDiagnosticPackage]) != 1 || cases[nativeDiagnosticPackage][0] != root {
		t.Fatal("original success path changed")
	}
}

func TestNativeFailureSameInputRetention(t *testing.T) {
	const pkg = nativeDiagnosticPackage
	const test = nativeActivityCase
	marker := activityDiagnosticRecord("runner-create", "enter")
	raw := []byte(`{"Action":"start","Package":"` + pkg + `"}` + "\n" + `{"Action":"run","Package":"` + pkg + `","Test":"TestP04NativeActivityClosure"}` + "\n" + `{"Action":"run","Package":"` + pkg + `","Test":"` + test + `"}` + "\n" + `{"Action":"output","Package":"` + pkg + `","Test":"` + test + `","Output":"    activity_test.go:204: ` + marker + `\n"}` + "\n" + `{"Action":"output","Package":"` + pkg + `","Test":"` + test + `","Output":"arbitrary assertion synthetic-secret\n"}` + "\n" + `{"Action":"fail","Package":"` + pkg + `","Test":"` + test + `"}` + "\n")
	_, err := ValidateEvents(strings.NewReader(string(raw)), map[string][]string{pkg: {"TestP04NativeActivityClosure"}})
	var failure *NativeFailure
	if !errors.As(err, &failure) || !strings.Contains(failure.Evidence(), marker) || strings.Contains(failure.Evidence(), "synthetic-secret") || strings.Contains(failure.Evidence(), "activity_test.go:") {
		t.Fatal("closed retained evidence lost or arbitrary text retained")
	}
	// Error text keeps exactly the original failure; markers live only in evidence.
	if err.Error() != "unsuccessful test action: "+test+" (fail)" {
		t.Fatal("existing error text changed", err)
	}
}

func activityDiagnosticRecord(stage, state string) string {
	return "P04_ACTIVITY stage=" + stage + " state=" + state + " observed_available=" + strconv.FormatBool(state != "enter") + " observed=" + strconv.FormatBool(state == "reached")
}
func activityDiagnosticPrefix(stageIndex int, failed bool) []string {
	var out []string
	for i := 0; i <= stageIndex; i++ {
		out = append(out, activityDiagnosticRecord(activityStages[i], "enter"))
		state := "reached"
		if failed && i == stageIndex {
			state = "failed"
		}
		out = append(out, activityDiagnosticRecord(activityStages[i], state))
	}
	return out
}
func TestNativeActivityFailureActualBranchPrefixes(t *testing.T) {
	for i, stage := range activityStages {
		t.Run(stage, func(t *testing.T) {
			for _, prefix := range [][]string{activityDiagnosticPrefix(i, true), activityDiagnosticPrefix(i, false)[:2*i+1]} {
				outputs := append([]string(nil), prefix...)
				for j := range outputs {
					outputs[j] = "    activity_test.go:100: " + outputs[j] + "\n"
				}
				err := nativeDiagnosticValidate(nativeDiagnosticEvents(nativeDiagnosticPackage, nativeActivityCase, outputs...), nativeDiagnosticPackage, nativeActivityCase)
				var f *NativeFailure
				if !errors.As(err, &f) || len(f.markers) != len(prefix) || f.Error() != f.Unwrap().Error() {
					t.Fatal("valid real branch prefix lost")
				}
				if !strings.Contains(f.Evidence(), prefix[len(prefix)-1]) {
					t.Fatal("availability or actual stage lost")
				}
			}
		})
	}
	err := nativeDiagnosticValidate(nativeDiagnosticEvents(nativeDiagnosticPackage, nativeActivityCase), nativeDiagnosticPackage, nativeActivityCase)
	var f *NativeFailure
	if !errors.As(err, &f) || strings.Contains(f.Evidence(), "observed=") {
		t.Fatal("absent observation fabricated zero")
	}
}
func TestNativeActivityFailureMarkerRejections(t *testing.T) {
	valid := activityDiagnosticPrefix(2, true)
	changes := map[string][]string{
		"duplicate":           append(append([]string{}, valid...), valid[0]),
		"missing-enter":       valid[1:],
		"wrong-order":         {valid[2], valid[0]},
		"failed-followed":     append(append([]string{}, valid...), activityDiagnosticRecord("resize", "enter")),
		"unknown-stage":       {activityDiagnosticRecord("secret", "enter")},
		"prefix":              {"secret " + valid[0]},
		"foreign-file":        {"download_test.go:20: " + valid[0]},
		"suffix-secret":       {valid[0] + " secret=synthetic-secret"},
		"unavailable-true":    {strings.Replace(valid[0], "observed=false", "observed=true", 1)},
		"reached-unavailable": {valid[0], strings.Replace(valid[1], "observed_available=true", "observed_available=false", 1)},
		"failed-true":         {valid[0], strings.Replace(activityDiagnosticRecord("runner-create", "failed"), "observed=false", "observed=true", 1)},
		"partial":             {strings.TrimSuffix(valid[0], "false")},
		"unknown-count":       {valid[0] + " count=4294967296"},
		"duplicate-field":     {valid[0] + " observed=false"},
		"other-marker":        {valid[0], nativeDiagnosticDownload},
		"too-many":            append(activityDiagnosticPrefix(8, false), valid[0]),
		"oversize":            {valid[0] + strings.Repeat(" ", 4096)},
	}
	for name, outputs := range changes {
		t.Run(name, func(t *testing.T) {
			err := nativeDiagnosticValidate(nativeDiagnosticEvents(nativeDiagnosticPackage, nativeActivityCase, outputs...), nativeDiagnosticPackage, nativeActivityCase)
			var f *NativeFailure
			if !errors.As(err, &f) || strings.Contains(f.Evidence(), "P04_") || strings.Contains(f.Evidence(), "synthetic-secret") {
				t.Fatal("invalid observation retained")
			}
		})
	}
	for _, other := range []string{"TestP04NativeActivityClosure", "TestP04NativeActivityClosure/actual-exec-exact-streams-duration-terminal"} {
		err := nativeDiagnosticValidate(nativeDiagnosticEvents(nativeDiagnosticPackage, other, valid...), nativeDiagnosticPackage, other)
		var f *NativeFailure
		if !errors.As(err, &f) || strings.Contains(f.Evidence(), "P04_ACTIVITY") {
			t.Fatal("cross-case observation retained")
		}
	}
}
func TestNativeActivityFailureStateAndSuccess(t *testing.T) {
	root := "TestP04NativeActivityClosure"
	outputs := activityDiagnosticPrefix(3, true)
	raw := nativeDiagnosticEvents(nativeDiagnosticPackage, nativeActivityCase, outputs...)
	for name, bad := range map[string]string{
		"no-run":          strings.Replace(raw, `"Action":"run","Package":"`+nativeDiagnosticPackage+`","Test":"`+nativeActivityCase+`"`, `"Action":"output","Package":"`+nativeDiagnosticPackage+`","Test":"`+nativeActivityCase+`"`, 1),
		"wrong-package":   strings.ReplaceAll(raw, nativeDiagnosticPackage, IntegrationPackage),
		"bad-json-prefix": "secret\n" + raw,
		"finished-parent": strings.Replace(raw, `"Action":"run","Package":"`+nativeDiagnosticPackage+`","Test":"`+nativeActivityCase+`"`, `"Action":"pass","Package":"`+nativeDiagnosticPackage+`","Test":"`+root+`"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			err := nativeDiagnosticValidate(bad, nativeDiagnosticPackage, nativeActivityCase)
			var f *NativeFailure
			if err == nil || errors.As(err, &f) {
				t.Fatal("invalid Go prefix produced observations")
			}
		})
	}
	err := nativeDiagnosticValidate(raw+"unread secret\n", nativeDiagnosticPackage, nativeActivityCase)
	var f *NativeFailure
	if !errors.As(err, &f) || len(f.markers) != len(outputs) {
		t.Fatal("first failure suffix inspected")
	}
	// Observations from an earlier passed sibling never bind to this failure.
	early := "TestP04NativeActivityClosure/actual-exec-exact-streams-duration-terminal"
	prefix := strings.Replace(nativeDiagnosticEvents(nativeDiagnosticPackage, early, outputs...), `"Action":"fail"`, `"Action":"pass"`, 1)
	tail := strings.Split(nativeDiagnosticEvents(nativeDiagnosticPackage, nativeActivityCase), "\n")
	err = nativeDiagnosticValidate(prefix+strings.Join(tail[2:], "\n"), nativeDiagnosticPackage, nativeActivityCase)
	if !errors.As(err, &f) || len(f.markers) != 0 {
		t.Fatal("earlier pass contaminated failure")
	}
	passed := strings.Replace(nativeDiagnosticEvents(nativeDiagnosticPackage, nativeActivityCase, activityDiagnosticPrefix(8, false)...), `"Action":"fail"`, `"Action":"pass"`, 1)
	for _, test := range []string{root, ""} {
		b, _ := json.Marshal(event{Action: "pass", Package: nativeDiagnosticPackage, Test: test})
		passed += string(b) + "\n"
	}
	cases, err := ValidateEvents(strings.NewReader(passed), map[string][]string{nativeDiagnosticPackage: {root}})
	if err != nil || len(cases[nativeDiagnosticPackage]) != 2 {
		t.Fatal("original success path changed")
	}
}

func publicPTYDiagnosticRecord(stage, state string) string {
	reason := "none"
	if state == "failed" {
		switch stage {
		case "ready":
			reason = "ready-budget"
		case "store-terminal":
			reason = "terminal-meaning"
		case "stream-meaning":
			reason = "stream-absent"
		}
	}
	return "P04_PUBLIC_PTY source=public-pty stage=" + stage + " state=" + state + " observed_available=" + strconv.FormatBool(state != "enter") + " observed=" + strconv.FormatBool(state == "reached") + " reason=" + reason
}
func publicPTYDiagnosticPrefix(stageIndex int, failed bool) []string {
	var out []string
	for i := 0; i <= stageIndex; i++ {
		out = append(out, publicPTYDiagnosticRecord(publicPTYStages[i], "enter"))
		state := "reached"
		if failed && i == stageIndex {
			state = "failed"
		}
		out = append(out, publicPTYDiagnosticRecord(publicPTYStages[i], state))
	}
	return out
}
func publicPTYDiagnosticEvents(records []string) string {
	outputs := append([]string(nil), records...)
	for i := range outputs {
		outputs[i] = "    activity_e2e_test.go:150: " + outputs[i] + "\n"
	}
	return nativeDiagnosticEvents(IntegrationPackage, publicPTYCase, outputs...)
}
func TestP04PublicPTYFixtureFailurePrefixes(t *testing.T) {
	for i, stage := range publicPTYStages {
		t.Run(stage, func(t *testing.T) {
			for _, records := range [][]string{publicPTYDiagnosticPrefix(i, true), publicPTYDiagnosticPrefix(i, false)[:2*i+1]} {
				raw := publicPTYDiagnosticEvents(records)
				cases, err := ValidateEvents(strings.NewReader(raw+"unread synthetic-secret\n"), map[string][]string{IntegrationPackage: {"TestP04ActivityE2E"}})
				var f *FixtureFailure
				if cases != nil || !errors.As(err, &f) || f.Package != IntegrationPackage || f.Case != publicPTYCase || len(f.Markers) != len(records) || errors.Unwrap(f) == nil {
					t.Fatal("actual branch prefix or first-fail boundary lost")
				}
				if got := BoundFixtureDiagnostics(err.Error(), []string{publicPTYCase}); len(got) != len(records) {
					t.Fatal("bound text consumer lost ordered prefix")
				}
				encoded, _ := json.Marshal(f)
				var machine struct {
					Package, Case string
					Markers       []string
				}
				if json.Unmarshal(encoded, &machine) != nil || machine.Package != IntegrationPackage || machine.Case != publicPTYCase || len(machine.Markers) != len(records) || strings.Contains(string(encoded), "synthetic-secret") {
					t.Fatal("machine envelope or privacy changed")
				}
			}
		})
	}
	_, err := ValidateEvents(strings.NewReader(publicPTYDiagnosticEvents(nil)), map[string][]string{IntegrationPackage: {"TestP04ActivityE2E"}})
	var f *FixtureFailure
	if err == nil || errors.As(err, &f) {
		t.Fatal("absent metadata fabricated observations")
	}
}
func TestP04PublicPTYFixtureFailureRejections(t *testing.T) {
	good := publicPTYDiagnosticPrefix(2, true)
	variants := map[string][]string{
		"duplicate":           append(append([]string{}, good...), good[0]),
		"missing-enter":       good[1:],
		"missing-stage":       good[2:],
		"order":               {good[2], good[0]},
		"failed-followed":     append(append([]string{}, good...), publicPTYDiagnosticRecord("start", "enter")),
		"over-cap":            append(publicPTYDiagnosticPrefix(9, false), good[0]),
		"wrong-source":        {strings.Replace(good[0], "source=public-pty", "source=native-pty", 1)},
		"unknown-stage":       {publicPTYDiagnosticRecord("synthetic-secret", "enter")},
		"unknown-field":       {good[0] + " count=4294967296"},
		"missing-field":       {strings.Replace(good[0], "source=public-pty ", "", 1)},
		"duplicate-field":     {good[0] + " observed=false"},
		"secret":              {good[0] + " secret=synthetic-secret"},
		"unavailable-true":    {strings.Replace(good[0], "observed=false", "observed=true", 1)},
		"reached-unavailable": {good[0], strings.Replace(good[1], "observed_available=true", "observed_available=false", 1)},
		"failed-true":         {good[0], strings.Replace(publicPTYDiagnosticRecord("open", "failed"), "observed=false", "observed=true", 1)},
		"missing-reason":      {strings.TrimSuffix(good[0], " reason=none")},
		"unknown-reason":      {strings.Replace(good[0], "reason=none", "reason=synthetic-secret", 1)},
		"duplicate-reason":    {good[0] + " reason=none"},
		"enter-reason":        {strings.Replace(good[0], "reason=none", "reason=ready-budget", 1)},
		"reached-reason":      {good[0], strings.Replace(good[1], "reason=none", "reason=ready-exit", 1)},
		"wrong-stage-reason":  {good[0], strings.Replace(publicPTYDiagnosticRecord("open", "failed"), "reason=none", "reason=terminal-budget", 1)},
		"invalid-bool":        {strings.Replace(good[0], "observed=false", "observed=unknown", 1)},
		"oversize":            {good[0] + strings.Repeat(" ", 4096)},
	}
	for name, records := range variants {
		t.Run(name, func(t *testing.T) {
			_, err := ValidateEvents(strings.NewReader(publicPTYDiagnosticEvents(records)), map[string][]string{IntegrationPackage: {"TestP04ActivityE2E"}})
			var f *FixtureFailure
			if err == nil || errors.As(err, &f) || strings.Contains(err.Error(), "synthetic-secret") || strings.Contains(err.Error(), "FIXTURE_BOUND") {
				t.Fatal("invalid marker retained")
			}
			var bound strings.Builder
			for _, record := range records {
				bound.WriteString("FIXTURE_BOUND package=" + IntegrationPackage + " case=" + publicPTYCase + " " + record + "\n")
			}
			if len(BoundFixtureDiagnostics(bound.String(), []string{publicPTYCase})) != 0 {
				t.Fatal("invalid markers restored by bound consumer")
			}
		})
	}
	raw := publicPTYDiagnosticEvents(good)
	for name, bad := range map[string]string{
		"foreign-file":  strings.ReplaceAll(raw, "activity_e2e_test.go:", "activity_test.go:"),
		"no-source":     strings.ReplaceAll(raw, "    activity_e2e_test.go:150: ", ""),
		"invalid-line":  strings.ReplaceAll(raw, ":150: ", ":0: "),
		"prefix-secret": strings.ReplaceAll(raw, "    activity_e2e_test.go:", "synthetic-secret activity_e2e_test.go:"),
		"wrong-case":    strings.ReplaceAll(raw, publicPTYCase, "TestP04ActivityE2E/actual-output-pressure-truncation-terminal"),
		"wrong-package": strings.ReplaceAll(raw, IntegrationPackage, nativeDiagnosticPackage),
		"non-running":   strings.Replace(raw, `"Action":"run","Package":"`+IntegrationPackage+`","Test":"`+publicPTYCase+`"`, `"Action":"output","Package":"`+IntegrationPackage+`","Test":"`+publicPTYCase+`"`, 1),
		"late":          strings.Replace(raw, `"Action":"run","Package":"`+IntegrationPackage+`","Test":"`+publicPTYCase+`"`, `"Action":"pass","Package":"`+IntegrationPackage+`","Test":"`+publicPTYCase+`"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ValidateEvents(strings.NewReader(bad), map[string][]string{IntegrationPackage: {"TestP04ActivityE2E"}})
			var f *FixtureFailure
			if err == nil || errors.As(err, &f) || strings.Contains(err.Error(), "FIXTURE_BOUND") {
				t.Fatal("invalid event/source attached")
			}
		})
	}
	// Case-specific limits do not expand the existing three-record grammar.
	legacy := []string{stopMarker, stopBody, stopTeardown, stopTeardown}
	_, err := ValidateEvents(strings.NewReader(bindingEventsSelected("TestP03ProcessCleanup/target-stop/pty", strings.Join(legacy, "\n"), "TestP03ProcessCleanup/target-stop/pty")), map[string][]string{IntegrationPackage: {"TestP03ProcessCleanup"}})
	var f *FixtureFailure
	if errors.As(err, &f) {
		t.Fatal("P03 cap weakened")
	}
}
func TestP04PublicPTYFixtureFailureStateAndSuccess(t *testing.T) {
	root := "TestP04ActivityE2E"
	passed := strings.Replace(publicPTYDiagnosticEvents(publicPTYDiagnosticPrefix(9, false)), `"Action":"fail"`, `"Action":"pass"`, 1)
	for _, test := range []string{root, ""} {
		b, _ := json.Marshal(event{Action: "pass", Package: IntegrationPackage, Test: test})
		passed += string(b) + "\n"
	}
	cases, err := ValidateEvents(strings.NewReader(passed), map[string][]string{IntegrationPackage: {root}})
	if err != nil || len(cases[IntegrationPackage]) != 2 {
		t.Fatal("original success path changed")
	}
	// Passing sibling output is never reused as a failing case's observation.
	early := strings.Replace(publicPTYDiagnosticEvents(publicPTYDiagnosticPrefix(1, false)), publicPTYCase, root+"/multiple-connections-channels-slow-observer", -1)
	early = strings.Replace(early, `"Action":"fail"`, `"Action":"pass"`, 1)
	tail := strings.Split(publicPTYDiagnosticEvents(nil), "\n")
	_, err = ValidateEvents(strings.NewReader(early+strings.Join(tail[2:], "\n")), map[string][]string{IntegrationPackage: {root}})
	var f *FixtureFailure
	if err == nil || errors.As(err, &f) {
		t.Fatal("passing sibling observations borrowed")
	}
}

func TestP04PublicPTYFixtureAssertionReasons(t *testing.T) {
	for _, pair := range [][2]string{{"ready", "ready-exit"}, {"ready", "ready-budget"}, {"store-terminal", "terminal-meaning"}, {"store-terminal", "terminal-budget"}, {"stream-meaning", "stream-association"}, {"stream-meaning", "stream-absent"}} {
		t.Run(pair[1], func(t *testing.T) {
			stageIndex := -1
			for i, stage := range publicPTYStages {
				if stage == pair[0] {
					stageIndex = i
				}
			}
			records := publicPTYDiagnosticPrefix(stageIndex, true)
			last := len(records) - 1
			records[last] = records[last][:strings.LastIndex(records[last], "reason=")] + "reason=" + pair[1]
			_, err := ValidateEvents(strings.NewReader(publicPTYDiagnosticEvents(records)), map[string][]string{IntegrationPackage: {"TestP04ActivityE2E"}})
			var f *FixtureFailure
			if !errors.As(err, &f) || f.Markers[last] != records[last] || len(BoundFixtureDiagnostics(err.Error(), []string{publicPTYCase})) != len(records) {
				t.Fatal("actual assertion reason lost")
			}
			encoded, _ := json.Marshal(f)
			if !strings.Contains(string(encoded), "reason="+pair[1]) {
				t.Fatal("reason absent from machine envelope")
			}
			for _, badReason := range []string{"none", "synthetic-secret", "ready-exit", "terminal-budget", "stream-association"} {
				bad := append([]string{}, records...)
				bad[last] = bad[last][:strings.LastIndex(bad[last], "reason=")] + "reason=" + badReason
				if pair[0] == "ready" && badReason == "ready-exit" || pair[0] == "store-terminal" && badReason == "terminal-budget" || pair[0] == "stream-meaning" && badReason == "stream-association" {
					continue
				}
				_, badErr := ValidateEvents(strings.NewReader(publicPTYDiagnosticEvents(bad)), map[string][]string{IntegrationPackage: {"TestP04ActivityE2E"}})
				var invalid *FixtureFailure
				if badErr == nil || errors.As(badErr, &invalid) {
					t.Fatal("invalid stage/reason accepted")
				}
			}
		})
	}
}
