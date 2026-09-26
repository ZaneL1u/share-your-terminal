package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestRemoteStageRecordStrict(t *testing.T) {
	trace := remoteTrace{"syt-p02-" + strings.Repeat("a", 24), strings.Repeat("b", 24), "port", strings.Repeat("c", 64), strings.Repeat("d", 64)}
	valid := remoteStageRecord{Version: 1, RunID: trace.RunID, Action: trace.Action, Stage: "wrapper-before-read", Source: trace.Source, Script: trace.Script}
	b, _ := json.Marshal(map[string]any{"schema_version": 1, "run_id": trace.RunID, "action": trace.Action, "stage": valid.Stage, "source_manifest_sha256": trace.Source, "script_sha256": trace.Script})
	if _, e := decodeRemoteStage(b, trace); e != nil {
		t.Fatal(e)
	}
	t.Run("run-observation-gap", func(t *testing.T) {
		run := trace
		run.Action = "run"
		raw := fmt.Sprintf(`{"schema_version":1,"run_id":%q,"action":"run","stage":"run-runner-returned","source_manifest_sha256":%q,"script_sha256":%q,"report_availability":"unknown","runner_exit_available":true,"runner_exit":23}`, run.RunID, run.Source, run.Script)
		if _, err := decodeRemoteStage([]byte(raw), run); err != nil {
			t.Fatal("strict run observation unavailable")
		}
	})

	for _, change := range []func(*remoteStageRecord){func(r *remoteStageRecord) { r.Version = 2 }, func(r *remoteStageRecord) { r.RunID = "other" }, func(r *remoteStageRecord) { r.Action = "exec" }, func(r *remoteStageRecord) { r.Stage = "free text" }, func(r *remoteStageRecord) { r.Source = strings.Repeat("e", 64) }, func(r *remoteStageRecord) { r.Script = strings.Repeat("f", 64) }} {
		r := valid
		change(&r)
		b, _ := json.Marshal(r)
		if _, e := decodeRemoteStage(b, trace); e == nil {
			t.Fatal("unbound stage accepted")
		}
	}

	good, _ := json.Marshal(valid)
	invalids := [][]byte{append(append([]byte(nil), good...), []byte("{}")...), []byte(`{"schema_version":1,"unexpected":"field"}`), []byte(strings.Repeat("x", 2049)), nil, []byte("null"), []byte("{}"), []byte("[]"), []byte(strings.Replace(string(good), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1)), []byte(strings.Replace(string(good), `"run_id"`, `"RUN_ID"`, 1)), []byte(strings.Replace(string(good), `"stage":"wrapper-before-read"`, `"stage":null`, 1))}
	for _, raw := range invalids {
		if _, e := decodeRemoteStage(raw, trace); e == nil {
			t.Fatal("invalid envelope accepted")
		}
	}

	t.Run("closed-stages-and-observations", func(t *testing.T) {
		run := trace
		run.Action = "run"
		base := remoteStageRecord{Version: 1, RunID: run.RunID, Action: run.Action, Source: run.Source, Script: run.Script, ReportAvailability: "unknown"}
		assert := func(r remoteStageRecord, accepted bool) {
			t.Helper()
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			got, err := decodeRemoteStage(raw, run)
			if (err == nil) != accepted {
				t.Fatalf("stage=%s report=%s available=%t exit=%d accepted=%t", r.Stage, r.ReportAvailability, r.RunnerExitAvailable, r.RunnerExit, err == nil)
			}
			if accepted && got != r {
				t.Fatal("strict decoder changed observation")
			}
		}
		pre := []string{"run-before-source-zip", "run-after-source-zip", "run-before-manifest", "run-after-manifest", "run-before-dispatcher", "run-after-dispatcher", "run-before-script", "run-after-script", "run-before-extract", "run-after-extract", "run-before-runner"}
		for _, stage := range pre {
			t.Run(stage, func(t *testing.T) {
				r := base
				r.Stage = stage
				assert(r, true)
				for _, report := range []string{"present", "absent"} {
					r.ReportAvailability = report
					assert(r, false)
				}
				r.ReportAvailability = "unknown"
				r.RunnerExitAvailable = true
				assert(r, false)
			})
		}
		for _, stage := range []string{"run-runner-returned", "run-report-before", "run-report-observed", "run-before-recheck", "run-after-recheck", "run-before-tool-recheck", "run-after-tool-recheck"} {
			t.Run(stage, func(t *testing.T) {
				for _, report := range []string{"unknown", "present", "absent", "UNKNOWN", "synthetic-secret/path"} {
					for _, available := range []bool{false, true} {
						for _, code := range []int64{-2147483649, -2147483648, -1, 0, 1, 23, 2147483647, 2147483648} {
							r := base
							r.Stage = stage
							r.ReportAvailability = report
							r.RunnerExitAvailable = available
							r.RunnerExit = code
							accepted := code >= -2147483648 && code <= 2147483647 && (available || code == 0)
							switch stage {
							case "run-runner-returned", "run-report-before":
								accepted = accepted && report == "unknown"
							case "run-report-observed":
								accepted = accepted && (report == "present" || report == "absent")
							default:
								accepted = accepted && report == "present" && available && code == 0
							}
							assert(r, accepted)
						}
					}
				}
			})
		}
	})
	t.Run("action-stage-and-legacy-binding", func(t *testing.T) {
		common := []string{"wrapper-before-read", "wrapper-after-read", "frame-validated", "body", "identity-compiled", "before-check", "after-check", "return"}
		for _, action := range []string{"run", "check", "port", "controller-prepare", "controller", "controller-stdio-proof"} {
			t.Run(action, func(t *testing.T) {
				bound := trace
				bound.Action = action
				for _, stage := range append(append([]string{}, common...), "port-before-start", "port-started", "port-stopped", "run-before-runner") {
					raw := fmt.Sprintf(`{"schema_version":1,"run_id":%q,"action":%q,"stage":%q,"source_manifest_sha256":%q,"script_sha256":%q}`, bound.RunID, action, stage, bound.Source, bound.Script)
					r, err := decodeRemoteStage([]byte(raw), bound)
					want := !strings.HasPrefix(stage, "run-") && (!strings.HasPrefix(stage, "port-") || action == "port")
					if (err == nil) != want {
						t.Fatal("legacy action/stage mismatch or new stage accepted without observations")
					}
					if want && (r.ReportAvailability != "unknown" || r.RunnerExitAvailable || r.RunnerExit != 0) {
						t.Fatal("legacy record fabricated observations")
					}
					if !want {
						continue
					}
					raw = strings.TrimSuffix(raw, "}") + `,"report_availability":"unknown","runner_exit_available":false,"runner_exit":0}`
					if _, err := decodeRemoteStage([]byte(raw), bound); err != nil {
						t.Fatal("extended common stage rejected")
					}
				}
			})
		}
	})
	t.Run("strict-fields-and-binding", func(t *testing.T) {
		bound := trace
		bound.Action = "run"
		r := remoteStageRecord{Version: 1, RunID: bound.RunID, Action: "run", Stage: "run-report-observed", Source: bound.Source, Script: bound.Script, ReportAvailability: "present", RunnerExitAvailable: true, RunnerExit: 23}
		good, _ := json.Marshal(r)
		var fields map[string]json.RawMessage
		if json.Unmarshal(good, &fields) != nil {
			t.Fatal("synthetic record invalid")
		}
		for key := range fields {
			t.Run(key, func(t *testing.T) {
				clone := func() map[string]json.RawMessage {
					x := map[string]json.RawMessage{}
					for k, v := range fields {
						x[k] = v
					}
					return x
				}
				bad := [][]byte{}
				x := clone()
				delete(x, key)
				b, _ := json.Marshal(x)
				bad = append(bad, b)
				x = clone()
				delete(x, key)
				x[strings.ToUpper(key)] = fields[key]
				b, _ = json.Marshal(x)
				bad = append(bad, b)
				for _, value := range []string{"null", "[]", "{}"} {
					x = clone()
					x[key] = json.RawMessage(value)
					b, _ = json.Marshal(x)
					bad = append(bad, b)
				}
				bad = append(bad, append(append([]byte{}, good[:len(good)-1]...), []byte(fmt.Sprintf(",%q:%s}", key, fields[key]))...))
				for _, raw := range bad {
					if _, err := decodeRemoteStage(raw, bound); err == nil {
						t.Fatal("missing/case/null/type/duplicate field accepted")
					}
				}
			})
		}
		for _, mutation := range []struct{ old, replacement string }{
			{`"runner_exit":23`, `"runner_exit":1.0`}, {`"runner_exit":23`, `"runner_exit":1e0`}, {`"runner_exit":23`, `"runner_exit":"23"`}, {`"runner_exit":23`, `"runner_exit":9223372036854775808`},
			{`"runner_exit_available":true`, `"runner_exit_available":"true"`}, {`"runner_exit_available":true`, `"runner_exit_available":1`},
			{`"report_availability":"present"`, `"report_availability":true`}, {`"schema_version":1`, `"schema_version":1.0`}, {`"schema_version":1`, `"schema_version":9223372036854775808`},
			{`"action":"run"`, `"action":"port"`}, {`"stage":"run-report-observed"`, `"stage":"RUN-REPORT-OBSERVED"`},
		} {
			if _, err := decodeRemoteStage([]byte(strings.Replace(string(good), mutation.old, mutation.replacement, 1)), bound); err == nil {
				t.Fatal("wrong field type/range/action/stage accepted")
			}
		}
		for _, change := range []func(*remoteTrace){func(v *remoteTrace) { v.RunID = "syt-p02-" + strings.Repeat("e", 24) }, func(v *remoteTrace) { v.Source = strings.Repeat("e", 64) }, func(v *remoteTrace) { v.Script = strings.Repeat("e", 64) }, func(v *remoteTrace) { v.Action = "port" }, func(v *remoteTrace) { v.Identity = "synthetic-secret/path" }} {
			v := bound
			change(&v)
			if _, err := decodeRemoteStage(good, v); err == nil {
				t.Fatal("wrong trace binding accepted")
			}
		}
		padded := append(append([]byte{}, good...), bytes.Repeat([]byte(" "), 2048-len(good))...)
		if _, err := decodeRemoteStage(padded, bound); err != nil {
			t.Fatal("exact bounded record rejected")
		}
		for _, bad := range [][]byte{append(padded, ' '), append(append([]byte{}, good...), []byte(`{}`)...), append(append([]byte{}, good[:len(good)-1]...), []byte(`,"synthetic-secret/path":"raw-wrapper"}`)...)} {
			if _, err := decodeRemoteStage(bad, bound); err == nil {
				t.Fatal("oversize/tail/unknown field accepted")
			}
		}
		// Common stages cannot pretend the runner returned or report was observed.
		r.Stage = "after-check"
		b, _ := json.Marshal(r)
		if _, err := decodeRemoteStage(b, bound); err == nil {
			t.Fatal("premature common-stage observation accepted")
		}
	})

}

func TestTracedWrapperReusesOwnedIdentity(t *testing.T) {
	script, e := os.ReadFile("remote.ps1")
	if e != nil {
		t.Fatal(e)
	}
	t.Run("nested-native-exit-scope", func(t *testing.T) {
		frame, err := os.ReadFile("frame.go")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(frame), "& ([ScriptBlock]::Create($text))") {
			t.Fatal("native scope regression no longer binds actual framed invocation")
		}
		_, block, ok := strings.Cut(string(script), " $nativeFailed=$false;")
		if !ok {
			t.Fatal("native invocation boundary missing")
		}
		block, _, ok = strings.Cut(block, " Write-P03Stage 'run-runner-returned'")
		if !ok {
			t.Fatal("native return boundary missing")
		}
		for _, required := range []string{"$global:LASTEXITCODE=$null", "$observedNativeExit=$global:LASTEXITCODE", "if($observedNativeExit -is [int])", "$nativeExit=[long]$observedNativeExit", "}catch{$nativeFailed=$true}"} {
			if !strings.Contains(block, required) {
				t.Fatal("native exit observation does not use explicit process global after normal return")
			}
		}
		if strings.Contains(block, " $LASTEXITCODE=$null") || strings.Contains(block, "if($LASTEXITCODE -is") || strings.Contains(block, "}catch{$nativeExitAvailable=$true") {
			t.Fatal("nested local shadow or catch fabricated exit")
		}
	})

	trace := remoteTrace{"syt-p02-" + strings.Repeat("a", 24), strings.Repeat("b", 24), "port", strings.Repeat("c", 64), strings.Repeat("d", 64)}
	if _, e = tracedWrapper(string(script), trace); e != nil {
		t.Fatal(e)
	}
	for _, invalid := range []remoteTrace{{RunID: "';unexpected"}, {RunID: trace.RunID, Identity: trace.Identity, Action: "unknown", Source: trace.Source, Script: trace.Script}, {RunID: trace.RunID, Identity: trace.Identity, Action: trace.Action, Source: "short", Script: trace.Script}} {
		if _, e = tracedWrapper(string(script), invalid); e == nil {
			t.Fatal("invalid wrapper metadata accepted")
		}
	}
	if _, e = tracedWrapper("not a frozen staging script", trace); e == nil {
		t.Fatal("missing shared identity accepted")
	}
}
