package result

import (
	"regexp"
	"strconv"
	"strings"
)

// P06NativeRegistry contains the same named roots in the actual native package.
// It supplements, and never replaces, the paired e2e/integration contract.
func P06NativeRegistry() map[string][]string {
	return map[string][]string{NativePackage: {"TestP06SafeDisplay", "TestP06ScrollState", "TestP06MetricsBoundary", "TestP06StopUnderLoad", "TestP06TerminalProfiles"}}
}

// P06PTYObservation returns one closed scalar record, never captured output.
// Unknown/missing/trailing fields or out-of-range values yield no diagnostic.
func P06PTYObservation(raw string) string {
	pattern := regexp.MustCompile(`^P06_PTY_OBSERVATION exit=([0-9]{1,10}) has_exit=(true|false) error=(true|false) cleanup=(true|false) bytes=([0-9]{1,7}) marker=(true|false) osc52=(true|false) title=(true|false) dcs=(true|false) class=(powershell-parser|ssh-usage|ssh-pty|ssh-auth|command-not-found|controls-only|unclassified) stage=(local-environment|remote-command) contrast_exit=([0-9]{1,10}) contrast_has_exit=(true|false) contrast_marker=(true|false)$`)
	raw = strings.TrimSpace(raw)
	at := strings.Index(raw, "P06_PTY_OBSERVATION ")
	if at < 0 {
		return ""
	}
	raw = raw[at:]
	m := pattern.FindStringSubmatch(raw)
	if m == nil {
		return ""
	}
	exit, e := strconv.ParseUint(m[1], 10, 32)
	if e != nil || exit > 4294967295 {
		return ""
	}
	n, e := strconv.ParseUint(m[5], 10, 64)
	if e != nil || n > 65536 {
		return ""
	}
	if _, e := strconv.ParseUint(m[12], 10, 32); e != nil {
		return ""
	}
	return raw
}

// P06StopFailure maps only fixed fixture failures to a closed stage.
func P06StopFailure(raw string) string {
	if record := P06AdmissionFailure(raw); record != "" {
		return record
	}
	if regexp.MustCompile(`: compiled host stop failed exit=[0-9]{1,10} has_exit=(true|false) error=(true|false) cleanup=(true|false)\s*$`).MatchString(raw) {
		return "P06_STOP_FAILURE stage=stop-result"
	}
	if record := P06PressureOutput(raw); record != "" {
		return record
	}
	stages := map[string]string{
		"actual console stop input write did not complete within1s": "stop-input",
		"real SSH did not transfer100MiB":                           "output-start", "real console backpressure not established": "backpressure",
		"OS RSS observation unavailable": "rss-observe", "invalid RSS observation": "rss-observe", "RSS did not bind exactly one compiled host": "rss-bind", "compiled host RSS exceeded256MiB": "rss-budget",
		"local stop did not retire admission within1s": "stop-admission", "compiled host stop did not join within5s from initial stop": "stop-join", "owned grant remained after stop": "stop-grant",
		"post-stop idle channel executed sentinel command": "existing-admission", "post-stop new session channel admitted": "channel-admission", "post-stop new connection authenticated": "connection-admission", "actual stop admission refusal exceeded1s": "admission-time", "post-stop command had filesystem side effects": "sentinel",
		"interrupted operation invented success": "operation-exit", "remote operation did not join": "operation-join", "actual output below pressure contract": "output-total",
	}
	if len(raw) > 4096 {
		return ""
	}
	for text, stage := range stages {
		if strings.HasSuffix(strings.TrimSpace(raw), ": "+text) {
			return "P06_STOP_FAILURE stage=" + stage
		}
	}
	return ""
}
func P06StopFailureRecord(raw string) string {
	if record := P06AdmissionFailure(raw); record != "" {
		return record
	}
	if record := P06PressureOutput(raw); record != "" {
		return record
	}
	raw = strings.TrimSpace(raw)
	if regexp.MustCompile(`^P06_STOP_FAILURE stage=(output-start|output-total|backpressure|rss-observe|rss-bind|rss-budget|stop-input|stop-admission|stop-join|stop-grant|stop-result|existing-admission|channel-admission|connection-admission|admission-time|sentinel|operation-exit|operation-join)$`).MatchString(raw) {
		return raw
	}
	return ""
}

// P06PressureOutput accepts only scalar facts of the synthetic pressure timeout.
func P06PressureOutput(raw string) string {
	if len(raw) > 4096 {
		return ""
	}
	at := strings.Index(raw, "P06_PRESSURE_OUTPUT ")
	if at < 0 {
		return ""
	}
	raw = strings.TrimSpace(raw[at:])
	m := regexp.MustCompile(`^P06_PRESSURE_OUTPUT bytes=([0-9]{1,10}) resumed=(true|false) after_bytes=([0-9]{1,10}) joined=(true|false) exit=([0-9]{1,10}) has_exit=(true|false) error=(true|false) unknown=(true|false) cancelled=(true|false) admission_ms=([0-9]{1,4}) stop_ms=([0-9]{1,4})$`).FindStringSubmatch(raw)
	if m == nil {
		return ""
	}
	if n, e := strconv.ParseUint(m[1], 10, 64); e != nil || n > 100<<20 {
		return ""
	}
	if n, e := strconv.ParseUint(m[3], 10, 64); e != nil || n > 101<<20 {
		return ""
	}
	if _, e := strconv.ParseUint(m[5], 10, 32); e != nil {
		return ""
	}
	for i, limit := range map[int]uint64{10: 1000, 11: 5000} {
		if n, e := strconv.ParseUint(m[i], 10, 64); e != nil || n > limit {
			return ""
		}
	}
	return raw
}

func P06AdmissionFailure(raw string) string {
	if len(raw) > 4096 {
		return ""
	}
	at := strings.Index(raw, "P06_ADMISSION_FAILURE ")
	if at < 0 {
		return ""
	}
	raw = strings.TrimSpace(raw[at:])
	m := regexp.MustCompile(`^P06_ADMISSION_FAILURE existing_ms=([0-9]{1,6}) channel_ms=([0-9]{1,6}) connection_ms=([0-9]{1,6}) total_ms=([0-9]{1,6})$`).FindStringSubmatch(raw)
	if m == nil {
		return ""
	}
	for _, v := range m[1:] {
		if n, e := strconv.ParseUint(v, 10, 64); e != nil || n > 600000 {
			return ""
		}
	}
	return raw
}
