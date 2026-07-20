package result

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/session"
	"regexp"
	"strconv"
	"strings"
)

var fixturePattern = regexp.MustCompile(`^(P02_FIXTURE|P03_FIXTURE) source=(managed-wrapper|activity-events) stage=([a-z-]+) result_available=(true|false) code=(-1|[0-9]{1,10}) class=(unobserved|none|cancelled|deadline|eof|permission|rejected|other) elapsed_ms=([0-9]{1,6}) authenticated=([0-9]{1,5}) started_available=(true|false) started=(true|false) bytes_available=(true|false) bytes=([0-9]{1,10}) has_exit=(true|false)$`)

// FixtureDiagnostics drops free text and unknown fields. It forwards at most
// two exact test-only records, each with bounded numeric and stage vocabularies.
func FixtureDiagnostics(raw string) []string {
	var records []string
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		at := strings.Index(line, "P02_FIXTURE ")
		if at < 0 {
			at = strings.Index(line, "P03_FIXTURE ")
		}
		if at < 0 {
			continue
		}
		line = strings.TrimSpace(line[at:])
		m := fixturePattern.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if m[1] == "P02_FIXTURE" && (m[2] != "managed-wrapper" || m[9] != "false" || m[11] != "false") || m[1] == "P03_FIXTURE" && (m[2] != "activity-events" || m[9] != "true" || m[11] != "true") {
			continue
		}
		stages := " baseline authenticate cancel join drain private-cleanup complete "
		if m[1] == "P03_FIXTURE" {
			stages = " setup gateway-authenticate inner-authenticate channel-open pty-request start saturation cancel admission-revocation stop-join exit join request-join final-cleanup cleanup-budget resume-rejection start-rejection identity-revocation timer-join complete "
		}
		if !strings.Contains(stages, " "+m[3]+" ") {
			continue
		}
		valid := true
		for _, bound := range []struct {
			i   int
			max uint64
		}{{5, 4294967295}, {7, 600000}, {8, 65536}, {12, 4294967295}} {
			if m[bound.i] == "-1" {
				continue
			}
			n, e := strconv.ParseUint(m[bound.i], 10, 64)
			if e != nil || n > bound.max {
				valid = false
			}
		}
		if m[4] == "false" && (m[5] != "-1" || m[13] != "false") || m[13] == "false" && m[5] != "-1" || m[9] == "false" && m[10] != "false" || m[11] == "false" && m[12] != "0" {
			valid = false
		}
		if !valid || seen[m[1]] || len(records) == 2 {
			continue
		}
		seen[m[1]] = true
		records = append(records, line)
	}
	return records
}

// FixtureFailure binds fixed observations to the actual failed Go event.
type FixtureFailure struct {
	Package string   `json:"package"`
	Case    string   `json:"case"`
	Markers []string `json:"markers"`
	cause   error
}

func (f *FixtureFailure) Error() string {
	out := f.cause.Error()
	for _, m := range f.Markers {
		out += "\nFIXTURE_BOUND package=" + f.Package + " case=" + f.Case + " " + m
	}
	return out
}
func (f *FixtureFailure) Unwrap() error { return f.cause }

var stopPattern = regexp.MustCompile(`^P03_STOP stage=(setup|gateway-authenticate|inner-authenticate|channel-open|pty-request|start|saturation|cancel|admission-revocation|stop-join|exit|request-join|final-cleanup|cleanup-budget|resume-rejection|start-rejection|identity-revocation|timer-join|complete) observed_available=(true|false) observed=(true|false) timers_available=(true|false) timers=([0-9]{1,5}) elapsed_ms=([0-9]{1,6})$`)
var teardownPattern = regexp.MustCompile(`^P03_TEARDOWN stage=(unavailable|registered|service-join|http-join|complete) service_result_available=(true|false) service_ok=(true|false) http_joined=(true|false) cleanup_failed_available=(true|false) cleanup_failed=(true|false)$`)

func StopDiagnostics(raw string) []string {
	if len(raw) > 4096 {
		return nil
	}
	var records []string
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		at := strings.Index(line, "P03_STOP ")
		kind := "body"
		if at < 0 {
			at = strings.Index(line, "P03_TEARDOWN ")
			kind = "teardown"
		}
		if at < 0 {
			continue
		}
		line = strings.TrimSpace(line[at:])
		if seen[kind] {
			return nil
		}
		seen[kind] = true
		if kind == "body" {
			m := stopPattern.FindStringSubmatch(line)
			if m == nil {
				return nil
			}
			timers, _ := strconv.ParseUint(m[5], 10, 64)
			elapsed, _ := strconv.ParseUint(m[6], 10, 64)
			if timers > 65536 || elapsed > 600000 || m[2] == "false" && m[3] != "false" || m[4] == "false" && timers != 0 || m[4] == "true" && m[1] != "timer-join" && m[1] != "complete" {
				return nil
			}
		} else {
			m := teardownPattern.FindStringSubmatch(line)
			if m == nil || m[2] == "false" && m[3] == "true" || m[4] == "true" && (m[1] != "complete" || m[2] != "true") || m[1] == "complete" && (m[2] != "true" || m[4] != "true") || m[5] == "false" && m[6] == "true" {
				return nil
			}
		}
		records = append(records, line)
	}
	return records
}
func CaseFixtureDiagnostics(pkg, test, raw string) []string {
	if pkg != IntegrationPackage || len(raw) > 4096 {
		return nil
	}
	if test == publicPTYCase {
		return publicPTYMarkers(raw, false)
	}
	prefix := ""
	switch test {
	case "TestP02OpenSSHBoundary/managed-subprocess-cancel":
		prefix = "P02_FIXTURE source=managed-wrapper "
	case "TestP03ProcessCleanup/channel-close/pty", "TestP03ProcessCleanup/target-stop/pty", "TestP03ProcessCleanup/connection-drop/pty":
		prefix = "P03_FIXTURE source=activity-events "
	default:
		return nil
	}
	count := strings.Count(raw, "P02_FIXTURE ") + strings.Count(raw, "P03_FIXTURE ")
	records := FixtureDiagnostics(raw)
	if count > 0 && (count != 1 || len(records) != 1 || !strings.HasPrefix(records[0], prefix)) {
		return nil
	}
	if test == "TestP03ProcessCleanup/target-stop/pty" || test == "TestP03ProcessCleanup/connection-drop/pty" {
		extraCount := strings.Count(raw, "P03_STOP ") + strings.Count(raw, "P03_TEARDOWN ")
		extra := StopDiagnostics(raw)
		if len(extra) != extraCount {
			return nil
		}
		records = append(records, extra...)
	} else if strings.Contains(raw, "P03_STOP ") || strings.Contains(raw, "P03_TEARDOWN ") {
		return nil
	}
	return records
}
func CompleteCaseFixtureDiagnostics(pkg, test string, records []string) bool {
	if pkg == IntegrationPackage && test == publicPTYCase {
		return len(records) > 0 && validPublicPTYMarkers(records)
	}
	parsed := CaseFixtureDiagnostics(pkg, test, strings.Join(records, "\n"))
	if len(parsed) != len(records) {
		return false
	}
	if test == "TestP03ProcessCleanup/target-stop/pty" || test == "TestP03ProcessCleanup/connection-drop/pty" {
		return len(records) == 3 && len(FixtureDiagnostics(strings.Join(records, "\n"))) == 1 && len(StopDiagnostics(strings.Join(records, "\n"))) == 2
	}
	return len(records) == 1
}

// BoundFixtureDiagnostics consumes only checker-authored, case-bound records.
func BoundFixtureDiagnostics(raw string, failed []string) []string {
	if len(raw) > 65536 || len(failed) > 16 {
		return nil
	}
	byCase := map[string][]string{}
	var order []string
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "FIXTURE_BOUND package="+IntegrationPackage+" case=") {
			continue
		}
		rest := strings.TrimPrefix(line, "FIXTURE_BOUND package="+IntegrationPackage+" case=")
		test, marker, ok := strings.Cut(rest, " ")
		if !ok {
			return nil
		}
		allowed := false
		for _, f := range failed {
			if f == test {
				allowed = true
			}
		}
		if !allowed {
			return nil
		}
		parsed := CaseFixtureDiagnostics(IntegrationPackage, test, marker)
		if len(parsed) != 1 {
			return nil
		}
		if len(byCase[test]) == 0 {
			order = append(order, test)
		}
		if len(byCase[test]) >= fixtureMarkerLimit(IntegrationPackage, test) {
			return nil
		}
		byCase[test] = append(byCase[test], marker)
	}
	var records []string
	for _, test := range order {
		if !CompleteCaseFixtureDiagnostics(IntegrationPackage, test, byCase[test]) {
			return nil
		}
		records = append(records, byCase[test]...)
	}
	return records
}

var downloadPattern = regexp.MustCompile(`^P04_DOWNLOAD stage=(fixture-setup|public-build|invitation-write|host-start|host-ready|root-open-legacy|root-open-control|intent|source-stat|destination-open|root-open|relative-open|leaf-open|temp-create|read-write|end-size|source-stat-after|source-close|cancel|sync|write-sync|verify|temp-stat|publish-rename|post-read|cleanup|complete|public-child|unknown) code_source=(unknown|ntstatus|os-code) code_available=(true|false) code=([0-9]{1,10}) result_available=(true|false) bytes=([0-9]{1,10}) completed=(true|false) cleanup_refused=(true|false) created=(true|false) before_publish=(true|false) second_stat=(true|false) child_available=(true|false) child_code=(-1|[0-9]{1,10}) public_failed=(true|false)(?: error_present=(true|false))?$`)

// DownloadDiagnostics accepts only fixed test observations, with no raw error or payload.
func DownloadDiagnostics(raw string) []string {
	var records []string
	for _, line := range strings.Split(raw, "\n") {
		if at := strings.Index(line, "P04_COMPILED "); at >= 0 {
			marker := strings.TrimSpace(line[at:])
			observation := strings.TrimPrefix(marker, "P04_COMPILED ") + "\n"
			if _, e := ParseCompiledObservation(observation); e == nil && len(records) < 32 {
				records = append(records, marker)
			}
			continue
		}
		at := strings.Index(line, "P04_DOWNLOAD ")
		if at < 0 {
			at = strings.Index(line, "P04_ROOT ")
		}
		if at < 0 {
			at = strings.Index(line, "P04_DOS ")
		}
		if at < 0 {
			at = strings.Index(line, "P04_CLEANUP ")
		}
		if at < 0 {
			continue
		}
		line = strings.TrimSpace(line[at:])
		if regexp.MustCompile(`^P04_CLEANUP source_closed=(true|false) replacement_kept=(true|false) original_removed=(true|false) entries=([0-3])$`).MatchString(line) {
			if len(records) < 32 {
				records = append(records, line)
			}
			continue
		}
		if regexp.MustCompile(`^P04_ROOT components=([1-9]|[1-4][0-9]|50) reparse=([0-9]|[1-4][0-9]|50) unknown=([0-9]|[1-4][0-9]|50)$`).MatchString(line) {
			if len(records) < 32 {
				records = append(records, line)
			}
			continue
		}
		if m := regexp.MustCompile(`^P04_DOS query_available=(true|false) target_device=(true|false) code=([0-9]{1,10})$`).FindStringSubmatch(line); m != nil {
			n, e := strconv.ParseUint(m[3], 10, 64)
			if e == nil && n <= 4294967295 && !(m[1] == "false" && m[2] == "true") && len(records) < 32 {
				records = append(records, line)
			}
			continue
		}
		m := downloadPattern.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		good := true
		for _, i := range []int{4, 6, 13} {
			if m[i] == "-1" {
				continue
			}
			n, e := strconv.ParseUint(m[i], 10, 64)
			if e != nil || n > 4294967295 {
				good = false
			}
		}
		if (m[3] == "true") != (m[2] != "unknown") || m[3] == "false" && m[4] != "0" || m[12] == "false" && m[13] != "-1" {
			good = false
		}
		if good && len(records) < 32 {
			records = append(records, line)
		}
	}
	return records
}

// CompiledObservation is the fixed synthetic local schema emitted by actual
// public assets. It is never a platform DTO. Version and role are closed enums.
type CompiledObservation struct {
	Version uint8
	Role    uint8
	Phase   uint8
	Target  session.TargetLocalDiagnostics
}

const CompiledObservationPrefix = "SYT_SYNTHETIC_LOCAL "
const CompiledObservationMaxSize = 8192

// ParseCompiledObservation rejects unknown/duplicate fields and invalid enum,
// availability, cardinality and size combinations. Callers additionally bind
// role/order/cardinality to the selected case and frozen source/assets.
func ParseCompiledObservation(raw string) (CompiledObservation, error) {
	var v CompiledObservation
	if len(raw) > CompiledObservationMaxSize || !strings.HasPrefix(raw, CompiledObservationPrefix) || !strings.HasSuffix(raw, "\n") {
		return v, fmt.Errorf("invalid local observation")
	}
	body := []byte(strings.TrimSuffix(strings.TrimPrefix(raw, CompiledObservationPrefix), "\n"))
	if CheckJSON(body) != nil {
		return v, fmt.Errorf("invalid local observation")
	}
	// Requiring every field also rejects omitted zero values: re-encoding must be
	// byte-for-byte canonical, with no whitespace, duplicate or unknown keys.
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&v) != nil {
		return v, fmt.Errorf("invalid local observation")
	}
	canonical, e := json.Marshal(v)
	if e != nil || !bytes.Equal(body, canonical) || v.Version != 1 {
		return v, fmt.Errorf("invalid local observation")
	}
	// The compiled host is the only product role; helpers use standard OpenSSH.
	if v.Role == 1 {
		if v.Phase > 2 {
			return v, fmt.Errorf("invalid local observation")
		}
		for _, t := range []session.TargetTransportDiagnostics{v.Target.Current, v.Target.Last} {
			if !t.Available {
				if t.Active || t.Transport != (protocol.LocalDiagnostics{}) {
					return v, fmt.Errorf("invalid local observation")
				}
				continue
			}
			if t.Generation == 0 || t.Active == t.Transport.Closed || t.Transport.FirstOrigin > protocol.OriginLocalClose || t.Transport.SelectedCause > protocol.CauseInternal || t.Transport.Streams > 65536 || t.Transport.Pending > 65536 || t.Transport.CancelledOpen > 65536 || uint64(t.Transport.Pending)+uint64(t.Transport.CancelledOpen) > 65536 || t.Transport.ControlDepth > 65536 {
				return v, fmt.Errorf("invalid local observation")
			}
			if t.Transport.InboundBuffered > 4<<30 || t.Transport.OutboundBuffered > 4<<30 || t.Transport.QueuedWindow > 65536*(256<<10) || t.Transport.SendCredit > 65536*(256<<10) || t.Transport.ReceiveCredit > 65536*(256<<10) || !t.Transport.PingOutstanding && t.Transport.PingAge.Available {
				return v, fmt.Errorf("invalid local observation")
			}
			if t.Transport.PingAge.Duration < 0 || !t.Transport.PingAge.Available && t.Transport.PingAge.Duration != 0 {
				return v, fmt.Errorf("invalid local observation")
			}
			for _, c := range t.Transport.Controls {
				for _, age := range []protocol.DiagnosticAge{c.QueuedAge, c.WrittenAge, c.ReceivedAge} {
					if age.Duration < 0 || !age.Available && age.Duration != 0 {
						return v, fmt.Errorf("invalid local observation")
					}
				}
			}
		}
		if v.Target.Last.Active || v.Target.Last.Available && !v.Target.Last.Transport.Closed || v.Target.Last.Generation > v.Target.Current.Generation {
			return v, fmt.Errorf("invalid local observation")
		}
	} else {
		return v, fmt.Errorf("invalid local observation")
	}
	return v, nil
}

// CompiledObservationSet requires the complete actual public-case process set:
// exactly the compiled host's initial, active and retired observations, in
// order, each with its required target availability.
func CompiledObservationSet(raw []string) error {
	if len(raw) != 3 {
		return fmt.Errorf("incomplete local observations")
	}
	for i, line := range raw {
		v, e := ParseCompiledObservation(line)
		if e != nil {
			return e
		}
		// Helpers use standard OpenSSH: only compiled host records exist.
		if v.Role != 1 {
			return fmt.Errorf("local observation role")
		}
		if int(v.Phase) != i {
			return fmt.Errorf("local observation order")
		}
		if v.Phase == 0 && (v.Target.Current.Available || v.Target.Last.Available) || v.Phase == 1 && !v.Target.Current.Available || v.Phase == 2 && !v.Target.Last.Available {
			return fmt.Errorf("local observation availability")
		}
	}
	return nil
}

// CheckCompiledPublicMarkers is strict, unlike the bounded diagnostic sanitizer.
// It refuses partial or secret-bearing sets rather than silently dropping fields.
func CheckCompiledPublicMarkers(raw string) error {
	var records []string
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "P04_COMPILED ") {
			record := strings.TrimPrefix(line, "P04_COMPILED ") + "\n"
			if _, e := ParseCompiledObservation(record); e != nil {
				return e
			}
			records = append(records, record)
		}
	}
	return CompiledObservationSet(records)
}

// NativeFailure exposes only the closed identity of the first validated native
// fail event and optional scalar observations from that exact running case.
// Its error text and unwrap chain retain the validator's existing semantics.
// It says nothing about unread suffix events or unobserved failure causes.
// Activity assertion stages are reported only from actual failed branches.
type NativeFailure struct {
	packageName, caseName string
	markers               []string
	cause                 error
}

func (f *NativeFailure) Error() string { return f.cause.Error() }
func (f *NativeFailure) Unwrap() error { return f.cause }

// Evidence returns local synthetic evidence with explicit identity availability.
// Missing observations stay absent; an unavailable value is never made available.
func (f *NativeFailure) Evidence() string {
	if !closedNativeCase(f.packageName, f.caseName) {
		return ""
	}
	out := "native failure identity_available=true package=" + f.packageName + " case=" + f.caseName
	if validNativeMarkers(f.caseName, f.markers) && len(f.markers) > 0 {
		out += "; " + strings.Join(f.markers, "; ")
	}
	return out
}

func closedNativeCase(pkg, test string) bool {
	if pkg != "github.com/ZaneL1u/share-your-terminal/tests/native" {
		return false
	}
	switch test {
	case "TestP04NativeActivityClosure",
		"TestP04NativeActivityClosure/actual-exec-exact-streams-duration-terminal",
		"TestP04NativeActivityClosure/actual-pty-resize-cancel-store-join":
		return true
	}
	return false
}

// nativeCaseMarkers accepts only the activity fixture's fixed scalar markers.
// The retired native downloader's cases are gone, so no other closed native
// case emits markers and any marker there is refused.
func nativeCaseMarkers(test, raw string) []string {
	if test == nativeActivityCase {
		return nativeActivityMarkers(raw)
	}
	return nil
}

func validNativeMarkers(test string, records []string) bool {
	if test == nativeActivityCase {
		return validActivityMarkers(records)
	}
	return len(records) == 0
}

const nativeActivityCase = "TestP04NativeActivityClosure/actual-pty-resize-cancel-store-join"

// Nine actual fixture branches emit at most enter and reached (or failed).
// A prefix without a failed record is still useful when Go fails externally.
var activityStages = []string{"runner-create", "start", "ready-read", "resize", "join-budget", "cancelled-result", "cleanup", "terminal-meaning", "terminal-absent"}
var activityPattern = regexp.MustCompile(`^P04_ACTIVITY stage=([a-z-]+) state=(enter|reached|failed) observed_available=(true|false) observed=(true|false)$`)
var activityLogPrefix = regexp.MustCompile(`^[ \t]*activity_test\.go:[0-9]{1,6}: `)

func nativeActivityMarkers(raw string) []string {
	if len(raw) > 4096 {
		return nil
	}
	var records []string
	for _, line := range strings.Split(raw, "\n") {
		if !strings.Contains(line, "P04_ACTIVITY") && !strings.Contains(line, "P04_DOWNLOAD") && !strings.Contains(line, "P04_CLEANUP") {
			continue
		}
		line = activityLogPrefix.ReplaceAllString(line, "")
		if activityPattern.FindStringSubmatch(line) == nil {
			return nil
		}
		records = append(records, line)
	}
	return records
}
func validActivityMarkers(records []string) bool {
	if len(records) > 2*len(activityStages) {
		return false
	}
	for i, record := range records {
		m := activityPattern.FindStringSubmatch(record)
		if m == nil || m[1] != activityStages[i/2] {
			return false
		}
		if i%2 == 0 {
			if m[2] != "enter" || m[3] != "false" || m[4] != "false" {
				return false
			}
		} else {
			if m[3] != "true" || (m[2] == "reached" && m[4] != "true") || (m[2] == "failed" && (m[4] != "false" || i != len(records)-1)) || m[2] == "enter" {
				return false
			}
		}
	}
	return true
}

// The ordinary public PTY case has ten actual branches. These observations are
// an optional ordered prefix before the first Go fail, never a success proof.
const publicPTYCase = "TestP04ActivityE2E/real-pty-resize-cancel-closure"

var publicPTYStages = []string{"open", "pty", "input", "start", "send", "ready", "resize", "close-wait", "store-terminal", "stream-meaning"}
var publicPTYPattern = regexp.MustCompile(`^P04_PUBLIC_PTY source=public-pty stage=([a-z-]+) state=(enter|reached|failed) observed_available=(true|false) observed=(true|false) reason=(none|ready-exit|ready-budget|terminal-meaning|terminal-budget|stream-association|stream-absent)$`)
var publicPTYLogPrefix = regexp.MustCompile(`^[ \t]*activity_e2e_test\.go:[1-9][0-9]{0,5}: `)

func fixtureMarkerLimit(pkg, test string) int {
	if pkg == IntegrationPackage && test == publicPTYCase {
		return 2 * len(publicPTYStages)
	}
	return 3
}
func publicPTYMarkers(raw string, requireSource bool) []string {
	if len(raw) > 4096 {
		return nil
	}
	var records []string
	for _, line := range strings.Split(raw, "\n") {
		if line == "" {
			continue
		}
		if requireSource && !publicPTYLogPrefix.MatchString(line) {
			return nil
		}
		line = publicPTYLogPrefix.ReplaceAllString(line, "")
		m := publicPTYPattern.FindStringSubmatch(line)
		if m == nil {
			return nil
		}
		known := false
		for _, stage := range publicPTYStages {
			known = known || m[1] == stage
		}
		if !known || !validPublicPTYReason(m) || m[2] == "enter" && (m[3] != "false" || m[4] != "false") || m[2] != "enter" && (m[3] != "true" || (m[2] == "reached") != (m[4] == "true")) {
			return nil
		}
		records = append(records, line)
	}
	return records
}
func validPublicPTYMarkers(records []string) bool {
	if len(records) > 2*len(publicPTYStages) {
		return false
	}
	for i, record := range records {
		m := publicPTYPattern.FindStringSubmatch(record)
		if m == nil || m[1] != publicPTYStages[i/2] || !validPublicPTYReason(m) {
			return false
		}
		if i%2 == 0 {
			if m[2] != "enter" || m[3] != "false" || m[4] != "false" {
				return false
			}
		} else if m[3] != "true" || m[2] == "enter" || (m[2] == "reached") != (m[4] == "true") || m[2] == "failed" && i != len(records)-1 {
			return false
		}
	}
	return true
}

// Reason identifies only the corresponding executed assertion branch; every
// other record uses none. These codes are unrelated to arbitrary error text.
func validPublicPTYReason(m []string) bool {
	if m[2] != "failed" {
		return m[5] == "none"
	}
	switch m[1] {
	case "ready":
		return m[5] == "ready-exit" || m[5] == "ready-budget"
	case "store-terminal":
		return m[5] == "terminal-meaning" || m[5] == "terminal-budget"
	case "stream-meaning":
		return m[5] == "stream-association" || m[5] == "stream-absent"
	default:
		return m[5] == "none"
	}
}
