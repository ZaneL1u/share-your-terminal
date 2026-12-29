// Package result defines the canonical phase registry and validated result
// envelope and strict Go event validator shared by the checker and native
// orchestrator; native suites use the same validator rather than a second engine.
package result

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const E2EPackage = "github.com/ZaneL1u/share-your-terminal/tests/e2e"

const ContractPackage = "github.com/ZaneL1u/share-your-terminal/tests/contract"
const BootstrapPackage = "github.com/ZaneL1u/share-your-terminal/tests/bootstrap"
const NativePackage = "github.com/ZaneL1u/share-your-terminal/tests/native"
const IntegrationPackage = "github.com/ZaneL1u/share-your-terminal/tests/integration"

type Result struct {
	SchemaVersion int                 `json:"schema_version"`
	Phase         string              `json:"phase"`
	Passed        bool                `json:"passed"`
	Cases         map[string][]string `json:"cases"`
}

func Registry(phase string) map[string][]string {
	switch phase {
	case "P07":
		return P07Registry()
	case "P06":
		return map[string][]string{E2EPackage: {"TestP06SafeDisplay", "TestP06ScrollState", "TestP06StopUnderLoad", "TestP06TerminalProfiles"}, IntegrationPackage: {"TestP06MetricsBoundary"}}
	case "P05":
		return map[string][]string{BootstrapPackage: {"TestP05BootstrapTrust", "TestP05Consent", "TestP05CacheLease", "TestP05TestPublisherGuard"}, NativePackage: {"TestP05NativeOneLine"}}
	case "P01":
		return map[string][]string{ContractPackage: {"TestP01ConfigPrecedence", "TestP01ConfigCommitBoundary", "TestP01BudgetCancellation", "TestP01ConsentRequired"}}
	case "P04":
		return map[string][]string{IntegrationPackage: {"TestP04SFTPTransfer", "TestP04DownloadConfinement", "TestP04ActivityE2E", "TestP04BoundedObserver", "TestP04InterruptedWrite"}}
	case "P03":
		return map[string][]string{IntegrationPackage: {"TestP03ExactExec", "TestP03ProcessCleanup", "TestP03NoReplay", "TestP03ActivityProducer", "TestP03RawOutput"}}
	case "P02":
		return map[string][]string{IntegrationPackage: {"TestP02InvitationEpoch", "TestP02RecoveryPossession", "TestP02OpenSSHBoundary", "TestP02RelayFlowControl", "TestP02TargetLocalDiagnostics"}, ContractPackage: {"TestP02AdminDTO"}}
	}
	return nil
}
func Validate(r Result, phase string) error {
	registry := Registry(phase)
	bad := errors.New("canonical result incomplete")
	if registry == nil || r.SchemaVersion != 1 || r.Phase != phase || !r.Passed || len(r.Cases) != len(registry) {
		return bad
	}
	return ValidateCaseNames(r.Cases, registry)
}

// ValidateCaseNames shares closed-root/subcase evidence validation with native
// supplemental suites. Every root and observed subcase must be sorted and unique.
func ValidateCaseNames(casesByPackage map[string][]string, registry map[string][]string) error {
	bad := errors.New("canonical result incomplete")
	if len(casesByPackage) != len(registry) || len(registry) == 0 {
		return bad
	}
	for pkg, required := range registry {
		cases, ok := casesByPackage[pkg]
		if !ok {
			return bad
		}
		seen := map[string]bool{}
		previous := ""
		for _, name := range cases {
			if name <= previous || seen[name] {
				return bad
			}
			previous = name
			seen[name] = true
			top, _, _ := strings.Cut(name, "/")
			allowed := false
			for _, req := range required {
				if req == top {
					allowed = true
				}
			}
			if !allowed {
				return bad
			}
		}
		for _, name := range required {
			if !seen[name] {
				return bad
			}
		}
	}
	return ValidateP07Subcases(casesByPackage, registry)
}

// P05Failure contains only closed diagnostic values, never test output or errors.
// It cannot replace the canonical result or establish acceptance.
// P05NoTTY records only scalar comparisons against the fixed refusal contract.
type P05NoTTY struct {
	InitializerMarked    bool   `json:"initializer_marked"`
	BootstrapRequested   bool   `json:"bootstrap_requested"`
	ManifestRequested    bool   `json:"manifest_requested"`
	SignatureRequested   bool   `json:"signature_requested"`
	Exit                 string `json:"exit"`
	StdoutEmpty          bool   `json:"stdout_empty"`
	StderrEmpty          bool   `json:"stderr_empty"`
	StderrExact          bool   `json:"stderr_exact"`
	StderrRefusalPresent bool   `json:"stderr_refusal_present"`
	StderrShape          string `json:"stderr_shape"`
}
type P05Lifecycle struct {
	Stage string `json:"stage"`
}

type P05Terminal struct {
	Stage           string `json:"stage"`
	PromptSeen      bool   `json:"prompt_seen"`
	InputSent       bool   `json:"input_sent"`
	ResultAvailable bool   `json:"result_available"`
	HasExit         bool   `json:"has_exit"`
	Exit            string `json:"exit"`
	RefusalPresent  bool   `json:"refusal_present"`
	ZhPromptPresent bool   `json:"zh_prompt_present"`
	Timeout         bool   `json:"timeout"`
}

// P05Concurrent retains only closed observations from an actual failed cache-launch case.
type P05Concurrent struct {
	Stage         string `json:"stage"`
	Completed     string `json:"completed"`
	FirstExit     string `json:"first_exit"`
	FirstCode     string `json:"first_code"`
	FirstStdout   string `json:"first_stdout"`
	FirstStderr   string `json:"first_stderr"`
	SecondExit    string `json:"second_exit"`
	SecondCode    string `json:"second_code"`
	SecondStdout  string `json:"second_stdout"`
	SecondStderr  string `json:"second_stderr"`
	Timeout       bool   `json:"timeout"`
	DownloadDelta string `json:"download_delta"`
	Cleanup       bool   `json:"cleanup"`
}
type P05Failure struct {
	Concurrent    *P05Concurrent `json:"concurrent,omitempty"`
	Terminal      *P05Terminal   `json:"terminal,omitempty"`
	Lifecycle     *P05Lifecycle  `json:"lifecycle,omitempty"`
	NoTTY         *P05NoTTY      `json:"no_tty,omitempty"`
	SchemaVersion int            `json:"schema_version"`
	Phase         string         `json:"phase"`
	Passed        bool           `json:"passed"`
	Package       string         `json:"package"`
	Category      string         `json:"category"`
	RootAvailable bool           `json:"root_available"`
	Root          string         `json:"root"`
	CaseAvailable bool           `json:"case_available"`
	Case          string         `json:"case"`
}

const P05FailurePrefix = "SYT_P05_FAILURE="
const p05FailureLimit = 2048

func P05Unavailable() P05Failure {
	return P05Failure{SchemaVersion: 1, Phase: "P05", Package: "unavailable", Category: "unavailable"}
}
func p05DiagnosticRoots(pkg string) []string {
	switch pkg {
	case "bootstrap":
		return Registry("P05")[BootstrapPackage]
	case "native":
		return Registry("P05")[NativePackage]
	}
	return nil
}

// P05FailureCase accepts an exact authored path. Unknown children never become
// diagnostic fields; callers can independently retain the closed known root.
func P05FailureCase(pkg, name string) bool {
	for _, root := range p05DiagnosticRoots(pkg) {
		if name == root {
			return true
		}
	}
	if pkg == "native" {
		base := "TestP05NativeOneLine/local-console-contract"
		if name == base {
			return true
		}
		for _, sub := range []string{"empty", "EOF", "cancel", "No", "Yes", "Chinese-Yes", "non-key-pending-context-cancel", "unsupported-Unicode", "input-bound", "escape", "nonTTY-denied"} {
			if name == base+"/"+sub {
				return true
			}
		}
		for _, shell := range []string{"sh", "powershell.exe", "pwsh.exe"} {
			for _, suffix := range []string{"malicious-script-not-executed", "native-verifier-policy-fail-closed", "concurrent-cold-download-once", "cache-link-replacement-refused", "no-tty-exact-refusal", "headless-version-exact-result", "cached-version-no-redownload", "ephemeral-parent-wait-cleanup", "explicit-yes-SSH-stop-reconnect-no-replay", "real-terminal-consent", "native-result-contract"} {
				base := "TestP05NativeOneLine/" + shell + "-" + suffix
				if name == base {
					return true
				}
				if suffix == "native-result-contract" {
					for _, entry := range []string{"trusted", "local"} {
						for _, sub := range []string{"completed-0", "completed-3", "completed-19", "progress-handoff", "reject-non-executable", "reject-fetch", "reject-signature", "reject-verifier-unavailable", "reject-no-result-script", "reject-cleanup"} {
							if name == base+"/"+entry+"-"+sub {
								return true
							}
						}
					}
				}
				if suffix == "real-terminal-consent" {
					for _, child := range []string{"en-default-No", "zh-CN-empty", "en-EOF", "zh-CN-cancel", "en-Yes", "zh-CN-Yes"} {
						if name == base+"/"+child {
							return true
						}
					}
				}
			}
		}
	}
	if pkg == "bootstrap" {
		base := "TestP05CacheLease/reverify-and-active-cleanup"
		if name == base {
			return true
		}
		for _, step := range []string{"root-create", "acquire-cold", "acquire-warm", "warm-reuse", "clean-active", "active-retained", "close-first", "close-second", "clean-inactive", "inactive-removed", "acquire-republish", "close-republish", "tamper-write", "tamper-rejected"} {
			path := base + "/" + step
			if name == path {
				return true
			}
			for _, class := range []string{"trust", "path", "busy", "cleanup", "cancelled", "deadline", "permission", "not-exist", "other"} {
				if name == path+"/error-"+class {
					return true
				}
			}
		}
	}
	return false
}
func ValidateP05Failure(d P05Failure) error {
	bad := errors.New("P05 diagnostic unavailable")
	if d.SchemaVersion != 1 || d.Phase != "P05" || d.Passed {
		return bad
	}
	switch d.Package {
	case "bootstrap", "native", "unavailable":
	default:
		return bad
	}
	switch d.Category {
	case "test-failed", "test-skipped", "event-invalid", "event-incomplete", "execution-timeout", "execution-cancelled", "execution-start-failed", "execution-failed", "unavailable":
	default:
		return bad
	}
	if d.RootAvailable {
		found := false
		for _, root := range p05DiagnosticRoots(d.Package) {
			if d.Root == root {
				found = true
			}
		}
		if !found || (d.Category != "test-failed" && d.Category != "test-skipped") {
			return bad
		}
	} else if d.Root != "" || d.CaseAvailable {
		return bad
	}
	if d.CaseAvailable {
		if !P05FailureCase(d.Package, d.Case) || strings.SplitN(d.Case, "/", 2)[0] != d.Root {
			return bad
		}
	} else if d.Case != "" {
		return bad
	}
	if d.Package == "unavailable" && (d.RootAvailable || d.CaseAvailable) {
		return bad
	}
	if d.NoTTY != nil {
		if d.Package != "native" || d.Category != "test-failed" || !d.CaseAvailable || !P05NoTTYCase(d.Case) || validateP05NoTTY(*d.NoTTY) != nil {
			return bad
		}
	}
	if d.Lifecycle != nil {
		if d.Package != "native" || d.Category != "test-failed" || !d.CaseAvailable || !P05LifecycleCase(d.Case) || !P05LifecycleStage(d.Lifecycle.Stage) {
			return bad
		}
	}
	if d.Terminal != nil {
		if d.Package != "native" || d.Category != "test-failed" || !d.CaseAvailable || !P05TerminalCase(d.Case) || validateP05Terminal(*d.Terminal) != nil {
			return bad
		}
	}
	if d.Concurrent != nil {
		if d.Package != "native" || d.Category != "test-failed" || !d.CaseAvailable || !P05ConcurrentCase(d.Case) || validateP05Concurrent(*d.Concurrent) != nil {
			return bad
		}
	}
	if d.Category == "unavailable" && (d.Package != "unavailable" || d.RootAvailable || d.CaseAvailable) {
		return bad
	}
	return nil
}
func EncodeP05Failure(d P05Failure) string {
	if ValidateP05Failure(d) != nil {
		d = P05Unavailable()
	}
	b, _ := json.Marshal(d)
	return P05FailurePrefix + base64.StdEncoding.EncodeToString(b)
}

// DecodeP05Failure accepts one complete bounded marker amid discarded command
// output. Duplicate, prefixed, malformed or oversized markers are unavailable.
func DecodeP05Failure(raw []byte) P05Failure {
	unavailable := P05Unavailable()
	if len(raw) > 1<<20 {
		return unavailable
	}
	marker := ""
	count := 0
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if !strings.Contains(line, P05FailurePrefix) {
			continue
		}
		count++
		if i == len(lines)-1 || count != 1 || !strings.HasPrefix(line, P05FailurePrefix) || len(line) > p05FailureLimit {
			return unavailable
		}
		marker = strings.TrimPrefix(line, P05FailurePrefix)
	}
	if count != 1 {
		return unavailable
	}
	b, e := base64.StdEncoding.Strict().DecodeString(marker)
	if e != nil || CheckJSON(b) != nil {
		return unavailable
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || (len(fields) < 9 || len(fields) > 13) {
		return unavailable
	}
	for _, key := range []string{"schema_version", "phase", "passed", "package", "category", "root_available", "root", "case_available", "case"} {
		if _, ok := fields[key]; !ok {
			return unavailable
		}
	}
	for _, key := range []string{"passed", "root_available", "case_available"} {
		value := bytes.TrimSpace(fields[key])
		if !bytes.Equal(value, []byte("true")) && !bytes.Equal(value, []byte("false")) {
			return unavailable
		}
	}
	if value, ok := fields["no_tty"]; ok {
		var observation map[string]json.RawMessage
		if json.Unmarshal(value, &observation) != nil || len(observation) != 10 {
			return unavailable
		}
		for _, key := range []string{"stdout_empty", "stderr_empty", "stderr_exact", "stderr_refusal_present", "initializer_marked", "bootstrap_requested", "manifest_requested", "signature_requested"} {
			value := bytes.TrimSpace(observation[key])
			if !bytes.Equal(value, []byte("true")) && !bytes.Equal(value, []byte("false")) {
				return unavailable
			}
		}
		if _, ok := observation["stderr_shape"]; !ok {
			return unavailable
		}
		if _, ok := observation["exit"]; !ok {
			return unavailable
		}
	}
	if value, ok := fields["lifecycle"]; ok {
		var lifecycle map[string]json.RawMessage
		if json.Unmarshal(value, &lifecycle) != nil || len(lifecycle) != 1 {
			return unavailable
		}
		var stage string
		if json.Unmarshal(lifecycle["stage"], &stage) != nil || !P05LifecycleStage(stage) {
			return unavailable
		}
	}
	if value, ok := fields["terminal"]; ok {
		var observation map[string]json.RawMessage
		if json.Unmarshal(value, &observation) != nil || len(observation) != 9 {
			return unavailable
		}
		for _, key := range []string{"prompt_seen", "input_sent", "result_available", "has_exit", "refusal_present", "zh_prompt_present", "timeout"} {
			v := bytes.TrimSpace(observation[key])
			if !bytes.Equal(v, []byte("true")) && !bytes.Equal(v, []byte("false")) {
				return unavailable
			}
		}
		for _, key := range []string{"stage", "exit"} {
			var v string
			if json.Unmarshal(observation[key], &v) != nil || v == "" {
				return unavailable
			}
		}
	}
	if value, ok := fields["concurrent"]; ok {
		var observation map[string]json.RawMessage
		if json.Unmarshal(value, &observation) != nil || len(observation) != 13 {
			return unavailable
		}
		for _, key := range []string{"timeout", "cleanup"} {
			v := bytes.TrimSpace(observation[key])
			if !bytes.Equal(v, []byte("true")) && !bytes.Equal(v, []byte("false")) {
				return unavailable
			}
		}
		for _, key := range []string{"stage", "completed", "first_exit", "first_code", "first_stdout", "first_stderr", "second_exit", "second_code", "second_stdout", "second_stderr", "download_delta"} {
			var value string
			if json.Unmarshal(observation[key], &value) != nil || value == "" {
				return unavailable
			}
		}
	}
	var d P05Failure
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	var extra any
	if decoder.Decode(&d) != nil || decoder.Decode(&extra) != io.EOF || ValidateP05Failure(d) != nil {
		return unavailable
	}
	return d
}

func P05NoTTYCase(name string) bool {
	for _, shell := range []string{"sh", "powershell.exe", "pwsh.exe"} {
		if name == "TestP05NativeOneLine/"+shell+"-no-tty-exact-refusal" {
			return true
		}
	}
	return false
}
func validateP05NoTTY(v P05NoTTY) error {
	switch v.StderrShape {
	case "exact", "exact-refusal-plus-progress-clixml", "exact-refusal-plus-nonprogress-clixml", "altered-or-duplicate-refusal", "invalid-clixml", "arbitrary-extra":
	default:
		return errors.New("P05 observation unavailable")
	}
	if (v.StderrShape == "exact") != v.StderrExact || strings.HasPrefix(v.StderrShape, "exact-refusal-plus-") && (!v.StderrRefusalPresent || v.StderrEmpty) {
		return errors.New("P05 observation unavailable")
	}

	switch v.Exit {
	case "expected3", "zero", "other-nonzero", "unavailable":
	default:
		return errors.New("P05 observation unavailable")
	}
	if v.StderrExact && (!v.StderrRefusalPresent || v.StderrEmpty) || v.StderrEmpty && v.StderrRefusalPresent {
		return errors.New("P05 observation unavailable")
	}
	// A failed assertion cannot simultaneously satisfy the three exact predicates.
	if v.Exit == "expected3" && v.StdoutEmpty && v.StderrExact {
		return errors.New("P05 observation unavailable")
	}
	return nil
}

var p05NoTTYOutput = regexp.MustCompile(`^[ \t]*bootstrap_test\.go:[0-9]{1,6}: P05_NO_TTY exit=(expected3|zero|other-nonzero|unavailable) stdout_empty=(true|false) stderr_empty=(true|false) stderr_exact=(true|false) stderr_refusal_present=(true|false) initializer_marked=(true|false) bootstrap_requested=(true|false) manifest_requested=(true|false) signature_requested=(true|false) stderr_shape=(exact|exact-refusal-plus-progress-clixml|exact-refusal-plus-nonprogress-clixml|altered-or-duplicate-refusal|invalid-clixml|arbitrary-extra)\n$`)

// ParseP05NoTTYOutput accepts only one complete Go output record from the exact
// authored native case. Authoritative event validation remains the caller's gate.
func ParseP05NoTTYOutput(pkg, name, output string) *P05NoTTY {
	if pkg != NativePackage || !P05NoTTYCase(name) || len(output) > 512 {
		return nil
	}
	match := p05NoTTYOutput.FindStringSubmatch(output)
	if match == nil {
		return nil
	}
	v := P05NoTTY{Exit: match[1], StdoutEmpty: match[2] == "true", StderrEmpty: match[3] == "true", StderrExact: match[4] == "true", StderrRefusalPresent: match[5] == "true", InitializerMarked: match[6] == "true", BootstrapRequested: match[7] == "true", ManifestRequested: match[8] == "true", SignatureRequested: match[9] == "true", StderrShape: match[10]}
	if validateP05NoTTY(v) != nil {
		return nil
	}
	return &v
}

// ClassifyP05NoTTYStderr diagnoses synthetic fixture bytes only. It never
// normalizes output, changes an assertion, establishes progress origin or passes
// a gate. Raw bytes remain in memory and are never returned in diagnostics.
func ClassifyP05NoTTYStderr(raw []byte) string {
	const refusal = "share-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n"
	if len(raw) > 1<<20 {
		return "arbitrary-extra"
	}
	if bytes.Equal(raw, []byte(refusal)) {
		return "exact"
	}
	if bytes.Count(raw, []byte(refusal)) != 1 {
		return "altered-or-duplicate-refusal"
	}
	rest := bytes.Replace(raw, []byte(refusal), nil, 1)
	header := []byte("#< CLIXML\r\n")
	if !bytes.HasPrefix(rest, header) {
		header = []byte("#< CLIXML\n")
	}
	if !bytes.HasPrefix(rest, header) {
		return "arbitrary-extra"
	}
	decoder := xml.NewDecoder(bytes.NewReader(rest[len(header):]))
	count := 0
	var root *p05ProgressNode
	for {
		token, e := decoder.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			return "invalid-clixml"
		}
		switch token := token.(type) {
		case xml.CharData:
			if len(bytes.TrimSpace(token)) != 0 {
				return "invalid-clixml"
			}
		case xml.StartElement:
			if root != nil {
				return "invalid-clixml"
			}
			root, e = p05ReadProgressNode(decoder, token, 0, &count)
			if e != nil {
				return "invalid-clixml"
			}
		default:
			return "invalid-clixml"
		}
	}
	const namespace = "http://schemas.microsoft.com/powershell/2004/04"
	if root == nil || root.name.Space != namespace || root.name.Local != "Objs" || !p05ProgressAttrs(root, map[string]string{"Version": "1.1.0.1", "xmlns": namespace}) || strings.TrimSpace(root.text) != "" || len(root.children) == 0 {
		return "invalid-clixml"
	}
	refs := map[string]bool{}
	types := map[string]bool{}
	for _, object := range root.children {
		stream := object.attrs["S"]
		if stream != "progress" {
			if stream == "error" || stream == "Error" || stream == "warning" || stream == "verbose" || stream == "debug" || stream == "information" || stream == "output" {
				return "exact-refusal-plus-nonprogress-clixml"
			}
			return "invalid-clixml"
		}
		ref := object.attrs["RefId"]
		if object.name.Local != "Obj" || !p05Decimal(ref) || refs[ref] || !p05ProgressAttrs(object, map[string]string{"S": "progress", "RefId": ref}) || strings.TrimSpace(object.text) != "" || len(object.children) != 2 {
			return "invalid-clixml"
		}
		refs[ref] = true
		typeNode, ms := object.children[0], object.children[1]
		typeRef := typeNode.attrs["RefId"]
		if !p05Decimal(typeRef) || !p05ProgressAttrs(typeNode, map[string]string{"RefId": typeRef}) || strings.TrimSpace(typeNode.text) != "" {
			return "invalid-clixml"
		}
		switch typeNode.name.Local {
		case "TN":
			if types[typeRef] || len(typeNode.children) != 2 {
				return "invalid-clixml"
			}
			for i, name := range []string{"System.Management.Automation.PSCustomObject", "System.Object"} {
				if !p05ProgressLeaf(typeNode.children[i], "T", name, nil) {
					return "invalid-clixml"
				}
			}
			types[typeRef] = true
		case "TNRef":
			if !types[typeRef] || len(typeNode.children) != 0 {
				return "invalid-clixml"
			}
		default:
			return "invalid-clixml"
		}
		if ms.name.Local != "MS" || !p05ProgressAttrs(ms, nil) || strings.TrimSpace(ms.text) != "" || len(ms.children) != 2 {
			return "invalid-clixml"
		}
		source, record := ms.children[0], ms.children[1]
		if source.name.Local != "I64" || !p05ProgressAttrs(source, map[string]string{"N": "SourceId"}) || len(source.children) != 0 {
			return "invalid-clixml"
		}
		if _, e := strconv.ParseInt(source.text, 10, 64); e != nil {
			return "invalid-clixml"
		}
		if record.name.Local != "PR" || !p05ProgressAttrs(record, map[string]string{"N": "Record"}) || strings.TrimSpace(record.text) != "" || len(record.children) != 8 {
			return "invalid-clixml"
		}
		if !p05ValidProgressRecord(record) {
			return "invalid-clixml"
		}
	}
	return "exact-refusal-plus-progress-clixml"
}

type p05ProgressNode struct {
	name     xml.Name
	attrs    map[string]string
	text     string
	children []*p05ProgressNode
}

func p05ReadProgressNode(decoder *xml.Decoder, start xml.StartElement, depth int, count *int) (*p05ProgressNode, error) {
	*count++
	if depth > 8 || *count > 4096 || start.Name.Space != "http://schemas.microsoft.com/powershell/2004/04" {
		return nil, errors.New("invalid progress shape")
	}
	n := &p05ProgressNode{name: start.Name, attrs: map[string]string{}}
	for _, a := range start.Attr {
		if _, exists := n.attrs[a.Name.Local]; a.Name.Space != "" || exists {
			return nil, errors.New("invalid progress attributes")
		}
		n.attrs[a.Name.Local] = a.Value
	}
	for {
		token, e := decoder.Token()
		if e != nil {
			return nil, e
		}
		switch token := token.(type) {
		case xml.StartElement:
			child, e := p05ReadProgressNode(decoder, token, depth+1, count)
			if e != nil {
				return nil, e
			}
			n.children = append(n.children, child)
		case xml.EndElement:
			if token.Name != start.Name {
				return nil, errors.New("invalid progress end")
			}
			return n, nil
		case xml.CharData:
			n.text += string(token)
		default:
			return nil, errors.New("invalid progress token")
		}
	}
}
func p05ProgressAttrs(n *p05ProgressNode, want map[string]string) bool {
	if len(n.attrs) != len(want) {
		return false
	}
	for k, v := range want {
		if n.attrs[k] != v {
			return false
		}
	}
	return true
}
func p05Decimal(s string) bool {
	if s == "" || len(s) > 10 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func p05ProgressLeaf(n *p05ProgressNode, name, text string, attrs map[string]string) bool {
	return n.name.Local == name && len(n.children) == 0 && n.text == text && p05ProgressAttrs(n, attrs)
}
func p05ValidProgressRecord(n *p05ProgressNode) bool {
	if len(n.children) != 8 {
		return false
	}
	for i, name := range []string{"AV", "AI", "Nil", "PI", "PC", "T", "SR", "SD"} {
		c := n.children[i]
		if c.name.Local != name || len(c.children) != 0 || !p05ProgressAttrs(c, nil) {
			return false
		}
		switch name {
		case "AI", "PI", "PC", "SR":
			if _, e := strconv.ParseInt(c.text, 10, 32); e != nil {
				return false
			}
		case "Nil":
			if c.text != "" {
				return false
			}
		case "T":
			if c.text != "Processing" && c.text != "Completed" {
				return false
			}
		}
	}
	return true
}

func P05LifecycleCase(name string) bool {
	for _, shell := range []string{"sh", "powershell.exe", "pwsh.exe"} {
		if name == "TestP05NativeOneLine/"+shell+"-explicit-yes-SSH-stop-reconnect-no-replay" {
			return true
		}
	}
	return false
}
func P05LifecycleStage(stage string) bool {
	switch stage {
	case "invite", "host-start", "bundle-ready", "bundle-read", "cache-clean-active", "ssh-exact", "connection-ready", "long-exec-ready", "relay-stop", "unknown-result", "relay-restart", "reconnect", "authorization-retained", "no-replay", "stop-connection", "stop-signal", "stop-refusal", "parent-join", "bundle-cleanup", "cache-residue", "host-output", "fresh-invite", "fresh-host-start", "fresh-bundle-ready", "fresh-identity", "fresh-stop":
		return true
	}
	return false
}

var p05LifecycleOutput = regexp.MustCompile(`^[ \t]*bootstrap_test\.go:[0-9]{1,6}: P05_LIFECYCLE stage=([a-z-]{1,32})\n$`)

// ParseP05LifecycleOutput returns only a closed stage from the exact authored
// failed-case path. It never retains session data or establishes acceptance.
func ParseP05LifecycleOutput(pkg, name, output string) *P05Lifecycle {
	if pkg != NativePackage || !P05LifecycleCase(name) || len(output) > 160 {
		return nil
	}
	match := p05LifecycleOutput.FindStringSubmatch(output)
	if match == nil || !P05LifecycleStage(match[1]) {
		return nil
	}
	return &P05Lifecycle{Stage: match[1]}
}

func P05TerminalCase(name string) bool {
	for _, shell := range []string{"sh", "powershell.exe", "pwsh.exe"} {
		for _, sub := range []string{"en-default-No", "zh-CN-empty", "en-EOF", "zh-CN-cancel", "en-Yes", "zh-CN-Yes"} {
			if name == "TestP05NativeOneLine/"+shell+"-real-terminal-consent/"+sub {
				return true
			}
		}
	}
	return false
}
func validateP05Terminal(v P05Terminal) error {
	switch v.Stage {
	case "prompt", "input", "accept-bundle", "SSH", "stop", "result", "locale", "join":
	default:
		return errors.New("P05 terminal unavailable")
	}
	switch v.Exit {
	case "expected3", "zero", "other", "unavailable":
	default:
		return errors.New("P05 terminal unavailable")
	}
	if v.HasExit && !v.ResultAvailable || !v.HasExit && v.Exit != "unavailable" || v.HasExit && v.Exit == "unavailable" || v.InputSent && !v.PromptSeen {
		return errors.New("P05 terminal unavailable")
	}
	return nil
}

var p05TerminalOutput = regexp.MustCompile(`^[ \t]*bootstrap_test\.go:[0-9]{1,6}: P05_TERMINAL stage=(prompt|input|accept-bundle|SSH|stop|result|locale|join) prompt_seen=(true|false) input_sent=(true|false) result_available=(true|false) has_exit=(true|false) exit=(expected3|zero|other|unavailable) refusal_present=(true|false) zh_prompt_present=(true|false) timeout=(true|false)\n$`)

func ParseP05TerminalOutput(pkg, name, output string) *P05Terminal {
	if pkg != NativePackage || !P05TerminalCase(name) || len(output) > 512 {
		return nil
	}
	m := p05TerminalOutput.FindStringSubmatch(output)
	if m == nil {
		return nil
	}
	v := P05Terminal{Stage: m[1], PromptSeen: m[2] == "true", InputSent: m[3] == "true", ResultAvailable: m[4] == "true", HasExit: m[5] == "true", Exit: m[6], RefusalPresent: m[7] == "true", ZhPromptPresent: m[8] == "true", Timeout: m[9] == "true"}
	if validateP05Terminal(v) != nil {
		return nil
	}
	return &v
}

// P05ConcurrentCase accepts only the authored concurrent case for a known shell.
func P05ConcurrentCase(name string) bool {
	for _, shell := range []string{"sh", "powershell.exe", "pwsh.exe"} {
		if name == "TestP05NativeOneLine/"+shell+"-concurrent-cold-download-once" {
			return true
		}
	}
	return false
}
func validateP05Concurrent(v P05Concurrent) error {
	bad := errors.New("P05 concurrent unavailable")
	if v.Stage != "launch" && v.Stage != "join" && v.Stage != "count" {
		return bad
	}
	expected := -1
	switch v.Completed {
	case "zero":
		expected = 0
	case "one":
		expected = 1
	case "two":
		expected = 2
	}
	if expected < 0 || (v.DownloadDelta != "zero" && v.DownloadDelta != "one" && v.DownloadDelta != "other") {
		return bad
	}
	actual := 0
	for _, child := range [][4]string{{v.FirstExit, v.FirstCode, v.FirstStdout, v.FirstStderr}, {v.SecondExit, v.SecondCode, v.SecondStdout, v.SecondStderr}} {
		switch child[0] {
		case "zero":
			if child[1] != "expected0" {
				return bad
			}
			actual++
		case "nonzero":
			if child[1] != "other" {
				return bad
			}
			actual++
		case "start-error":
			if child[1] != "unavailable" {
				return bad
			}
			actual++
		case "unavailable":
			if child[1] != "unavailable" || child[2] != "unavailable" || child[3] != "unavailable" {
				return bad
			}
		default:
			return bad
		}
		for _, stream := range child[2:] {
			if stream != "empty" && stream != "nonempty" && stream != "overflow" && stream != "unavailable" {
				return bad
			}
		}
	}
	if actual != expected || (v.Timeout && v.Stage != "join") {
		return bad
	}
	if v.Stage == "count" && (v.Completed != "two" || v.FirstExit != "zero" || v.SecondExit != "zero" || v.Timeout) {
		return bad
	}
	return nil
}

var p05ConcurrentOutput = regexp.MustCompile(`^[ \t]*bootstrap_test\.go:[0-9]{1,6}: P05_CONCURRENT stage=(launch|join|count) completed=(zero|one|two) first_exit=(zero|nonzero|start-error|unavailable) first_code=(expected0|other|unavailable) first_stdout=(empty|nonempty|overflow|unavailable) first_stderr=(empty|nonempty|overflow|unavailable) second_exit=(zero|nonzero|start-error|unavailable) second_code=(expected0|other|unavailable) second_stdout=(empty|nonempty|overflow|unavailable) second_stderr=(empty|nonempty|overflow|unavailable) timeout=(true|false) download_delta=(zero|one|other) cleanup=(true|false)\n$`)

// ParseP05ConcurrentOutput parses one bounded complete marker from its exact package and case.
func ParseP05ConcurrentOutput(pkg, name, output string) *P05Concurrent {
	if pkg != NativePackage || !P05ConcurrentCase(name) || len(output) > 640 {
		return nil
	}
	m := p05ConcurrentOutput.FindStringSubmatch(output)
	if m == nil {
		return nil
	}
	v := P05Concurrent{Stage: m[1], Completed: m[2], FirstExit: m[3], FirstCode: m[4], FirstStdout: m[5], FirstStderr: m[6], SecondExit: m[7], SecondCode: m[8], SecondStdout: m[9], SecondStderr: m[10], Timeout: m[11] == "true", DownloadDelta: m[12], Cleanup: m[13] == "true"}
	if validateP05Concurrent(v) != nil {
		return nil
	}
	return &v
}
