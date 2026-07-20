package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
)

type p06FixtureProof struct {
	Stop                *p06StopProof   `json:"stop"`
	SchemaVersion       int             `json:"schema_version"`
	OS                  string          `json:"os"`
	Arch                string          `json:"arch"`
	AutomatedTerminal   string          `json:"automated_terminal"`
	OpenSSHVersion      string          `json:"openssh_version"`
	AutomatedSettings   string          `json:"automated_settings"`
	DesktopStatus       string          `json:"desktop_status"`
	DesktopProduct      string          `json:"desktop_product"`
	DesktopVersion      string          `json:"desktop_version"`
	ClipboardSettings   string          `json:"clipboard_settings"`
	TitleSettings       string          `json:"title_settings"`
	IntegrationSettings string          `json:"integration_settings"`
	Publisher           string          `json:"publisher"`
	BootstrapURL        string          `json:"bootstrap_url"`
	Launcher            string          `json:"launcher"`
	LauncherSHA256      string          `json:"launcher_sha256"`
	Script              []byte          `json:"script"`
	Manifest            []byte          `json:"manifest"`
	Signature           []byte          `json:"signature"`
	Modulus             string          `json:"modulus"`
	Exponent            string          `json:"exponent"`
	Bindings            []p05Binding    `json:"bindings"`
	Shells              []p05ShellProof `json:"shells"`
	Cases               []string        `json:"cases"`
}

func p06Limits() []string {
	return []string{"P06 automated safe/raw display, metrics, compiled host/bootstrap console handoff and cancellation acceptance", "desktop terminal product/version/clipboard/title/integration settings UNVERIFIED; OS PTY/ConPTY fixtures do not authorize arbitrary desktop control", "ordinary-user Windows user-deferred UNVERIFIED; current token and existing Defender configuration recorded without policy changes", "other architectures/terminals, real >24h soak, final signed candidate and six CI budget jobs REQUIRED-DEFERRED/P08; no public publication or production deployment"}
}
func readP06Fixture(path string) (p06FixtureProof, error) {
	var p p06FixtureProof
	b, e := readP05BoundedFile(path, 200<<10)
	if e != nil {
		return p, errEvidence
	}
	if checkP05JSON(b) != nil {
		return p, errEvidence
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(&p) != nil || d.Decode(&extra) != io.EOF {
		return p, errEvidence
	}
	return p, nil
}

// preserveP06Evidence retains an immutable protected report before a later host
// changes its latest pointer. These bundles contain only synthetic fixture data.
func preserveP06Evidence(path string, raw []byte) error {
	file, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errEvidence
	}
	n, writeErr := file.Write(raw)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || n != len(raw) || syncErr != nil || closeErr != nil {
		return errEvidence
	}
	return nil
}

type p06StopProof struct {
	SchemaVersion         int    `json:"schema_version"`
	Events                uint64 `json:"events"`
	OutputBytes           uint64 `json:"output_bytes"`
	ResidentBytes         uint64 `json:"resident_bytes"`
	StoreBytes            uint64 `json:"store_bytes"`
	ViewBytes             uint64 `json:"view_bytes"`
	AdmissionMilliseconds int64  `json:"admission_milliseconds"`
	StopMilliseconds      int64  `json:"stop_milliseconds"`
	ExistingExecRefused   bool   `json:"existing_exec_refused"`
	NewChannelRefused     bool   `json:"new_channel_refused"`
	NewConnectionRefused  bool   `json:"new_connection_refused"`
	SentinelAbsent        bool   `json:"sentinel_absent"`
}

func readP06Stop(path string) (p06StopProof, error) {
	var p p06StopProof
	b, e := readP05BoundedFile(path, 4096)
	if e != nil {
		return p, errEvidence
	}
	if checkP05JSON(b) != nil {
		return p, errEvidence
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(&p) != nil || d.Decode(&extra) != io.EOF {
		return p, errEvidence
	}
	return p, nil
}

func (p *p06StopProof) UnmarshalJSON(raw []byte) error {
	if checkP05JSON(raw) != nil {
		return errEvidence
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return errEvidence
	}
	required := []string{"schema_version", "events", "output_bytes", "resident_bytes", "store_bytes", "view_bytes", "admission_milliseconds", "stop_milliseconds", "existing_exec_refused", "new_channel_refused", "new_connection_refused", "sentinel_absent"}
	if len(fields) != len(required) {
		return errEvidence
	}
	for _, name := range required {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errEvidence
		}
	}
	type plain p06StopProof
	var value plain
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&value) != nil {
		return errEvidence
	}
	*p = p06StopProof(value)
	return nil
}

type p06PTYDiagnosticKey struct{}

func p06PTYDiagnostic(ctx context.Context) bool { return ctx.Value(p06PTYDiagnosticKey{}) == true }

// p06TestTrace retains bounded normalized call sites from a failed synthetic
// driver. It never authorizes or replaces any acceptance evidence.
func p06TestTrace(raw []byte) []string {
	var out []string
	total := 0
	for _, line := range strings.Split(string(raw), "\n") {
		const prefix = "P06_TEST_TRACE "
		if !strings.HasPrefix(line, prefix) || len(line) > 320 || strings.ContainsAny(line, "\r\x00") {
			continue
		}
		if total+len(line) > 16384 {
			break
		}
		out = append(out, line)
		total += len(line)
	}
	return out
}

const p06FailureOutputLimit = 64 << 10

// boundedP06CommandOutput retains only synthetic native-test output. It is a
// development failure sidecar, never part of a canonical PASS or product log.
func boundedP06CommandOutput(raw []byte) []byte {
	marker := "P06_SYNTHETIC_COMMAND_OUTPUT_TRUNCATED=false\n"
	if len(raw) > p06FailureOutputLimit {
		// Keep the failing assertion at the end of a long Go event stream.
		raw = raw[len(raw)-p06FailureOutputLimit:]
		marker = "P06_SYNTHETIC_COMMAND_OUTPUT_TRUNCATED=true\n"
	}
	return append([]byte(marker), raw...)
}
