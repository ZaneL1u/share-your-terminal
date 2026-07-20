package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type p05Binding struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}
type p05ShellProof struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}
type p05HeadlessVersionProof struct {
	Name              string `json:"name"`
	SourceModesSHA256 string `json:"source_modes_sha256"`
	NativeSHA256      string `json:"native_sha256"`
	ShellSHA256       string `json:"shell_sha256"`
	TerminalAbsent    bool   `json:"terminal_absent"`
	ExactStdout       bool   `json:"exact_stdout"`
	EmptyStderr       bool   `json:"empty_stderr"`
	ExitZero          bool   `json:"exit_zero"`
	SignedFetches     bool   `json:"signed_fetches"`
	OwnedCleanup      bool   `json:"owned_cleanup"`
	Run               bool   `json:"run"`
	Passed            bool   `json:"passed"`
}

type p05FixtureProof struct {
	BootstrapURL     string                    `json:"bootstrap_url"`
	Launcher         string                    `json:"launcher"`
	LauncherSHA256   string                    `json:"launcher_sha256"`
	Shells           []p05ShellProof           `json:"shells"`
	SchemaVersion    int                       `json:"schema_version"`
	OS               string                    `json:"os"`
	Arch             string                    `json:"arch"`
	Publisher        string                    `json:"publisher"`
	Bindings         []p05Binding              `json:"bindings"`
	Cases            []string                  `json:"cases"`
	Script           []byte                    `json:"script"`
	Manifest         []byte                    `json:"manifest"`
	Signature        []byte                    `json:"signature"`
	Template         []byte                    `json:"template"`
	Modulus          string                    `json:"modulus"`
	Exponent         string                    `json:"exponent"`
	ConsentUnits     []p05ConsentUnitProof     `json:"consent_units,omitempty"`
	Redirect         *p05RedirectProof         `json:"redirect,omitempty"`
	ResultFixtures   []p05ResultFixtureProof   `json:"result_fixtures,omitempty"`
	HeadlessVersions []p05HeadlessVersionProof `json:"headless_versions,omitempty"`
	CachedVersions   []p05CachedVersionFact    `json:"cached_versions,omitempty"`
}

type p05ResultFixtureProof struct {
	Kind         string       `json:"kind"`
	BootstrapURL string       `json:"bootstrap_url"`
	Launcher     string       `json:"launcher"`
	Bindings     []p05Binding `json:"bindings"`
	Script       []byte       `json:"script"`
	Manifest     []byte       `json:"manifest"`
	Signature    []byte       `json:"signature"`
	Modulus      string       `json:"modulus"`
	Exponent     string       `json:"exponent"`
}

// Main proof carries up to five bounded rendered scripts/templates in base64,
// plus signatures and fixed case bindings; Windows uses four result fixtures.
// The prior 200 KiB read budget could reject these authored verified records.
const p05FixtureProofLimit = 512 << 10

func readP05Fixture(path string) (p05FixtureProof, error) {
	var p p05FixtureProof
	b, e := readP05BoundedFile(path, p05FixtureProofLimit)
	if e != nil {
		return p, errEvidence
	}
	p, e = decodeP05Fixture(b)
	if e != nil {
		return p, errEvidence
	}
	raw, e := readP05BoundedFile(path+".redirect", p05FixtureProofLimit)
	if e != nil || checkP05JSON(raw) != nil {
		return p, errEvidence
	}
	var redirect p05RedirectProof
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&redirect) != nil {
		return p, errEvidence
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return p, errEvidence
	}
	if p.Redirect != nil {
		return p, errEvidence
	}
	p.Redirect = &redirect
	return p, nil
}
func decodeP05Fixture(b []byte) (p05FixtureProof, error) {
	var p p05FixtureProof
	if checkP05JSON(b) != nil {
		return p, errEvidence
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil {
		return p, errEvidence
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return p, errEvidence
	}
	return p, nil
}

type p05SourceMode struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Executable bool   `json:"executable"`
}

func p05SourceModes(root string, m manifest) ([]p05SourceMode, error) {
	out := []p05SourceMode{}
	for _, f := range m.Files {
		i, e := os.Lstat(filepath.Join(root, filepath.FromSlash(f.Path)))
		if e != nil || !i.Mode().IsRegular() {
			return nil, errEvidence
		}
		out = append(out, p05SourceMode{f.Path, f.SHA256, i.Mode().Perm()&0111 != 0})
	}
	return out, nil
}
func p05ModesDigest(v []p05SourceMode) string { b, _ := json.Marshal(v); return digest(b) }
func validateP05Modes(v []p05SourceMode, m manifest) error {
	if len(v) != len(m.Files) {
		return errEvidence
	}
	for i, f := range m.Files {
		if v[i].Path != f.Path || v[i].SHA256 != f.SHA256 {
			return errEvidence
		}
	}
	return nil
}
func writeP05Modes(path string, v []p05SourceMode) error {
	b, e := json.Marshal(v)
	if e != nil {
		return errEvidence
	}
	return os.WriteFile(path, b, 0600)
}
func readP05Modes(path string, m manifest) ([]p05SourceMode, error) {
	var v []p05SourceMode
	b, e := readP05BoundedFile(path, outputLimit)
	if e != nil || checkP05JSON(b) != nil {
		return nil, errEvidence
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(&v) != nil || d.Decode(&extra) != io.EOF || validateP05Modes(v, m) != nil {
		return nil, errEvidence
	}
	return v, nil
}
func verifyP05Modes(root string, v []p05SourceMode, m manifest) error {
	if verify(root, m) != nil || validateP05Modes(v, m) != nil {
		return errEvidence
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	actual, e := p05SourceModes(root, m)
	if e != nil || p05ModesDigest(actual) != p05ModesDigest(v) {
		return errEvidence
	}
	return nil
}
func verifyP05ArchiveModes(path string, v []p05SourceMode, m manifest) error {
	if verifySourceArchive(path, m) != nil || validateP05Modes(v, m) != nil {
		return errEvidence
	}
	z, e := zip.OpenReader(path)
	if e != nil {
		return errEvidence
	}
	defer z.Close()
	for i, f := range z.File {
		if f.Name != v[i].Path || !f.Mode().IsRegular() || (f.Mode().Perm()&0111 != 0) != v[i].Executable {
			return errEvidence
		}
	}
	return nil
}
func ensureP05SourceArchive(root, path string, m manifest, modes []p05SourceMode) error {
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return verifyP05ArchiveModes(path, modes, m)
	}
	if verifyP05Modes(root, modes, m) != nil {
		return errEvidence
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return errEvidence
	}
	z := zip.NewWriter(f)
	for i, entry := range m.Files {
		raw, e := regularFile(root, entry.Path)
		if e != nil {
			z.Close()
			f.Close()
			return errEvidence
		}
		header := &zip.FileHeader{Name: entry.Path, Method: zip.Deflate}
		mode := os.FileMode(0600)
		if modes[i].Executable {
			mode = 0700
		}
		header.SetMode(mode)
		w, e := z.CreateHeader(header)
		if e != nil {
			z.Close()
			f.Close()
			return errEvidence
		}
		if _, e = w.Write(raw); e != nil {
			z.Close()
			f.Close()
			return errEvidence
		}
	}
	if errors.Join(z.Close(), f.Close()) != nil {
		return errEvidence
	}
	return verifyP05ArchiveModes(path, modes, m)
}

// A growing/replaced file cannot allocate beyond the explicit proof budget.
func readP05BoundedFile(path string, limit int64) ([]byte, error) {
	before, e := os.Lstat(path)
	if e != nil || !before.Mode().IsRegular() || before.Size() > limit || !noReparse(path) {
		return nil, errEvidence
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errEvidence
	}
	info, e := f.Stat()
	if e != nil || !os.SameFile(before, info) {
		f.Close()
		return nil, errEvidence
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	after, statErr := f.Stat()
	closeErr := f.Close()
	named, nameErr := os.Lstat(path)
	if e != nil || statErr != nil || closeErr != nil || nameErr != nil || len(b) > int(limit) || after.Size() != int64(len(b)) || !os.SameFile(info, after) || !os.SameFile(info, named) || !noReparse(path) {
		return nil, errEvidence
	}
	return b, nil
}

func p05PS7Environment(path, hash string) (func(), error) {
	keys := []string{"SYT_P05_PS7_EXECUTABLE", "SYT_P05_PS7_SHA256"}
	values := []string{path, hash}
	old := make([]string, 2)
	present := make([]bool, 2)
	for i, key := range keys {
		old[i], present[i] = os.LookupEnv(key)
	}
	restore := func() {
		for i, key := range keys {
			if present[i] {
				os.Setenv(key, old[i])
			} else {
				os.Unsetenv(key)
			}
		}
	}
	for i, key := range keys {
		if os.Setenv(key, values[i]) != nil {
			restore()
			return nil, errEvidence
		}
	}
	return restore, nil
}

// recordP05Failure persists only a validated closed diagnostic from a failed
// checker. It never changes the failed gate or supplies acceptance evidence.
func recordP05Failure(r *nativeResult, raw []byte) {
	d := checkresult.DecodeP05Failure(raw)
	// Shell-specific identities must belong to the actual recorded OS.
	if d.CaseAvailable && d.Package == "native" && strings.Contains(d.Case, "/") {
		allowed := false
		for _, name := range p05NativeCaseNames(r.OS) {
			if name == d.Case {
				allowed = true
			}
		}
		if !allowed {
			d = checkresult.P05Unavailable()
		}
	}
	text := "P05 failure diagnostic package=" + d.Package + " category=" + d.Category
	if d.RootAvailable {
		text += " root=" + d.Root
	}
	if d.CaseAvailable {
		text += " case=" + d.Case
	}
	if d.NoTTY != nil {
		v := d.NoTTY
		text += fmt.Sprintf(" no_tty_exit=%s stdout_empty=%t stderr_empty=%t stderr_exact=%t stderr_refusal_present=%t initializer_marked=%t bootstrap_requested=%t manifest_requested=%t signature_requested=%t stderr_shape=%s", v.Exit, v.StdoutEmpty, v.StderrEmpty, v.StderrExact, v.StderrRefusalPresent, v.InitializerMarked, v.BootstrapRequested, v.ManifestRequested, v.SignatureRequested, v.StderrShape)
	}
	if d.Lifecycle != nil {
		text += " lifecycle_stage=" + d.Lifecycle.Stage
	}
	if d.Terminal != nil {
		v := d.Terminal
		text += fmt.Sprintf(" terminal_stage=%s prompt_seen=%t input_sent=%t result_available=%t has_exit=%t terminal_exit=%s refusal_present=%t zh_prompt_present=%t timeout=%t", v.Stage, v.PromptSeen, v.InputSent, v.ResultAvailable, v.HasExit, v.Exit, v.RefusalPresent, v.ZhPromptPresent, v.Timeout)
	}
	text = p05ConcurrentFailureText(text, d)
	r.Limits = append(r.Limits, text)
}

type p05RedirectFact struct {
	Name              string `json:"name"`
	Decision          string `json:"decision"`
	StreamsRedirected bool   `json:"streams_redirected"`
	TerminalAvailable bool   `json:"terminal_available"`
	PipeUntouched     bool   `json:"pipe_untouched"`
	LocalOnly         bool   `json:"local_only"`
	ModesRestored     bool   `json:"modes_restored"`
	OwnedCleanup      bool   `json:"owned_cleanup"`
	ExactStreams      bool   `json:"exact_streams"`
	Run               bool   `json:"run"`
	Passed            bool   `json:"passed"`
}
type p05RedirectProof struct {
	SchemaVersion     int               `json:"schema_version"`
	OS                string            `json:"os"`
	Arch              string            `json:"arch"`
	SourceModesSHA256 string            `json:"source_modes_sha256"`
	CheckerSHA256     string            `json:"checker_sha256"`
	NativeSHA256      string            `json:"native_sha256"`
	Facts             []p05RedirectFact `json:"facts"`
	Fixtures          []p05FixtureProof `json:"fixtures"`
}

type p05ConsentUnitProof struct {
	SchemaVersion int      `json:"schema_version"`
	OS            string   `json:"os"`
	SourceSHA256  string   `json:"source_sha256"`
	Cases         []string `json:"cases"`
	Completed     bool     `json:"completed"`
}

func readP05ConsentUnits(bin, osName string) ([]p05ConsentUnitProof, error) {
	names := []string{"unix"}
	if osName == "windows" {
		names = []string{"console", "absent"}
	}
	out := []p05ConsentUnitProof{}
	for _, name := range names {
		raw, e := readP05BoundedFile(filepath.Join(bin, "p05-consent-"+name+".json"), 8192)
		if e != nil || checkP05JSON(raw) != nil {
			return nil, errEvidence
		}
		var p p05ConsentUnitProof
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&p) != nil {
			return nil, errEvidence
		}
		var extra any
		if d.Decode(&extra) != io.EOF {
			return nil, errEvidence
		}
		out = append(out, p)
	}
	return out, nil
}

func (p *p05RedirectFact) UnmarshalJSON(raw []byte) error {
	type plain p05RedirectFact
	var fields map[string]json.RawMessage
	if checkP05JSON(raw) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 11 {
		return errEvidence
	}
	for _, name := range []string{"name", "decision", "streams_redirected", "terminal_available", "pipe_untouched", "local_only", "modes_restored", "owned_cleanup", "exact_streams", "run", "passed"} {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errEvidence
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var value plain
	if d.Decode(&value) != nil {
		return errEvidence
	}
	*p = p05RedirectFact(value)
	return nil
}

// p05SupplementalEnvironment disables canonical proof/diagnostic switches while
// retaining the two already validated profile bindings needed by real PS7
// supplemental console tests. The supplemental command writes no canonical
// fixture proof and cannot be authorized by an ambient SYT_P05 switch.
func p05SupplementalEnvironment(env []string) []string {
	result := []string{}
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(key, "SYT_P05_") || key == "SYT_P05_PS7_EXECUTABLE" || key == "SYT_P05_PS7_SHA256" {
			result = append(result, entry)
		}
	}
	return result
}

// Cached version receipts carry bounded assertion facts. Failure receipts
// cannot populate the canonical gate or prove acceptance. Completed receipts
// are additionally checked in the final fixture proof; every scalar is bound
// to the same compiled source, native binary, client and selected shell.
type p05CachedVersionFact struct {
	SchemaVersion     int    `json:"schema_version"`
	Name              string `json:"name"`
	Stage             string `json:"stage"`
	SourceModesSHA256 string `json:"source_modes_sha256"`
	NativeSHA256      string `json:"native_sha256"`
	ShellSHA256       string `json:"shell_sha256"`
	ClientSHA256      string `json:"client_sha256"`
	Exit              string `json:"exit"`
	StdoutEmpty       bool   `json:"stdout_empty"`
	StdoutExact       bool   `json:"stdout_exact"`
	StderrEmpty       bool   `json:"stderr_empty"`
	StderrShape       string `json:"stderr_shape"`
	AssetFetch        string `json:"asset_fetch"`
	Assertion         string `json:"assertion"`
}

func decodeP05CachedFact(raw []byte, name, stage, modes, native, client, shell string) (p05CachedVersionFact, error) {
	var fact p05CachedVersionFact
	if len(raw) > 2048 || checkP05JSON(raw) != nil {
		return fact, errEvidence
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 14 {
		return fact, errEvidence
	}
	for _, key := range []string{"schema_version", "name", "stage", "source_modes_sha256", "native_sha256", "shell_sha256", "client_sha256", "exit", "stdout_empty", "stdout_exact", "stderr_empty", "stderr_shape", "asset_fetch", "assertion"} {
		if value, ok := fields[key]; !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fact, errEvidence
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&fact) != nil {
		return fact, errEvidence
	}
	var extra any
	if d.Decode(&extra) != io.EOF || fact.SchemaVersion != 1 || fact.Name != name || fact.Stage != stage || (stage != "cold" && stage != "warm") {
		return fact, errEvidence
	}
	if !hashValue(modes) || !hashValue(native) || !hashValue(client) || !hashValue(shell) || fact.SourceModesSHA256 != modes || fact.NativeSHA256 != native || fact.ClientSHA256 != client || fact.ShellSHA256 != shell {
		return fact, errEvidence
	}
	if fact.Exit != "zero" && fact.Exit != "other-nonzero" && fact.Exit != "unavailable" {
		return fact, errEvidence
	}
	if fact.AssetFetch != "none" && fact.AssetFetch != "one" && fact.AssetFetch != "other" {
		return fact, errEvidence
	}
	if fact.Assertion != "exact-result" && fact.Assertion != "owned-residue" && fact.Assertion != "cold-fetch" && fact.Assertion != "warm-fetch" && fact.Assertion != "passed" {
		return fact, errEvidence
	}
	if (fact.Assertion == "cold-fetch" && stage != "cold") || (fact.Assertion == "warm-fetch" && stage != "warm") {
		return fact, errEvidence
	}
	if fact.StdoutEmpty && fact.StdoutExact {
		return fact, errEvidence
	}
	validShape := false
	for _, shape := range []string{"empty", "exact", "exact-refusal-plus-progress-clixml", "exact-refusal-plus-nonprogress-clixml", "altered-or-duplicate-refusal", "invalid-clixml", "arbitrary-extra"} {
		validShape = validShape || fact.StderrShape == shape
	}
	if !validShape || fact.StderrEmpty != (fact.StderrShape == "empty") {
		return fact, errEvidence
	}
	return fact, nil
}

func recordP05CachedFailure(r *nativeResult, bin string, raw []byte) {
	d := checkresult.DecodeP05Failure(raw)
	if d.Category != "test-failed" || d.Package != "native" || !d.CaseAvailable {
		return
	}
	label := ""
	for _, candidate := range []string{"sh", "powershell.exe", "pwsh.exe"} {
		if d.Case == "TestP05NativeOneLine/"+candidate+"-cached-version-no-redownload" {
			label = candidate
		}
	}
	if label == "" || (r.OS == "windows") != (label != "sh") {
		return
	}
	native, client := "", ""
	for _, a := range r.TestBinaries {
		if a.Name == "native.test" {
			native = a.SHA256
		}
	}
	for _, a := range r.Artifacts {
		if a.Name == "syt" {
			client = a.SHA256
		}
	}
	shellPath := "/bin/sh"
	if label == "powershell.exe" {
		shellPath = filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", label)
	} else if label == "pwsh.exe" {
		shellPath = os.Getenv("SYT_P05_PS7_EXECUTABLE")
	}
	shellBytes, e := os.ReadFile(shellPath)
	if e != nil {
		return
	}
	shell := digest(shellBytes)
	if label == "pwsh.exe" && shell != os.Getenv("SYT_P05_PS7_SHA256") {
		return
	}
	for _, stage := range []string{"cold", "warm"} {
		body, e := readP05BoundedFile(filepath.Join(bin, "p05-cached-"+label+"-"+stage+".json"), 2048)
		if e != nil {
			continue
		}
		f, e := decodeP05CachedFact(body, d.Case, stage, r.SourceModesBeforeSHA256, native, client, shell)
		if e != nil {
			continue
		}
		r.Limits = append(r.Limits, fmt.Sprintf("P05 cached failure bound case=%s stage=%s exit=%s stdout_empty=%t stdout_exact=%t stderr_empty=%t stderr_shape=%s asset_fetch=%s assertion=%s", f.Name, f.Stage, f.Exit, f.StdoutEmpty, f.StdoutExact, f.StderrEmpty, f.StderrShape, f.AssetFetch, f.Assertion))
	}
}

func (f *p05CachedVersionFact) UnmarshalJSON(raw []byte) error {
	type plain p05CachedVersionFact
	if len(raw) > 2048 || checkP05JSON(raw) != nil {
		return errEvidence
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 14 {
		return errEvidence
	}
	for _, key := range []string{"schema_version", "name", "stage", "source_modes_sha256", "native_sha256", "shell_sha256", "client_sha256", "exit", "stdout_empty", "stdout_exact", "stderr_empty", "stderr_shape", "asset_fetch", "assertion"} {
		if v, ok := fields[key]; !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return errEvidence
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var value plain
	if d.Decode(&value) != nil {
		return errEvidence
	}
	*f = p05CachedVersionFact(value)
	return nil
}
