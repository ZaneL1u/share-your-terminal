// Command nativep02 verifies a frozen P02 candidate on the local or authorized
// Windows host. It never reads SSH private-key bytes or records session secrets.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

type gateResult = checkresult.Result
type commandRecord struct {
	Argv   []string `json:"argv"`
	CWD    string   `json:"cwd"`
	Passed bool     `json:"passed"`
}
type artifact struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}
type nativeResult struct {
	DiagnosticSelector         string                    `json:"diagnostic_selector,omitempty"`
	DiagnosticInvocationSHA256 string                    `json:"diagnostic_invocation_sha256,omitempty"`
	FixtureResults             []fixtureResult           `json:"fixture_results,omitempty"`
	EffectivePrivilege         string                    `json:"effective_privilege,omitempty"`
	ToolchainSHA256            string                    `json:"toolchain_sha256,omitempty"`
	Profile                    string                    `json:"profile,omitempty"`
	ProfileSHA256              string                    `json:"profile_sha256,omitempty"`
	TraceBoundaryProof         string                    `json:"trace_boundary_proof,omitempty"`
	Scope                      string                    `json:"scope,omitempty"`
	SourceBeforeSHA256         string                    `json:"source_before_sha256,omitempty"`
	SourceAfterSHA256          string                    `json:"source_after_sha256,omitempty"`
	InvocationSHA256           string                    `json:"invocation_sha256,omitempty"`
	WorkingDirectorySHA256     string                    `json:"working_directory_sha256,omitempty"`
	ReportSHA256               string                    `json:"report_sha256,omitempty"`
	SourceArchiveSHA256        string                    `json:"source_archive_sha256,omitempty"`
	ScriptSHA256               string                    `json:"script_sha256,omitempty"`
	RaceCases                  []string                  `json:"race_cases,omitempty"`
	SourceModes                []p05SourceMode           `json:"source_modes,omitempty"`
	SourceModesBeforeSHA256    string                    `json:"source_modes_before_sha256,omitempty"`
	SourceModesAfterSHA256     string                    `json:"source_modes_after_sha256,omitempty"`
	P06Fixture                 *p06FixtureProof          `json:"p06_fixture,omitempty"`
	P05Fixture                 *p05FixtureProof          `json:"p05_fixture,omitempty"`
	NativeHelperCases          []string                  `json:"native_helper_cases,omitempty"`
	CommandSHA256              []string                  `json:"command_sha256,omitempty"`
	NativeCases                []string                  `json:"native_cases,omitempty"`
	DispatcherSHA256           string                    `json:"dispatcher_sha256,omitempty"`
	EnvironmentSHA256          string                    `json:"environment_sha256,omitempty"`
	Privilege                  string                    `json:"privilege,omitempty"`
	SameSessionControllers     []string                  `json:"same_session_controllers,omitempty"`
	SchemaVersion              int                       `json:"schema_version"`
	Host                       string                    `json:"host"`
	OS                         string                    `json:"os"`
	Arch                       string                    `json:"arch"`
	OSVersion                  string                    `json:"os_version"`
	Go                         string                    `json:"go"`
	PowerShell                 string                    `json:"powershell"`
	OpenSSH                    string                    `json:"openssh"`
	Elevated                   bool                      `json:"elevated"`
	Commit                     string                    `json:"commit"`
	Dirty                      bool                      `json:"dirty_source"`
	SourceSHA256               string                    `json:"source_manifest_sha256"`
	TestBinaries               []artifact                `json:"test_binaries,omitempty"`
	Artifacts                  []artifact                `json:"artifacts"`
	Commands                   []commandRecord           `json:"commands"`
	P02Gate                    *gateResult               `json:"supplemental_p02_gate,omitempty"`
	IntegrationSuite           *integrationSuiteEvidence `json:"integration_suite,omitempty"`
	Gate                       gateResult                `json:"canonical_gate"`
	Passed                     bool                      `json:"passed"`
	Limits                     []string                  `json:"limits"`
}
type options struct {
	verifyWave                                                                                                                                                                        bool
	p06PTYDiagnosticOnly                                                                                                                                                              bool
	ps7Executable, ps7SHA256                                                                                                                                                          string
	suitePS7Executable, suitePS7SHA256                                                                                                                                                string
	fixtureDiagnosticSelector                                                                                                                                                         string
	host, source, manifest, output, phase, macosReport, windowsReport, linuxOutput, windowsHost, nativeProfile, profileSHA256, expectedPrivilege, toolchainSHA256, remoteScriptSHA256 string
	fixtureDiagnosticsOnly, traceBoundaryOnly                                                                                                                                         bool
}

func main() {
	o := options{}
	flag.BoolVar(&o.verifyWave, "verify-wave", false, "bind reports to the current Spec Autonomous verification wave")
	flag.BoolVar(&o.p06PTYDiagnosticOnly, "p06-pty-diagnostic-only", false, "closed one-case P06 PTY diagnostic; never phase acceptance")
	flag.StringVar(&o.ps7Executable, "p05-ps7-executable", "", "profile-bound private PS7 executable for P05")
	flag.StringVar(&o.ps7SHA256, "p05-ps7-sha256", "", "profile-bound private PS7 executable hash for P05")
	flag.StringVar(&o.suitePS7Executable, "supplemental-ps7-executable", "", "profile-declared PS7 bound to PATH only inside P02/P03/P04 supplemental children")
	flag.StringVar(&o.suitePS7SHA256, "supplemental-ps7-sha256", "", "profile-declared PS7 executable hash for P02/P03/P04 supplemental children")
	flag.StringVar(&o.fixtureDiagnosticSelector, "fixture-diagnostic-selector", "", "closed target-stop-pty or connection-drop-pty diagnostic selector; evidence only")
	flag.BoolVar(&o.fixtureDiagnosticsOnly, "fixture-diagnostics-only", false, "two fixed native fixture cases only; never phase acceptance")
	flag.BoolVar(&o.traceBoundaryOnly, "trace-boundary-only", false, "P04 helper-only trace boundary validation; not full native acceptance")
	flag.StringVar(&o.phase, "phase", "P02", "P02, P03, P04, P05 or P06")
	flag.StringVar(&o.macosReport, "macos-report", "", "current source-bound macOS report")
	flag.StringVar(&o.windowsReport, "windows-report", "", "current source-bound Windows report")
	flag.StringVar(&o.linuxOutput, "linux-output", "", "ignored Linux report output")
	flag.StringVar(&o.host, "host", "local", "local, windows-legacy, windows-vm or matrix")
	flag.StringVar(&o.windowsHost, "windows-host", "", "explicit expected Windows producer for matrix")
	flag.StringVar(&o.toolchainSHA256, "toolchain-sha256", "", "verified isolated native tool files digest")
	flag.StringVar(&o.remoteScriptSHA256, "remote-script-sha256", "", "verified remote staging script digest")
	flag.StringVar(&o.nativeProfile, "native-profile", "", "source-bound remote dispatcher profile")
	flag.StringVar(&o.profileSHA256, "profile-sha256", "", "source-bound selected profile digest")
	flag.StringVar(&o.expectedPrivilege, "expected-privilege", "", "source-bound expected Windows token privilege")
	flag.StringVar(&o.source, "source", ".", "candidate source directory")
	flag.StringVar(&o.manifest, "manifest", "", "dispatcher frozen manifest (staged local mode; no Git required)")
	flag.StringVar(&o.output, "output", "", "result path outside staged source")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "native runner arguments invalid")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if e := run(ctx, o); e != nil {
		if o.fixtureDiagnosticsOnly || o.fixtureDiagnosticSelector != "" {
			fmt.Fprintln(os.Stderr, "Targeted native fixture diagnostics failed:", e)
		} else if o.traceBoundaryOnly {
			fmt.Fprintln(os.Stderr, "P04 trace helper-only validation failed:", e)
		} else {
			fmt.Fprintln(os.Stderr, o.phase+" native acceptance failed:", e)
		}
		os.Exit(1)
	}
	if o.fixtureDiagnosticsOnly || o.fixtureDiagnosticSelector != "" {
		fmt.Println("Closed native fixture diagnostics passed; diagnostic evidence only.")
	} else if o.traceBoundaryOnly {
		fmt.Println("P04 trace helper-only validation passed; source-bound report written.")
	} else {
		fmt.Println(o.phase + " native acceptance passed; source-bound report written.")
	}
}
func privateTemp() (string, error) {
	// PrivateDirectory creates the DACL before any fixtures or staged bytes exist.
	parent, e := os.MkdirTemp("", "syt-p02-")
	if e != nil {
		return "", errEvidence
	}
	os.Remove(parent)
	if e = controller.PrivateDirectory(parent); e != nil {
		return "", errEvidence
	}
	return parent, nil
}
func decodeManifest(path string) (manifest, error) {
	var m manifest
	b, e := os.ReadFile(path)
	if e != nil {
		return m, errEvidence
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if checkresult.CheckJSON(b) != nil || d.Decode(&m) != nil {
		return m, errEvidence
	}
	var extra any
	if d.Decode(&extra) != io.EOF || !bytes.Equal(b, manifestBytes(m)) {
		return m, errEvidence
	}
	return m, nil
}
func run(ctx context.Context, o options) (err error) {
	if o.p06PTYDiagnosticOnly {
		if o.phase != "P06" || o.host == "matrix" || o.output == "" || o.fixtureDiagnosticsOnly || o.traceBoundaryOnly || o.fixtureDiagnosticSelector != "" {
			return errEvidence
		}
		ctx = context.WithValue(ctx, p06PTYDiagnosticKey{}, true)
	}
	if validateDiagnosticSelection(o) != nil {
		return errEvidence
	}
	if o.fixtureDiagnosticsOnly && ((o.phase != "P03" && o.phase != "P04") || o.host == "matrix" || o.traceBoundaryOnly || o.output == "") {
		return errEvidence
	}

	// Bind all authoritative go.mod reads to the explicit frozen source, even
	// when the staged dispatcher was launched from an SSH user's home directory.
	source, e := filepath.Abs(o.source)
	if e != nil {
		return errEvidence
	}
	for _, path := range []*string{&o.manifest, &o.output, &o.macosReport, &o.windowsReport, &o.linuxOutput} {
		if *path != "" {
			absolute, e := filepath.Abs(*path)
			if e != nil {
				return errEvidence
			}
			*path = absolute
		}
	}
	restore, e := nativeSourceDirectory(source)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, restore()) }()
	o.source = source
	if validateOptionsBinding(o) != nil {
		return errEvidence
	}
	if o.verifyWave {
		o, e = resolveVerifyWave(ctx, o)
		if e != nil {
			return e
		}
	}
	if o.ps7Executable != "" {
		restore, e := p05PS7Environment(o.ps7Executable, o.ps7SHA256)
		if e != nil {
			return e
		}
		defer restore()
	}
	if o.suitePS7Executable != "" {
		restore, e := suitePS7Environment(o.suitePS7Executable, o.suitePS7SHA256)
		if e != nil {
			return e
		}
		defer restore()
	}
	if o.phase == "P03-PS7" {
		return runPS7(ctx, o)
	}
	if o.phase == "" {
		o.phase = "P02"
	}
	if o.phase != "P02" && o.phase != "P03" && o.phase != "P04" && o.phase != "P05" && o.phase != "P06" {
		return errEvidence
	}
	if o.traceBoundaryOnly && (o.phase != "P04" || o.host == "matrix") {
		return errEvidence
	}
	if o.host == "matrix" && o.phase == "P05" {
		return errEvidence
	}
	if o.host == "matrix" && (o.phase == "P03" || o.phase == "P04" || o.phase == "P06") {
		return runMatrix(ctx, o)
	}
	if o.host != "local" && !remoteHost(o.host) {
		return errors.New("unknown native host")
	}
	root, e := filepath.Abs(o.source)
	if e != nil {
		return errEvidence
	}
	if o.manifest != "" {
		if o.host != "local" {
			return errEvidence
		}
		m, e := decodeManifest(o.manifest)
		if e != nil || manifestPhase(m) != o.phase {
			return errEvidence
		}
		return runLocalBoundSelected(ctx, root, m, o.output, o.fixtureDiagnosticSelector, o.nativeProfile, o.profileSHA256, o.expectedPrivilege, o.toolchainSHA256, o.remoteScriptSHA256, o.traceBoundaryOnly, o.fixtureDiagnosticsOnly)
	}
	if (o.phase == "P04" || o.phase == "P05" || o.phase == "P06") && o.output == "" {
		common, e := command(ctx, root, environment(), "git", "rev-parse", "--path-format=absolute", "--git-common-dir")
		if e != nil {
			return nativeCommandError("native output directory discovery failed", common, e)
		}
		name := runtime.GOOS
		if remoteHost(o.host) {
			name = "windows"
		}
		reportName := strings.ToLower(o.phase) + "-native-" + name + ".json"
		if o.traceBoundaryOnly {
			reportName = "p04-trace-helper-" + name + ".json"
		}
		o.output = filepath.Join(strings.TrimSpace(string(common)), "native-validation", reportName)
	}
	if o.traceBoundaryOnly {
		if e := protectPriorFullReport(o.output); e != nil {
			return e
		}
	}
	m, e := freezePhase(root, o.phase)
	if e != nil {
		return e
	}
	if (o.phase == "P03" || o.phase == "P04" || o.phase == "P05" || o.phase == "P06") && !ignoredOutput(ctx, root, o.output) {
		return errEvidence
	}
	if o.phase == "P04" || o.phase == "P05" || o.phase == "P06" {
		if os.MkdirAll(filepath.Dir(o.output), 0700) != nil || os.WriteFile(o.output+".manifest-"+digest(manifestBytes(m))+".json", manifestBytes(m), 0600) != nil {
			return errEvidence
		}
	}
	defer func() { err = errors.Join(err, verifyLiveSource(root, m)) }()
	if o.phase == "P05" || o.phase == "P06" {
		modes, e := p05SourceModes(root, m)
		if e != nil || writeP05Modes(o.output+".modes.json", modes) != nil {
			return errEvidence
		}
		defer func() {
			if verifyP05Modes(root, modes, m) != nil {
				err = errors.Join(err, errEvidence)
				invalidateResult(o.output)
			}
		}()
	}
	if remoteHost(o.host) {
		return runRemoteSelected(ctx, root, m, o.output, o.host, o.fixtureDiagnosticSelector, o.traceBoundaryOnly, o.fixtureDiagnosticsOnly)
	}
	staged, e := privateTemp()
	if e != nil {
		return e
	}
	removeStage := ownedRemoval(staged)
	if e = stage(root, staged, m); e != nil {
		return errors.Join(e, removeStage())
	}
	output := o.output
	if output == "" {
		name := "macos"
		if runtime.GOOS == "windows" {
			name = "windows"
		}
		output = filepath.Join(root, "docs", "testing", "p02-native-"+name+".json")
	}
	e = runLocalBoundSelected(ctx, staged, m, output, o.fixtureDiagnosticSelector, "", "", "", "", "", o.traceBoundaryOnly, o.fixtureDiagnosticsOnly)
	cleanupErr := removeStage()
	if cleanupErr != nil {
		invalidateResult(output)
	}
	return errors.Join(e, cleanupErr, verify(root, m))
}
func command(ctx context.Context, root string, env []string, name string, args ...string) ([]byte, error) {
	return capture(ctx, root, env, nil, name, args...)
}

func environment(extra ...string) []string {
	fixed := map[string]string{"GOTOOLCHAIN": toolchain.Name(), "GOFLAGS": "-mod=readonly -buildvcs=false", "GOWORK": "off", "GOENV": "off", "GOEXPERIMENT": "", "CGO_CFLAGS": "", "CGO_CPPFLAGS": "", "CGO_CXXFLAGS": "", "CGO_LDFLAGS": "", "GOROOT": "", "GOTOOLDIR": ""}
	for _, v := range extra {
		k, value, _ := strings.Cut(v, "=")
		fixed[k] = value
	}
	out := []string{}
	for _, v := range os.Environ() {
		name, _, _ := strings.Cut(v, "=")
		name = safeEnvName(name)
		if _, exists := fixed[name]; !exists && name != "GOOS" && name != "GOARCH" && name != "SYT_NATIVE_BIN_DIR" && !strings.HasPrefix(name, "SYT_") {
			out = append(out, v)
		}
	}
	for k, v := range fixed {
		out = append(out, k+"="+v)
	}
	return out
}

func parseGate(raw []byte, exit error) (gateResult, error) { return parseGatePhase(raw, exit, "P02") }
func parseGatePhase(raw []byte, exit error, phase string) (gateResult, error) {
	var g gateResult
	if checkresult.CheckJSON(raw) != nil {
		return g, errEvidence
	}
	if exit != nil {
		return g, errors.New("canonical gate execution failed")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&g) != nil {
		return g, errEvidence
	}
	var extra any
	if d.Decode(&extra) != io.EOF || checkresult.Validate(g, phase) != nil {
		return g, errEvidence
	}
	// This validates the canonical result envelope, not Go test events. The
	// canonical checker alone owns package/test ordering and required-case checks.
	for _, cases := range g.Cases {
		if len(cases) == 0 {
			return g, errEvidence
		}
	}
	return g, nil
}
func runLocal(ctx context.Context, root string, m manifest, output string, helperMode ...bool) error {
	return runLocalBound(ctx, root, m, output, "", "", "", "", "", helperMode...)
}
func runLocalBound(ctx context.Context, root string, m manifest, output, profile, profileHash, expectedPrivilege, toolchainHash, scriptHash string, helperMode ...bool) error {
	return runLocalBoundSelected(ctx, root, m, output, "", profile, profileHash, expectedPrivilege, toolchainHash, scriptHash, helperMode...)
}
func runLocalBoundSelected(ctx context.Context, root string, m manifest, output, selector, profile, profileHash, expectedPrivilege, toolchainHash, scriptHash string, helperMode ...bool) (err error) {
	if selector != "" && (!supportedDiagnosticSelector(selector) || manifestPhase(m) != "P03" || len(helperMode) != 2 || helperMode[0] || helperMode[1]) {
		return errEvidence
	}

	phase := manifestPhase(m)
	preflightStage, reportReady := "source", false
	defer func() {
		if err != nil && !reportReady {
			if marker := nativePreflightFailure(preflightStage, err); marker != "" {
				fmt.Fprintln(os.Stdout, marker)
			}
		}
	}()
	if len(helperMode) > 2 || len(helperMode) == 2 && helperMode[0] && helperMode[1] {
		return errEvidence
	}
	if len(helperMode) >= 1 && helperMode[0] {
		if e := protectPriorFullReport(output); e != nil {
			return e
		}
	}
	if output == "" || verify(root, m) != nil || rejectExtraSource(root, m) != nil {
		return errEvidence
	}
	preflightStage = "go-version"
	version, e := command(ctx, root, environment(), "go", "version")
	if e != nil || !toolchain.Matches(string(version), runtime.GOOS, runtime.GOARCH) {
		return nativeCommandError("required Go toolchain unavailable", version, e)
	}
	preflightStage = "ssh-version"
	ssh, e := command(ctx, root, environment(), "ssh", "-V")
	if e != nil {
		return nativeCommandError("required OpenSSH unavailable", ssh, e)
	}
	preflightStage = "platform"
	osVersion, powershell, elevated, e := nativePlatform(ctx)
	if e != nil {
		return e
	}
	r := nativeResult{SchemaVersion: 1, Host: "local", OS: runtime.GOOS, Arch: runtime.GOARCH, OSVersion: osVersion, Go: strings.TrimSpace(string(version)), PowerShell: powershell, OpenSSH: strings.TrimSpace(string(ssh)), Elevated: elevated, Commit: m.Commit, Dirty: m.Dirty, SourceSHA256: digest(manifestBytes(m)), Limits: []string{"P02 authentication and transport only; no PTY/ConPTY, SFTP or execution acceptance", "manual desktop console and terminal safety pending", "other architectures, real 24h soak and signed release assets pending", "generated native report files excluded from source manifest to avoid self-reference"}}
	preflightStage = "profile"
	if profile != "" {
		if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" || effectivePrivilege(elevated, privilegeDescription()) != expectedPrivilege || scriptHash != manifestScriptDigest(m) || (profile == "windows-vm" && verifyNativeToolSelection(toolchainHash) != nil) {
			return errEvidence
		}
		r.Host = profile
		r.Profile = profile
		r.Privilege = privilegeDescription()
		r.EffectivePrivilege = effectivePrivilege(elevated, r.Privilege)
		r.ProfileSHA256 = profileHash
		r.ToolchainSHA256 = toolchainHash
		r.ScriptSHA256 = scriptHash
	}
	if phase == "P03" || phase == "P04" || phase == "P05" || phase == "P06" || profile != "" {
		preflightStage = "dispatcher-path"
		executable, e := os.Executable()
		if e != nil {
			return errEvidence
		}
		preflightStage = "dispatcher-read"
		b, e := os.ReadFile(executable)
		if e != nil {
			return errEvidence
		}
		r.DispatcherSHA256 = digest(b)
		r.SourceBeforeSHA256 = digest(manifestBytes(m))
		argv, _ := json.Marshal(os.Args)
		r.InvocationSHA256 = digest(argv)
		r.WorkingDirectorySHA256 = digest([]byte(root))
		r.Privilege = privilegeDescription()
		r.Limits = []string{"native process, exec, PTY/ConPTY, Job/process-group and cleanup acceptance only", "manual desktop terminal/clipboard profiles remain P06 pending", "other architectures, P08 real >24h soak and final signed release asset binding pending", "only four explicit P03 generated report filenames excluded from full source freeze"}
	}
	if phase == "P03" {
		if runtime.GOOS != "windows" {
			r.Limits = append(r.Limits, "supplemental P03-PS7 product-shell path inapplicable on non-Windows; separate Windows proof required")
		} else if _, e := exec.LookPath("pwsh.exe"); e != nil && os.Getenv(suitePS7ExecutableKey) == "" {
			r.Limits = append(r.Limits, "supplemental P03-PS7 product-shell path inapplicable: pwsh unavailable; separate GitHub Windows proof required")
		} else {
			r.Limits = append(r.Limits, "supplemental P03-PS7 requires its own closed source-bound Windows proof; canonical P03 pass alone is insufficient")
		}
	}
	if phase == "P05" || phase == "P06" {
		modes, e := readP05Modes(output+".modes.json", m)
		if e != nil || verifyP05Modes(root, modes, m) != nil {
			return errEvidence
		}
		r.SourceModes = modes
		r.SourceModesBeforeSHA256 = p05ModesDigest(modes)
		r.Limits = []string{"synthetic private publisher only; no public release or production identity", "whole authored source and portable executable-bit mode binding; Windows does not claim POSIX permission preservation", "ordinary-user Windows user-deferred UNVERIFIED; automated console distinct from human desktop interaction", "other targets, real >24h soak and six required CI checks REQUIRED-DEFERRED/P08"}
	}
	if phase == "P04" || phase == "P05" || phase == "P06" {
		preflightStage = "source-archive"
		script, e := regularFile(root, "tests/integration/nativep02/remote.ps1")
		if e != nil {
			return errEvidence
		}
		r.ScriptSHA256 = digest(script)
		if phase == "P05" || phase == "P06" {
			e = ensureP05SourceArchive(root, sourceArchivePath(output, m), m, r.SourceModes)
		} else {
			e = ensureSourceArchive(root, sourceArchivePath(output, m), m)
		}
		if e != nil {
			return e
		}
		archive, e := os.ReadFile(sourceArchivePath(output, m))
		if e != nil {
			return errEvidence
		}
		r.SourceArchiveSHA256 = digest(archive)
		if (phase == "P05" || phase == "P06") && verifyP05ArchiveModes(sourceArchivePath(output, m), r.SourceModes, m) != nil {
			return errEvidence
		}
		if phase == "P04" {
			r.Limits = []string{"native SFTP/download and process/store acceptance; full authored/historical source freeze, no source exclusions", "Unix approved pathname overwrite/temporary cleanup and Windows final approved-name replacement retain same-account syscall race limitation; observed replacements refused", "manual desktop terminal/clipboard profiles remain P06 pending", "ordinary-user/default Defender Windows support, other native architectures, P08 >24h soak and final signed candidate remain pending", "fresh GitHub CI Windows trace-helper validation remains coordinator-owned"}
		}
	}
	if runtime.GOOS == "windows" && elevated {
		r.Limits = append(r.Limits, "Windows non-elevated verification waived by user; ordinary-user Windows support remains unverified")
	}
	var failedP06Output []byte
	defer func() {
		if phase == "P06" && err != nil && failedP06Output != nil {
			err = errors.Join(err, preserveP06Evidence(output+".p06-command-output.txt", failedP06Output))
		}
		if profile == "windows-vm" && verifyNativeToolSelection(toolchainHash) != nil {
			err = errors.Join(err, errEvidence)
		}
		r.Passed = err == nil
		if phase == "P04" || phase == "P05" || phase == "P06" || r.Scope == fixtureDiagnosticScope || r.Scope == targetStopDiagnosticScope || r.Scope == connectionDropDiagnosticScope {
			r.ReportSHA256 = nativeReportChecksum(r)
		}
		if phase == "P06" && err == nil {
			if validation := validateP06NativeResult(r, m); validation != nil {
				err = validation
				r.Passed = false
				r.ReportSHA256 = nativeReportChecksum(r)
			}
		}
		if phase == "P05" && err == nil {
			if validation := validateP05NativeResult(r, m); validation != nil {
				err = validation
				r.Passed = false
				r.ReportSHA256 = nativeReportChecksum(r)
			}
		}
		b, e := json.MarshalIndent(r, "", "  ")
		if e != nil {
			err = errEvidence
			return
		}
		if phase == "P06" {
			e = preserveP06Evidence(output, append(b, '\n'))
		} else {
			e = os.WriteFile(output, append(b, '\n'), 0600)
		}
		if e != nil {
			err = errEvidence
		}
	}()
	reportReady = true
	handoff, e := newNativeFrozenContext(root, m)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, handoff.verify(), handoff.close()) }()
	if selector != "" || len(helperMode) == 2 && helperMode[1] {
		if phase != "P03" && phase != "P04" {
			return errEvidence
		}
		return runFixtureDiagnosticsSelected(ctx, root, m, output, &r, selector)
	}
	if len(helperMode) >= 1 && helperMode[0] {
		if phase != "P04" {
			return errEvidence
		}
		return runTraceHelper(ctx, root, m, &r)
	}
	raw, e := command(ctx, root, environment(), "go", "mod", "verify")
	if phase == "P03" || phase == "P04" || phase == "P05" || phase == "P06" {
		r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, "go", []string{"mod", "verify"}))
	}
	r.Commands = append(r.Commands, commandRecord{[]string{"go", "mod", "verify"}, "<frozen-source>", e == nil})
	if e != nil {
		if phase == "P06" && failedP06Output == nil {
			failedP06Output = boundedP06CommandOutput(raw)
		}
		recordNativeCommandFailure(&r, raw, e)
		return errors.New("locked module integrity failed")
	}
	bin, e := privateTemp()
	if e != nil {
		return e
	}
	removeBin := ownedRemoval(bin)
	defer func() { err = errors.Join(err, removeBin()) }()
	env := environment("CGO_ENABLED=0", "SYT_NATIVE_BIN_DIR="+bin)
	for _, name := range []string{"syt", "syt-server", "checktests"} {
		pkg := "./cmd/" + name
		if name == "checktests" {
			pkg = "./tools/checktests"
		}
		path := filepath.Join(bin, name)
		if runtime.GOOS == "windows" {
			path += ".exe"
		}
		args := []string{"build", "-trimpath", "-buildvcs=false", "-o", path, pkg}
		raw, e = command(ctx, root, env, "go", args...)
		if phase == "P03" || phase == "P04" || phase == "P05" || phase == "P06" {
			r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, "go", args))
		}
		r.Commands = append(r.Commands, commandRecord{[]string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "<private-binaries>/" + name, pkg}, "<frozen-source>", e == nil})
		if e != nil {
			if phase == "P06" && failedP06Output == nil {
				failedP06Output = boundedP06CommandOutput(raw)
			}
			recordNativeCommandFailure(&r, raw, e)
			return errors.New("native binary build failed")
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return errEvidence
		}
		r.Artifacts = append(r.Artifacts, artifact{name, digest(b)})
	}
	if verify(root, m) != nil {
		return errEvidence
	}
	checker := filepath.Join(bin, "checktests")
	if runtime.GOOS == "windows" {
		checker += ".exe"
	}
	raceEnv, e := raceEnvironment(ctx, root, bin)
	if e != nil {
		recordNativeCommandFailure(&r, nil, e)
		return e
	}
	raceEnv, e = handoff.environment(raceEnv)
	if e != nil {
		return e
	}
	if phase == "P03" || phase == "P04" || phase == "P05" || phase == "P06" {
		r.EnvironmentSHA256 = digest([]byte(strings.Join(raceEnv, "\x00")))
		for _, spec := range nativeTestBuilds(phase) {
			binary := nativeBinaryPath(bin, spec.name)
			args := []string{"test", "-c", "-trimpath", "-o", binary, spec.pkg}
			visible := []string{"go", "test", "-c", "-trimpath", "-o", "<private-binaries>/" + spec.name + ".test", spec.pkg}
			if spec.race {
				args = append([]string{"test", "-c", "-race"}, args[2:]...)
				visible = append([]string{"go", "test", "-c", "-race"}, visible[3:]...)
			}
			raw, e := command(ctx, root, raceEnv, "go", args...)
			r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, "go", args))
			r.Commands = append(r.Commands, commandRecord{visible, "<frozen-source>", e == nil})
			if e != nil {
				if phase == "P06" && failedP06Output == nil {
					failedP06Output = boundedP06CommandOutput(raw)
				}
				recordNativeCommandFailure(&r, raw, e)
				return errors.New("native test binary build failed")
			}
			b, e := os.ReadFile(binary)
			if e != nil {
				return errEvidence
			}
			r.TestBinaries = append(r.TestBinaries, artifact{spec.name + ".test", digest(b)})
		}

	}
	if phase == "P05" {
		if runtime.GOOS == "windows" {
			ps7, hash := os.Getenv("SYT_P05_PS7_EXECUTABLE"), os.Getenv("SYT_P05_PS7_SHA256")
			if !windowsExecutable(ps7) || !hashValue(hash) {
				return errEvidence
			}
			raceEnv = append(raceEnv, "SYT_P05_PS7_EXECUTABLE="+ps7, "SYT_P05_PS7_SHA256="+hash)
		}
		raceEnv = append(raceEnv, "SYT_P05_NATIVE=1", "SYT_P05_FIXTURE_PROOF="+filepath.Join(bin, "p05-fixture.json"))
		r.EnvironmentSHA256 = digest([]byte(strings.Join(raceEnv, "\x00")))
	}
	if phase == "P06" {
		raceEnv = append(raceEnv, "SYT_P06_FIXTURE_PROOF="+filepath.Join(bin, "p06-fixture.json"))
		if runtime.GOOS == "windows" {
			raceEnv = append(raceEnv, "SYT_P05_PS7_EXECUTABLE="+os.Getenv("SYT_P05_PS7_EXECUTABLE"), "SYT_P05_PS7_SHA256="+os.Getenv("SYT_P05_PS7_SHA256"))
		}
		r.EnvironmentSHA256 = digest([]byte(strings.Join(raceEnv, "\x00")))
		r.Limits = p06Limits()
	}
	r.EnvironmentSHA256 = digest([]byte(strings.Join(raceEnv, "\x00")))
	checkerArgs := []string{"-phase", phase, "-json"}
	visibleCheckerArgs := []string{"<private-binaries>/checktests", "-phase", phase, "-json"}
	if phase == "P03" || phase == "P04" || phase == "P05" || phase == "P06" {
		binary := filepath.Join(bin, "integration.test")
		if runtime.GOOS == "windows" {
			binary += ".exe"
		}
		checkerArgs = []string{"-phase", phase, "-test-binary", binary, "-json"}
		visibleCheckerArgs = []string{"<private-binaries>/checktests", "-phase", phase, "-test-binary", "<private-binaries>/integration.test", "-json"}
	}
	if phase == "P05" {
		checkerArgs = []string{"-phase", "P05", "-bootstrap-test-binary", nativeBinaryPath(bin, "bootstrap"), "-native-test-binary", nativeBinaryPath(bin, "native"), "-json"}
		visibleCheckerArgs = []string{"<private-binaries>/checktests", "-phase", "P05", "-bootstrap-test-binary", "<private-binaries>/bootstrap.test", "-native-test-binary", "<private-binaries>/native.test", "-json"}
	}
	if phase == "P06" {
		checkerArgs = []string{"-phase", "P06", "-test-binary", nativeBinaryPath(bin, "integration"), "-e2e-test-binary", nativeBinaryPath(bin, "e2e"), "-json"}
		visibleCheckerArgs = p06CheckerArgv()
	}
	if p06PTYDiagnostic(ctx) {

		checkerArgs = append(checkerArgs, "-p06-pty-diagnostic-only")
		visibleCheckerArgs = append(visibleCheckerArgs, "-p06-pty-diagnostic-only")
		r.Scope = "p06-system-ssh-pty-diagnostic"
	}
	raw, commandErr := command(ctx, root, raceEnv, checker, checkerArgs...)
	if phase == "P03" || phase == "P04" || phase == "P05" || phase == "P06" {
		r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, checker, checkerArgs))
	}
	r.Gate, e = parseGatePhase(raw, commandErr, phase)
	if p06PTYDiagnostic(ctx) {
		r.Limits = append(r.Limits, p06TestTrace(raw)...)
		r.Gate = gateResult{}
		r.Limits = append(r.Limits, "one closed P06 system-SSH PTY diagnostic; not canonical or phase acceptance")
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "P06_BOUND case=TestP06TerminalProfiles/C-system-OpenSSH-hostile-PTY-capture ") {
				if at := strings.Index(line, "P06_PTY_OBSERVATION "); at >= 0 {
					if observation := checkresult.P06PTYObservation(line[at:]); observation != "" {
						r.Limits = append(r.Limits, observation)
					}
				}
			}
		}
		if e == nil {
			e = errEvidence
		}
	}
	if e != nil {
		if phase == "P06" && !p06PTYDiagnostic(ctx) {
			r.Limits = append(r.Limits, p06TestTrace(raw)...)
		}
		if phase == "P05" {
			recordP05Failure(&r, raw)
			recordP05CachedFailure(&r, bin, raw)
		}
		if phase == "P06" && failedP06Output == nil {
			failedP06Output = boundedP06CommandOutput(raw)
		}
		recordNativeCommandFailure(&r, raw, commandErr)
	}
	r.Commands = append(r.Commands, commandRecord{visibleCheckerArgs, "<frozen-source>", e == nil})
	if e != nil {
		return e
	}
	if phase == "P03" || phase == "P04" || phase == "P06" {
		binary := filepath.Join(bin, "native.test")
		if runtime.GOOS == "windows" {
			binary += ".exe"
		}
		args := []string{"tool", "test2json", "-t", "-p", "github.com/ZaneL1u/share-your-terminal/tests/native", binary, "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=" + nativeRootPattern(nativeRequiredPhase(phase))}
		raw, e := command(ctx, root, raceEnv, "go", args...)
		r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, "go", args))
		cases, checkErr := checkresult.ValidateEvents(bytes.NewReader(raw), nativeRequiredPhase(phase))
		recordNativeEventFailure(&r, checkErr)
		e = errors.Join(e, checkErr)
		r.Commands = append(r.Commands, commandRecord{[]string{"go", "tool", "test2json", "-t", "-p", "github.com/ZaneL1u/share-your-terminal/tests/native", "<private-binaries>/native.test", "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=" + nativeRootPattern(nativeRequiredPhase(phase))}, "<frozen-source>", e == nil})
		if e != nil {
			if phase == "P06" && failedP06Output == nil {
				failedP06Output = boundedP06CommandOutput(raw)
			}
			recordNativeCommandFailure(&r, raw, e)
			return errors.New("native process binary behavior failed")
		}
		r.NativeCases = cases["github.com/ZaneL1u/share-your-terminal/tests/native"]
	}
	if phase == "P03" {
		args := []string{"-phase", "P02", "-json"}
		raw, commandErr := command(ctx, root, raceEnv, checker, args...)
		r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, checker, args))
		gate, e := parseGatePhase(raw, commandErr, "P02")
		r.Commands = append(r.Commands, commandRecord{[]string{"<private-binaries>/checktests", "-phase", "P02", "-json"}, "<frozen-source>", e == nil})
		if e != nil {
			if phase == "P06" && failedP06Output == nil {
				failedP06Output = boundedP06CommandOutput(raw)
			}
			recordNativeCommandFailure(&r, raw, commandErr)
			return e
		}
		r.P02Gate = &gate
	}
	if phase == "P04" {
		if e = runP04Supplemental(ctx, root, bin, raceEnv, &r); e != nil {
			return e
		}
	}
	if phase == "P05" {
		proof, e := readP05Fixture(filepath.Join(bin, "p05-fixture.json"))
		if e != nil {
			return e
		}
		r.P05Fixture = &proof
		r.NativeCases = append([]string(nil), r.Gate.Cases[checkresult.NativePackage]...)
	}
	if phase == "P06" {
		proof, e := readP06Fixture(filepath.Join(bin, "p06-fixture.json"))
		if e != nil {
			return e
		}
		stop, e := readP06Stop(filepath.Join(bin, "p06-fixture.json.stop"))
		if e != nil {
			return e
		}
		proof.Stop = &stop
		r.P06Fixture = &proof
	}
	// Native ACL, cleanup and remaining integration tests supplement the five-case
	// canonical contract; their failures remain fatal, never reported as skips.
	// A source carrying the shared-budget orchestration runs P02/P03/P04 as
	// closed managed groups; older sources keep their original single command.
	if phase == "P05" {
		raceEnv = p05SupplementalEnvironment(raceEnv)
	}
	if integrationSuitePhase(phase) && integrationSuiteSource(m) {
		if e = runNativeIntegrationSuite(ctx, root, bin, phase, raceEnv, &r); e != nil {
			return e
		}
	} else if e = runNativeSupplementalCommand(ctx, root, phase, raceEnv, &r, &failedP06Output); e != nil {
		return e
	}
	if phase == "P05" {
		consentArgs := []string{"test", "-p=1", "-count=1", "-race", "-timeout=10m", "./internal/consent"}
		consentRaw, consentErr := command(ctx, root, raceEnv, "go", consentArgs...)
		r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, "go", consentArgs))
		r.Commands = append(r.Commands, commandRecord{append([]string{"go"}, consentArgs...), "<frozen-source>", consentErr == nil})
		if consentErr != nil {
			recordNativeCommandFailure(&r, consentRaw, consentErr)
			return errors.New("independent consent suite failed")
		}
		units, e := readP05ConsentUnits(bin, r.OS)
		if e != nil {
			r.Limits = append(r.Limits, "independent consent unit completion proof absent or invalid")
			return e
		}
		r.P05Fixture.ConsentUnits = units
	}
	return finishNativeArtifacts(root, bin, m, &r)
}

// runNativeSupplementalCommand is the original single broad command, retained
// unchanged for P05/P06 and for sources without the orchestration.
func runNativeSupplementalCommand(ctx context.Context, root, phase string, raceEnv []string, r *nativeResult, failedP06Output *[]byte) error {
	args := nativeTestArgsPhase(phase)
	r.EnvironmentSHA256 = digest([]byte(strings.Join(raceEnv, "\x00")))
	raw, e := command(ctx, root, raceEnv, "go", args...)
	if phase == "P03" || phase == "P04" || phase == "P05" || phase == "P06" {
		r.CommandSHA256 = append(r.CommandSHA256, commandDigest(root, "go", args))
	}
	r.Commands = append(r.Commands, commandRecord{append([]string{"go"}, args...), "<frozen-source>", e == nil})
	if e != nil {
		if phase == "P06" {
			*failedP06Output = boundedP06CommandOutput(raw)
		}
		r.Limits = append(r.Limits, safeFailure(raw), safeCommandFailure(e))
		return errors.New("native behavior suite failed")
	}
	return nil
}

// finishNativeArtifacts re-verifies every produced binary and the frozen source
// after all supplemental children have joined.
func finishNativeArtifacts(root, bin string, m manifest, r *nativeResult) error {
	phase := manifestPhase(m)
	for _, a := range r.Artifacts {
		path := filepath.Join(bin, a.Name)
		if runtime.GOOS == "windows" {
			path += ".exe"
		}
		b, e := os.ReadFile(path)
		if e != nil || digest(b) != a.SHA256 {
			return errEvidence
		}
	}
	for _, a := range r.TestBinaries {
		p := filepath.Join(bin, a.Name)
		if runtime.GOOS == "windows" {
			p += ".exe"
		}
		b, e := os.ReadFile(p)
		if e != nil || digest(b) != a.SHA256 {
			return errEvidence
		}
	}
	if verify(root, m) != nil || rejectExtraSource(root, m) != nil {
		return errEvidence
	}
	if phase == "P03" || phase == "P04" || phase == "P05" || phase == "P06" {
		r.SourceAfterSHA256 = digest(manifestBytes(m))
		if phase == "P05" || phase == "P06" {
			if verifyP05Modes(root, r.SourceModes, m) != nil {
				return errEvidence
			}
			r.SourceModesAfterSHA256 = p05ModesDigest(r.SourceModes)
		}
	}
	sort.Slice(r.Artifacts, func(i, j int) bool { return r.Artifacts[i].Name < r.Artifacts[j].Name })
	return nil
}

func invalidateResult(path string) {
	b, e := os.ReadFile(path)
	if e != nil {
		return
	}
	var r nativeResult
	if json.Unmarshal(b, &r) != nil {
		return
	}
	r.Passed = false
	r.Limits = append(r.Limits, "owned cleanup could not be verified")
	if r.Gate.Phase == "P04" || r.Gate.Phase == "P05" || r.Gate.Phase == "P06" || r.Scope == traceHelperScope || r.Scope == downloadDiagnosticScope {
		r.ReportSHA256 = nativeReportChecksum(r)
	}
	b, e = json.MarshalIndent(r, "", "  ")
	if e == nil {
		_ = os.WriteFile(path, append(b, '\n'), 0600)
	}
}

func safeFailure(raw []byte) string {
	if len(raw) <= outputLimit {
		for _, line := range strings.Split(string(raw), "\n") {
			marker := "P06_STOP_BOUND case=TestP06StopUnderLoad/compiled-host-real-console-stop-with-output-backpressure "
			if at := strings.Index(line, marker); at >= 0 {
				if record := checkresult.P06StopFailureRecord(line[at+len(marker):]); record != "" {
					return "native pressure failure: " + record
				}
			}
		}
	}
	extended := safeExtendedTestFailure(raw)
	if len(raw) > outputLimit {
		return "native command failed; raw output intentionally excluded"
	}
	if marker, found := nativePreflightObservation(raw); found {
		if marker != "" {
			return "native preflight diagnostic: " + marker
		}
		return "native command failed; raw output intentionally excluded"
	}
	for _, known := range []string{"race requires cgo", "C compiler", "unexpected test package", "malformed test JSON", "unsuccessful package action", "incomplete test execution", "events after package completion", "native command start failed"} {
		if strings.Contains(string(raw), known) {
			return "native gate diagnostic: " + known
		}
	}

	failed := []string{}
	seen := map[string]bool{}
	known := nativeDiagnosticTests()
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if len(line) > 512 {
			continue
		}
		for _, prefix := range []string{"--- FAIL: ", "unsuccessful test action: "} {
			at := strings.Index(line, prefix+"Test")
			if at < 0 || (prefix == "--- FAIL: " && at != 0) {
				continue
			}
			fields := strings.Fields(line[at+len(prefix):])
			// The existing trace helper also supplies this exact legacy frame
			// without a duration. Do not extend that exception to other tests.
			legacyTrace := prefix == "--- FAIL: " && len(fields) == 1 && fields[0] == "TestNativeOwnedTraceReadBoundaries"
			if !legacyTrace && (len(fields) != 2 || !regexp.MustCompile(`^\([0-9]+(?:\.[0-9]+)?s\)$|^\(fail\)$`).MatchString(fields[1])) {
				continue
			}
			candidate := fields[0]
			candidate = strings.TrimSuffix(candidate, ":")
			if known[candidate] && len(candidate) <= 200 && strings.Trim(candidate, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_/-") == "" && !seen[candidate] && len(failed) < 16 {
				seen[candidate] = true
				failed = append(failed, candidate)
			}
		}
	}
	if len(failed) != 0 {
		diagnostic := ""
		// Closed test-only numeric/stage vocabulary: never persist captured free text.
		re := regexp.MustCompile(`P02_MANAGED_CANCEL stage=(baseline|authenticate|join|drain|private-cleanup) code=(-1|0|1|130|255)\b`)
		if match := re.FindString(string(raw)); match != "" {
			diagnostic = "; " + match
		}
		re = regexp.MustCompile(`P02_OPENSSH stage=(setup|effective-config|hook-calibration|agent-calibration|baseline|start|tree-drain|capture-read|authenticate|join|authentication-failed|agent-isolation|askpass-assertion|output-assertion|drain|private-cleanup)\b`)
		if match := re.FindString(string(raw)); match != "" {
			diagnostic += "; " + match
		}

		if records := checkresult.DownloadDiagnostics(string(raw)); len(records) > 0 {
			diagnostic += "; " + strings.Join(records, "; ")
		}
		if records := checkresult.BoundFixtureDiagnostics(string(raw), failed); len(records) > 0 {
			diagnostic += "; " + strings.Join(records, "; ")
		}
		if matches := traceBoundaryPattern.FindAllString(string(raw), 2); len(matches) > 0 {
			diagnostic += "; " + strings.Join(matches, "; ")
		}
		observations := map[string]bool{}
		for _, line := range strings.Split(string(raw), "\n") {
			if at := strings.Index(line, "P06_PTY_OBSERVATION "); at >= 0 {
				if observation := checkresult.P06PTYObservation(line[at:]); observation != "" && !observations[observation] && len(observations) < 2 {
					observations[observation] = true
					diagnostic += "; " + observation
				}
			}
		}
		if len(diagnostic) > 64<<10 {
			diagnostic = "; fixed diagnostics exceeded retention bound"
		}
		out := "failed case: " + strings.Join(failed, ", ") + diagnostic
		if extended != "" {
			out = extended + "; " + out
		}
		return out
	}
	if extended != "" {
		return extended
	}
	if category := sshFailureCategory(raw); category != "" {
		return "native SSH pattern observation: " + category
	}
	if category := compilerFailureCategory(raw); category != "" {
		return "native compiler diagnostic: " + category
	}
	return "native command failed; raw output intentionally excluded"
}

// nativeDiagnosticTests selects authored identities, never arbitrary subcase text.
func nativeDiagnosticTests() map[string]bool {
	knownTests := map[string]bool{}
	for _, phase := range []string{"P01", "P02", "P03", "P04", "P05", "P06", "P07"} {
		for _, names := range checkresult.Registry(phase) {
			for _, name := range names {
				knownTests[name] = true
			}
		}
		for _, names := range nativeRequiredPhase(phase) {
			for _, name := range names {
				knownTests[name] = true
			}
		}
	}

	// Diagnostic-only P03 selectors are authored outside the full-gate roots.
	// Consume the authoritative closed selection, not arbitrary child names.
	for _, selector := range []string{targetStopSelector, connectionDropSelector} {
		for _, name := range selectedDiagnosticCases(selector) {
			knownTests[name] = true
		}
	}
	for _, name := range []string{"TestP02OpenSSHBoundary/openssh-success", "TestP04ActivityE2E/real-pty-resize-cancel-closure", "TestP04NativeActivityClosure/actual-pty-resize-cancel-store-join", "TestTraceBoundaryDiagnosticsClosed", "TestNativeOwnedTraceReadBoundaries"} {
		knownTests[name] = true
	}
	return knownTests
}

// safeExtendedTestFailure consumes fixed Go framing and authored identities.
// Panic/race/timeout are observations, not explanations of the underlying cause.
func safeExtendedTestFailure(raw []byte) string {
	if len(raw) > outputLimit {
		return ""
	}
	category := ""
	packages, tests := []string{}, []string{}
	knownTests := nativeDiagnosticTests()
	knownPackages := map[string]bool{}
	for _, arg := range nativeTestArgsPhase("P04")[5:] {
		if strings.HasPrefix(arg, "./") {
			pkg := "github.com/ZaneL1u/share-your-terminal/" + strings.TrimPrefix(arg, "./")
			if !strings.HasSuffix(pkg, "/...") {
				knownPackages[pkg] = true
			}
		}
	}
	for _, suffix := range []string{"tests/integration", "tests/integration/nativep02", "tools/checktests", "tools/checktests/result", "tests/native"} {
		knownPackages["github.com/ZaneL1u/share-your-terminal/"+suffix] = true
	}
	seenPackages, seenTests := map[string]bool{}, map[string]bool{}
	running := false
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "panic: test timed out after 10m0s" {
			category = "test-timeout"
		} else if strings.HasPrefix(line, "panic: ") && category == "" {
			category = "test-panic"
		} else if line == "WARNING: DATA RACE" && category == "" {
			category = "race-observed"
		}
		if line == "running tests:" {
			running = true
			continue
		}
		fields := strings.Fields(line)
		if running {
			if len(fields) == 2 && strings.HasPrefix(line, "\t") && knownTests[fields[0]] && strings.HasPrefix(fields[1], "(") && strings.HasSuffix(fields[1], ")") {
				if !seenTests[fields[0]] && len(tests) < 16 {
					seenTests[fields[0]] = true
					tests = append(tests, fields[0])
				}
			} else {
				running = false
			}
		}
		if len(line) <= 512 && strings.HasPrefix(line, "FAIL\t") && len(fields) >= 2 && len(fields) <= 3 && fields[0] == "FAIL" && knownPackages[fields[1]] && !seenPackages[fields[1]] && len(packages) < 16 {
			seenPackages[fields[1]] = true
			packages = append(packages, fields[1])
		}
	}
	if category == "" {
		if len(packages) == 0 {
			return ""
		}
		category = "package-failure"
	}
	out := "native Go test diagnostic: category=" + category
	if len(packages) > 0 {
		out += "; packages=" + strings.Join(packages, ",")
	}
	if category == "test-timeout" && len(tests) > 0 {
		out += "; running=" + strings.Join(tests, ",")
	}
	return out
}

func safeCommandFailure(err error) string {
	var failure *nativeCommandDiagnostic
	if errors.As(err, &failure) {
		return failure.command
	}
	var stage remoteStageRecord
	if errors.As(err, &stage) && validRemoteStage(stage) {
		return commandFailureClassification(err) + "; " + stage.Error()
	}
	return commandFailureClassification(err)
}

func commandFailureClassification(err error) string {
	var start *commandStartFailure
	if errors.As(err, &start) {
		return "native command failure: " + start.Error()
	}
	if errors.Is(err, context.Canceled) {
		return "native command failure: cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "native command failure: deadline"
	}
	if errors.Is(err, controller.ErrPrivate) {
		return "native command failure: owned process cleanup or isolation"
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Sprintf("native command failure: child exit code %d", exit.ExitCode())
	}
	if err == nil {
		return "native command observation: no execution error; output validation rejected"
	}
	for _, known := range []string{"native command output exceeded bound"} {
		if err.Error() == known {
			return "native command failure: " + known
		}
	}
	return "native command observation: validation/unclassified; raw error excluded"
}

func nativeTestArgs() []string {
	return []string{"test", "-p=1", "-count=1", "-race", "-timeout=10m", "./internal/controller", "./internal/config", "./internal/relay", "./internal/session", "./internal/protocol", "./internal/platform", "./internal/sshserver", "./cmd/syt", "./cmd/syt-server", "./tests/integration/...", "./tests/contract", "./tools/checktests/..."}
}

func nativeTestArgsPhase(phase string) []string {
	if phase == "P06" {
		return []string{"test", "-p=1", "-count=1", "-race", "-timeout=10m", "./internal/tui", "./internal/metrics", "./internal/activity", "./internal/session", "./internal/sshserver", "./internal/controller", "./cmd/syt", "./tools/checktests/...", "./tests/integration/nativep02"}
	}
	a := nativeTestArgs()
	if phase == "P03" || phase == "P04" || phase == "P05" || phase == "P06" {
		a = append(a, "./internal/process", "./tests/native/...")
		if phase == "P05" {
			return []string{"test", "-p=1", "-count=1", "-race", "-timeout=10m", "./tests/bootstrap", "./tests/native", "-run", "^TestP05(NativeConsent|NativeCacheLease|NativeCleanup|BootstrapTrust|Consent|CacheLease|TestPublisherGuard)$"}
		}
		if phase == "P04" {
			a = append(a, "./internal/activity", "./internal/transfer")
		}
	}
	return a
}

func nativeRequired() map[string][]string {
	return map[string][]string{"github.com/ZaneL1u/share-your-terminal/tests/native": {"TestP03NativePTYResizeSignalJoin", "TestP03NativePartialStartCleanup", "TestP03NativeLaunchFailureClosesOwnedResources"}}
}

func commandDigest(root, name string, args []string) string {
	b, _ := json.Marshal(struct {
		CWD  string
		Argv []string
	}{root, append([]string{name}, args...)})
	return digest(b)
}

// nativeSourceDirectory scopes the serial engineering dispatcher to its source.
// It is process-local and must not be used concurrently with another dispatch.
func nativeSourceDirectory(source string) (func() error, error) {
	previous, e := os.Getwd()
	if e != nil {
		return nil, errEvidence
	}
	if e = os.Chdir(source); e != nil {
		return nil, errEvidence
	}
	return func() error { return os.Chdir(previous) }, nil
}

// recordNativeEventFailure consumes the validator's same typed error before the
// child error is joined and raw test2json is passed to the general sanitizer.
// This appends local failure evidence only; it cannot make a command pass.
func recordNativeEventFailure(r *nativeResult, checkErr error) {
	var failure *checkresult.NativeFailure
	if errors.As(checkErr, &failure) {
		if evidence := failure.Evidence(); evidence != "" {
			r.Limits = append(r.Limits, evidence)
		}
	}
}
