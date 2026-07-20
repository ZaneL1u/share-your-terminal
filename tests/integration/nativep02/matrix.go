package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const linuxImage = "golang@sha256:672c944cfd07599b5f1bb179869270cdc94c6254e41db4d431259693cb286b82"

func ignoredOutput(ctx context.Context, root, path string) bool {
	if path == "" {
		return false
	}
	common, e := command(ctx, root, environment(), "git", "rev-parse", "--path-format=absolute", "--git-common-dir")
	if e != nil {
		return false
	}
	dir := strings.TrimSpace(string(common))
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(root, dir)
	}
	absolute, e := filepath.Abs(path)
	if e != nil {
		return false
	}
	rel, e := filepath.Rel(filepath.Join(dir, "native-validation"), absolute)
	if e == nil && safeRelative(filepath.ToSlash(rel)) {
		return true
	}
	wave, e := currentVerificationWave(ctx, root)
	if e != nil || filepath.Dir(absolute) != wave {
		return false
	}
	if _, e = os.Lstat(absolute); e == nil {
		return canonicalExisting(absolute)
	}
	return os.IsNotExist(e)
}
func verifyLiveSource(root string, m manifest) error {
	current, e := freezePhase(root, manifestPhase(m))
	if e != nil || !bytes.Equal(manifestBytes(current), manifestBytes(m)) {
		return errEvidence
	}
	return nil
}
func readNative(path string, m manifest, osName, arch string) (nativeResult, error) {
	var r nativeResult
	raw, e := os.ReadFile(path)
	if e != nil || len(raw) > outputLimit || checkresult.CheckJSON(raw) != nil {
		return r, errEvidence
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil {
		return r, errEvidence
	}
	var extra any
	if d.Decode(&extra) != io.EOF || !r.Passed || r.SchemaVersion != 1 || r.OS != osName || r.Arch != arch || r.Commit != m.Commit || r.Dirty != m.Dirty || r.SourceSHA256 != digest(manifestBytes(m)) || r.OSVersion == "" || !toolchain.Matches(r.Go, osName, arch) || !strings.HasPrefix(r.OpenSSH, "OpenSSH_") {
		return r, errEvidence
	}
	if manifestPhase(m) == "P04" || manifestPhase(m) == "P06" {
		if r.ReportSHA256 != nativeReportChecksum(r) || verifySourceArchive(sourceArchivePath(path, m), m) != nil {
			return r, errEvidence
		}
		data, e := os.ReadFile(sourceArchivePath(path, m))
		if e != nil || digest(data) != r.SourceArchiveSHA256 {
			return r, errEvidence
		}
	}
	// The same strict decoder checks exact build/test argv and canonical envelope.
	candidate := r
	if remoteHost(r.Host) {
		if validateRemoteEnvelope(r, m) != nil {
			return r, errEvidence
		}
		if manifestPhase(m) == "P04" && validateP04CoordinatedResult(r) != nil {
			return r, errEvidence
		}
		count := nativeLocalCommandCount(m)
		if len(r.Commands) != count+3 || len(r.Artifacts) != 6 || len(r.SameSessionControllers) != 3 {
			return r, errEvidence
		}
		candidate.Commands = r.Commands[:count]
		candidate.Artifacts = []artifact{}
		allowed := map[string]bool{"syt": true, "syt-server": true, "checktests": true}
		for _, a := range r.Artifacts {
			if allowed[a.Name] {
				candidate.Artifacts = append(candidate.Artifacts, a)
			} else if a.Name != "nativep02.exe" && a.Name != "remote.ps1" && a.Name != "same-session-macos-controller" {
				return r, errEvidence
			}
		}
	}
	if manifestPhase(m) == "P04" || manifestPhase(m) == "P06" {
		candidate.ReportSHA256 = nativeReportChecksum(candidate)
	}
	encoded, _ := json.Marshal(candidate)
	if _, e = decodeResultForPlatform(encoded, m, true, osName, arch); e != nil {
		return r, e
	}
	if (manifestPhase(m) == "P03" || manifestPhase(m) == "P04") && (r.DispatcherSHA256 == "" || r.EnvironmentSHA256 == "" || r.Privilege == "") {
		return r, errEvidence
	}
	return r, nil
}
func runMatrix(ctx context.Context, o options) (err error) {
	root, e := filepath.Abs(o.source)
	if e != nil {
		return errEvidence
	}
	for _, path := range []string{o.output, o.linuxOutput, o.macosReport, o.windowsReport} {
		if !ignoredOutput(ctx, root, path) {
			return errEvidence
		}
	}
	if o.output == o.linuxOutput || o.output == o.macosReport || o.output == o.windowsReport || o.linuxOutput == o.macosReport || o.linuxOutput == o.windowsReport {
		return errEvidence
	}
	m, e := freezePhase(root, o.phase)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, verifyLiveSource(root, m)) }()
	mac, e := readNative(o.macosReport, m, "darwin", "arm64")
	if e != nil {
		return e
	}
	win, e := readNative(o.windowsReport, m, "windows", "amd64")
	if e != nil {
		return e
	}
	p, profileErr := loadHost(root, o.windowsHost)
	if profileErr != nil || mac.Host != "local" || validateMatrixWindows(win, p) != nil {
		return errEvidence
	}
	if o.phase == "P06" && validateP06ControllerBinding(mac, win) != nil {
		return errEvidence
	}
	if o.phase == "P04" && validateP04ControllerBinding(mac, win) != nil {
		return errEvidence
	}
	// Never accept a preexisting Linux report. Every invocation executes the
	// current frozen source in its own disposable pinned actual Linux container.
	if e = runLinux(ctx, root, m, o.linuxOutput); e != nil {
		return e
	}
	linux, e := readNative(o.linuxOutput, m, "linux", "arm64")
	if e != nil {
		return e
	}
	if e = verifyLiveSource(root, m); e != nil {
		return e
	}
	type summary struct {
		SchemaVersion int               `json:"schema_version"`
		Phase         string            `json:"phase"`
		Passed        bool              `json:"passed"`
		SourceSHA256  string            `json:"source_manifest_sha256"`
		Commit        string            `json:"commit"`
		Dirty         bool              `json:"dirty_source"`
		Reports       map[string]string `json:"reports"`
		Hosts         []nativeResult    `json:"hosts"`
		Image         string            `json:"linux_image"`
	}
	reports := map[string]string{}
	for _, p := range []string{o.macosReport, o.windowsReport, o.linuxOutput} {
		b, e := os.ReadFile(p)
		if e != nil {
			return errEvidence
		}
		reports[filepath.Base(p)] = digest(b)
	}
	data, e := json.MarshalIndent(summary{1, o.phase, true, digest(manifestBytes(m)), m.Commit, m.Dirty, reports, []nativeResult{mac, win, linux}, linuxImage}, "", "  ")
	if e != nil {
		return errEvidence
	}
	if o.verifyWave {
		return preserveP06Evidence(o.output, append(data, '\n'))
	}
	return os.WriteFile(o.output, append(data, '\n'), 0600)
}

// linuxAccountFixture supplies getpwuid only inside the disposable container.
// Numeric non-root ownership and private bind permissions remain unchanged;
// host account databases, image layers and security settings are never changed.
func linuxAccountFixture(user, passwdBase, groupBase string) (string, string, error) {
	parts := strings.Split(user, ":")
	if len(parts) != 2 {
		return "", "", errEvidence
	}
	for _, part := range parts {
		n, e := strconv.ParseUint(part, 10, 32)
		if e != nil || n == 0 || strconv.FormatUint(n, 10) != part {
			return "", "", errEvidence
		}
	}
	rootUser, rootGroup, selectedGroup := false, false, false
	for index, base := range []string{passwdBase, groupBase} {
		if len(base) == 0 || len(base) > 65536 || strings.Contains(base, "\r") {
			return "", "", errEvidence
		}
		for _, line := range strings.Split(strings.TrimSuffix(base, "\n"), "\n") {
			fields := strings.Split(line, ":")
			want := 7
			if index == 1 {
				want = 4
			}
			if len(fields) != want || fields[0] == "" || fields[0] == "syt-native" {
				return "", "", errEvidence
			}
			if fields[1] != "x" && fields[1] != "!" && fields[1] != "*" {
				return "", "", errEvidence
			}
			numeric := fields[2:3]
			if index == 0 {
				numeric = fields[2:4]
			}
			for _, value := range numeric {
				n, e := strconv.ParseUint(value, 10, 32)
				if e != nil || strconv.FormatUint(n, 10) != value {
					return "", "", errEvidence
				}
			}
			if index == 0 {
				if fields[2] == parts[0] {
					return "", "", errEvidence
				}
				rootUser = rootUser || (fields[0] == "root" && fields[2] == "0" && fields[3] == "0")
			} else {
				rootGroup = rootGroup || (fields[0] == "root" && fields[2] == "0")
				selectedGroup = selectedGroup || fields[2] == parts[1]
			}
		}
	}
	if !rootUser || !rootGroup {
		return "", "", errEvidence
	}
	passwd := strings.TrimSuffix(passwdBase, "\n") + "\nsyt-native:!:" + parts[0] + ":" + parts[1] + ":owned native fixture:/runtime/home:/usr/sbin/nologin\n"
	group := strings.TrimSuffix(groupBase, "\n") + "\n"
	if !selectedGroup {
		group += "syt-native:!:" + parts[1] + ":\n"
	}
	return passwd, group, nil
}

// Preserve the native exit failure even when cleanup also fails. Readonly Go
// module directories must be removed by their owning Go cache operation before
// the host removes the original private runtime directory.
const linuxRunScript = `go run ./tests/integration/nativep02 -phase P03 -host local -source /runtime/source -manifest /runtime/manifest.json -output /runtime/linux.json
result=$?
go clean -modcache
clean=$?
if [ "$clean" -ne 0 ]; then echo P03_LINUX_MODULE_CLEANUP_FAILED >&2; fi
if [ "$result" -ne 0 ]; then exit "$result"; fi
exit "$clean"`

func runLinux(ctx context.Context, root string, m manifest, output string) (err error) {
	runtimeDir, e := privateTemp()
	if e != nil {
		return e
	}
	remove := ownedRemoval(runtimeDir)
	defer func() { err = errors.Join(err, remove()) }()
	source := filepath.Join(runtimeDir, "source")
	if e = controllerPrivateDirectory(source); e != nil {
		return e
	}
	if e = stage(root, source, m); e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(runtimeDir, "manifest.json"), manifestBytes(m), 0600); e != nil {
		return errEvidence
	}
	if e = stageLinuxModes(root, runtimeDir, m); e != nil {
		return e
	}
	for _, name := range []string{"cache", "go", "home"} {
		if e = os.Mkdir(filepath.Join(runtimeDir, name), 0700); e != nil {
			return errEvidence
		}
	}
	script := linuxRunScript
	if manifestPhase(m) == "P04" || manifestPhase(m) == "P06" {
		script = strings.ReplaceAll(linuxRunScript, "-phase P03", "-phase "+manifestPhase(m))
	}
	user := numericUser()
	var random [12]byte
	if _, e = rand.Read(random[:]); e != nil {
		return errEvidence
	}
	container := "syt-p03-" + hex.EncodeToString(random[:])
	version, e := command(ctx, root, environment(), "docker", "version", "--format", "{{.Server.Version}}")
	if e != nil || strings.TrimSpace(string(version)) != "29.4.0" {
		return nativeCommandError("required Docker runtime unavailable", version, e)
	}
	accountName := container + "-accounts"
	accountCleanup := ownedContainerCleanup(runtimeDir, "accounts.cid", accountName)
	defer func() { err = errors.Join(err, accountCleanup()) }()
	base, accountErr := command(ctx, root, environment(), "docker", "run", "--rm", "--cidfile", filepath.Join(runtimeDir, "accounts.cid"), "--name", accountName, "--platform", "linux/arm64", "--user", user, "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", linuxImage, "sh", "-c", "cat /etc/passwd; printf '\nP03_NATIVE_GROUP\n'; cat /etc/group")
	pieces := strings.Split(string(base), "\nP03_NATIVE_GROUP\n")
	if accountErr != nil || len(pieces) != 2 {
		return nativeCommandError("Linux NSS fixture base unavailable", base, accountErr)
	}
	passwd, group, accountErr := linuxAccountFixture(user, pieces[0], pieces[1])
	if accountErr != nil {
		return accountErr
	}
	for name, data := range map[string]string{"passwd": passwd, "group": group} {
		if os.WriteFile(filepath.Join(runtimeDir, name), []byte(data), 0600) != nil {
			return errEvidence
		}
	}
	args := []string{"run", "--rm", "--cidfile", filepath.Join(runtimeDir, "native.cid"), "--name", container, "--platform", "linux/arm64", "--user", user, "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--pids-limit", "512", "--mount", "type=bind,source=" + runtimeDir + ",target=/runtime", "--mount", "type=bind,source=" + filepath.Join(runtimeDir, "passwd") + ",target=/etc/passwd,readonly", "--mount", "type=bind,source=" + filepath.Join(runtimeDir, "group") + ",target=/etc/group,readonly", "--workdir", "/runtime/source", "--env", "HOME=/runtime/home", "--env", "GOTOOLCHAIN=local", "--env", "GOFLAGS=-mod=readonly -buildvcs=false", "--env", "GOENV=off", "--env", "GOWORK=off", "--env", "GOPATH=/runtime/go", "--env", "GOCACHE=/runtime/cache", "--env", "CGO_ENABLED=0", linuxImage, "sh", "-c", script}
	runEnv := environment()
	invocation, _ := json.Marshal(args)
	originalDir, openErr := os.Open(runtimeDir)
	if openErr != nil {
		return errEvidence
	}
	originalInfo, statErr := originalDir.Stat()
	if statErr != nil {
		originalDir.Close()
		return errEvidence
	}
	originalSys, sysErr := json.Marshal(originalInfo.Sys())
	if sysErr != nil || originalDir.Close() != nil {
		return errEvidence
	}
	accountCID, cidErr := containerID(runtimeDir, "accounts.cid")
	if cidErr != nil {
		return errEvidence
	}
	fixture := struct {
		Source             string          `json:"source_manifest_sha256"`
		User               string          `json:"numeric_user"`
		Image              string          `json:"image"`
		Passwd             string          `json:"passwd_sha256"`
		Group              string          `json:"group_sha256"`
		Script             string          `json:"script_sha256"`
		Invocation         string          `json:"invocation_sha256"`
		Environment        string          `json:"host_environment_sha256"`
		RuntimeOriginal    json.RawMessage `json:"original_runtime_directory_metadata"`
		AccountCID         string          `json:"account_container_id"`
		NativeCID          string          `json:"native_container_id,omitempty"`
		NativeRunSucceeded bool            `json:"native_command_succeeded"`
	}{digest(manifestBytes(m)), user, linuxImage, digest([]byte(passwd)), digest([]byte(group)), digest([]byte(script)), digest(invocation), digest([]byte(strings.Join(runEnv, "\x00"))), originalSys, accountCID, "", false}
	fixtureBytes, _ := json.MarshalIndent(fixture, "", "  ")
	if !ignoredOutput(ctx, root, output+".fixture.json") || os.WriteFile(output+".fixture.json", append(fixtureBytes, '\n'), 0600) != nil {
		return errEvidence
	}
	nativeCleanup := ownedContainerCleanup(runtimeDir, "native.cid", container)
	defer func() { err = errors.Join(err, nativeCleanup()) }()
	raw, runErr := command(ctx, root, runEnv, "docker", args...)
	fixture.NativeCID, cidErr = containerID(runtimeDir, "native.cid")
	fixture.NativeRunSucceeded = runErr == nil
	fixtureBytes, _ = json.MarshalIndent(fixture, "", "  ")
	if os.WriteFile(output+".fixture.json", append(fixtureBytes, '\n'), 0600) != nil {
		return errEvidence
	}
	if runErr == nil && cidErr != nil {
		return errEvidence
	}
	if manifestPhase(m) == "P04" || manifestPhase(m) == "P06" {
		data, e := os.ReadFile(sourceArchivePath(filepath.Join(runtimeDir, "linux.json"), m))
		if e != nil || os.WriteFile(sourceArchivePath(output, m), data, 0600) != nil {
			return errEvidence
		}
		if os.WriteFile(output+".manifest.json", manifestBytes(m), 0600) != nil {
			return errEvidence
		}
	}
	reportPath := filepath.Join(runtimeDir, "linux.json")
	b, readErr := os.ReadFile(reportPath)
	if readErr == nil {
		if manifestPhase(m) == "P06" {
			e = preserveP06Evidence(output, b)
		} else {
			e = os.WriteFile(output, b, 0600)
		}
		if e != nil {
			return errEvidence
		}
	}
	if runErr != nil {
		return nativeCommandError("fresh Linux execution failed", raw, runErr)
	}
	if readErr != nil || verify(source, m) != nil || rejectExtraSource(source, m) != nil || verifyLiveSource(root, m) != nil {
		return errEvidence
	}
	return nil
}

// stageLinuxModes supplies the same original portable mode contract to the
// staged -manifest P06 dispatcher as local macOS and Windows producers.
func stageLinuxModes(root, runtimeDir string, m manifest) error {
	switch manifestPhase(m) {
	case "P06":
		modes, e := p05SourceModes(root, m)
		if e != nil || writeP05Modes(filepath.Join(runtimeDir, "linux.json.modes.json"), modes) != nil {
			return errEvidence
		}
		return nil
	case "P03", "P04":
		return nil
	default:
		return errEvidence
	}
}

// verificationWave contains only the engine's immutable routing metadata.
// Native evidence remains subject to its existing source and privacy validators.
type verificationWave struct {
	SchemaVersion   int    `json:"schema_version"`
	Stage           string `json:"stage"`
	Revision        string `json:"revision"`
	Checkout        string `json:"checkout"`
	OutputDirectory string `json:"output_directory"`
}

// canonicalExisting refuses alias, symlink and reparse components rather than
// authorizing the target of an attacker-controlled evidence path.
func canonicalExisting(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil || resolved != path {
		return false
	}
	for at := path; ; at = filepath.Dir(at) {
		info, e := os.Lstat(at)
		if e != nil || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if parent := filepath.Dir(at); parent == at {
			break
		}
	}
	return true
}

func currentVerificationWave(ctx context.Context, root string) (string, error) {
	directory, wave, stage, revision, checkout := os.Getenv("SA_VERIFY_OUTPUT_DIR"), os.Getenv("SA_VERIFY_WAVE_ID"), os.Getenv("SA_VERIFY_STAGE"), os.Getenv("SA_VERIFY_REVISION"), os.Getenv("SA_VERIFY_CHECKOUT")
	if directory == "" || wave == "" || revision == "" || checkout == "" || !canonicalExisting(root) || !filepath.IsAbs(checkout) || filepath.Clean(checkout) != root || !canonicalExisting(filepath.Clean(checkout)) || !canonicalExisting(directory) {
		return "", errEvidence
	}
	if stage != "worker" && stage != "combined" && stage != "phase" && stage != "post-hook" && stage != "milestone" {
		return "", errEvidence
	}
	validID := func(value, prefix string) bool {
		if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+32 {
			return false
		}
		suffix := strings.TrimPrefix(value, prefix)
		_, e := hex.DecodeString(suffix)
		return e == nil && strings.ToLower(suffix) == suffix
	}
	if !validID(wave, "verify-") || filepath.Base(directory) != wave || !validID(filepath.Base(filepath.Dir(directory)), "run-") {
		return "", errEvidence
	}
	common, e := command(ctx, root, environment(), "git", "rev-parse", "--path-format=absolute", "--git-common-dir")
	if e != nil {
		return "", errEvidence
	}
	commonDir := filepath.Clean(strings.TrimSpace(string(common)))
	if !canonicalExisting(commonDir) || filepath.Dir(filepath.Dir(directory)) != filepath.Join(commonDir, "spec-autonomous", "runs") {
		return "", errEvidence
	}
	head, e := command(ctx, root, environment(), "git", "rev-parse", "HEAD")
	if e != nil || strings.TrimSpace(string(head)) != revision {
		return "", errEvidence
	}
	path := filepath.Join(directory, "wave.json")
	if !canonicalExisting(path) {
		return "", errEvidence
	}
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 16384 {
		return "", errEvidence
	}
	file, e := os.Open(path)
	if e != nil {
		return "", errEvidence
	}
	opened, statErr := file.Stat()
	if statErr != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		file.Close()
		return "", errEvidence
	}
	raw, readErr := io.ReadAll(io.LimitReader(file, 16385))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(raw) > 16384 || checkresult.CheckJSON(raw) != nil {
		return "", errEvidence
	}
	var metadata verificationWave
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var extra any
	if decoder.Decode(&metadata) != nil || decoder.Decode(&extra) != io.EOF || metadata.SchemaVersion != 1 || metadata.Stage != stage || metadata.Revision != revision || metadata.Checkout != checkout || metadata.OutputDirectory != directory {
		return "", errEvidence
	}
	return directory, nil
}

func resolveVerifyWave(ctx context.Context, o options) (options, error) {
	if o.manifest != "" || o.output != "" || o.macosReport != "" || o.windowsReport != "" || o.linuxOutput != "" || o.fixtureDiagnosticsOnly || o.fixtureDiagnosticSelector != "" || o.traceBoundaryOnly || o.p06PTYDiagnosticOnly || o.phase != "P06" {
		return o, errEvidence
	}
	directory, e := currentVerificationWave(ctx, o.source)
	if e != nil {
		return o, e
	}
	switch o.host {
	case "local":
		o.output = filepath.Join(directory, "macos.json")
	case "windows-vm":
		o.output = filepath.Join(directory, "windows.json")
	case "matrix":
		o.output = filepath.Join(directory, "matrix.json")
		o.linuxOutput = filepath.Join(directory, "linux.json")
		o.macosReport = filepath.Join(directory, "macos.json")
		o.windowsReport = filepath.Join(directory, "windows.json")
	default:
		return o, errEvidence
	}
	outputs := []string{o.output}
	if o.host == "matrix" {
		outputs = append(outputs, o.linuxOutput)
	}
	for _, output := range outputs {
		// A failed run owns its full basename family as well. Never overwrite a
		// report, failed diagnostic, manifest, modes or archive from that invocation.
		matches, e := filepath.Glob(output + "*")
		if e != nil || len(matches) != 0 {
			return o, errEvidence
		}
	}
	// Protect only the validated current wave, preserving wave.json bytes and
	// inherited subprocess umask. Other runs/common runtime remain untouched.
	if os.Chmod(directory, 0700) != nil || controller.CheckDirectory(directory) != nil {
		return o, errEvidence
	}
	return o, nil
}
