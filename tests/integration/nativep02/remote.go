package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
)

func encodedPowerShell(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return base64.StdEncoding.EncodeToString(b)
}
func remoteScript(ctx context.Context, p hostProfile, script string) ([]byte, error) {
	wrapper, e := framedPowerShell([]byte(script))
	if e != nil {
		return nil, e
	}
	return capture(ctx, "", environment(), strings.NewReader(script), "ssh", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-l", p.SSHUser, p.SSHHost, "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "+wrapper)
}

func remoteScriptP03(ctx context.Context, p hostProfile, script string, traces ...remoteTrace) ([]byte, error) {

	input := script
	if len(traces) == 1 {
		prefix, e := tracedWrapper(script, traces[0])
		if e != nil {
			return nil, e
		}
		input = prefix + script
	} else if len(traces) > 1 {
		return nil, errEvidence
	}
	wrapper, e := framedPowerShell([]byte(input))
	if e != nil {
		return nil, e
	}
	return capture(ctx, "", environment(), strings.NewReader(input), "ssh", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-l", p.SSHUser, p.SSHHost, "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "+wrapper)
}
func scp(ctx context.Context, p hostProfile, source, dest string) error {
	_, e := capture(ctx, "", environment(), nil, "scp", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no", "-o", "BatchMode=yes", "-o", "User=\""+p.SSHUser+"\"", source, dest)
	if e != nil {
		return nativeCommandError("protected native transfer failed", nil, e)
	}
	return nil
}
func sourceZip(root, path string, m manifest) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return errEvidence
	}
	z := zip.NewWriter(f)
	for _, entry := range m.Files {
		b, e := regularFile(root, entry.Path)
		if e != nil {
			z.Close()
			f.Close()
			return e
		}
		var w io.Writer
		if manifestPhase(m) == "P05" || manifestPhase(m) == "P06" {
			info, err := os.Stat(filepath.Join(root, filepath.FromSlash(entry.Path)))
			if err != nil {
				return errEvidence
			}
			header := &zip.FileHeader{Name: entry.Path, Method: zip.Deflate}
			mode := os.FileMode(0600)
			if info.Mode().Perm()&0111 != 0 {
				mode = 0700
			}
			header.SetMode(mode)
			w, e = z.CreateHeader(header)
		} else {
			w, e = z.Create(entry.Path)
		}
		if e != nil {
			z.Close()
			f.Close()
			return errEvidence
		}
		if _, e = w.Write(b); e != nil {
			z.Close()
			f.Close()
			return errEvidence
		}
	}
	return errors.Join(z.Close(), f.Close())
}
func runRemote(ctx context.Context, root string, m manifest, output string, host string, helperMode ...bool) error {
	return runRemoteSelected(ctx, root, m, output, host, "", helperMode...)
}
func runRemoteSelected(ctx context.Context, root string, m manifest, output string, host, selector string, helperMode ...bool) (err error) {
	if selector != "" && (!supportedDiagnosticSelector(selector) || manifestPhase(m) != "P03" || len(helperMode) != 2 || helperMode[0] || helperMode[1]) {
		return errEvidence
	}

	if output == "" {
		output = filepath.Join(root, "docs/testing/p02-native-windows.json")
	}
	helper := len(helperMode) >= 1 && helperMode[0]
	diagnostic := selector != "" || len(helperMode) == 2 && helperMode[1]
	p, e := loadHost(root, host)
	if (manifestPhase(m) == "P05" || manifestPhase(m) == "P06") && (p.PS7Executable == "" || !hashValue(p.PS7SHA256)) {
		return errEvidence
	}
	if e != nil {
		return e
	}
	local, e := privateTemp()
	if e != nil {
		return e
	}
	removeLocal := ownedRemoval(local)
	defer func() {
		e := removeLocal()
		if e != nil {
			invalidateResult(output)
		}
		err = errors.Join(err, e)
	}()
	var id [12]byte
	if _, e = rand.Read(id[:]); e != nil {
		return errEvidence
	}
	name := "syt-p02-" + hex.EncodeToString(id[:])
	scriptPath := "tests/integration/nativep02/remote.ps1"
	script, e := regularFile(root, scriptPath)
	if e != nil {
		return e
	}
	// All remote actions execute this source-bound script. Only fixed validated
	// operation/id/hash values are prefixed; no session fixture enters its argv.
	stageIdentity := ""
	call := func(action string, hashes map[string]string) ([]byte, error) {
		prefix := "$Phase='" + manifestPhase(m) + "'; $Action='" + action + "'; $RunID='" + name + "'; $StageIdentity='" + stageIdentity + "'; $Expected=@{"
		for _, key := range append([]string{"source.zip", "manifest.json", "nativep02.exe", "remote.ps1", "modes.json", "syt"}, coordinatedRemoteFixtures...) {
			if v := hashes[key]; v != "" {
				prefix += "'" + key + "'='" + v + "';"
			}
		}
		prefix += "};\n" + profileScript(p)
		if p06PTYDiagnostic(ctx) {
			prefix += "$P06PTYDiagnosticOnly=$true;\n"
		}
		if diagnostic {
			selection, e := remoteDiagnosticPrefix(selector)
			if e != nil {
				return nil, e
			}
			prefix += selection
		}
		if helper {
			prefix += "$TraceBoundaryOnly=$true;\n"
		}
		if manifestPhase(m) != "P03" && manifestPhase(m) != "P04" && manifestPhase(m) != "P05" && manifestPhase(m) != "P06" {
			return remoteScript(ctx, p, prefix+string(script))
		}
		if stageIdentity == "" || !traceAction(action) {
			return remoteScriptP03(ctx, p, prefix+string(script))
		}
		trace := remoteTrace{name, stageIdentity, action, digest(manifestBytes(m)), digest(script)}
		raw, callErr := remoteScriptP03(ctx, p, prefix+string(script), trace)
		if callErr != nil {
			diagnosticCtx, cancelDiagnostic := context.WithTimeout(context.Background(), 30*1e9)
			defer cancelDiagnostic()
			observed, observationErr := readRemoteStage(diagnosticCtx, p, trace, string(script))
			if observationErr == nil {
				callErr = errors.Join(callErr, observed)
				proof, marshalErr := json.MarshalIndent(observed, "", "  ")
				if marshalErr != nil || !ignoredOutput(diagnosticCtx, root, output+".failed-step.json") || os.WriteFile(output+".failed-step.json", append(proof, '\n'), 0600) != nil {
					callErr = errors.Join(callErr, errors.New("native step diagnostic preservation failed"))
				}
			}
		}
		return raw, callErr
	}
	prepared, e := call("prepare", nil)
	if e != nil {
		return nativeCommandError("protected native stage preparation failed", prepared, e)
	}
	stageIdentity = strings.TrimPrefix(strings.TrimSpace(string(prepared)), "PREPARED:")
	if len(stageIdentity) != 24 || strings.Trim(stageIdentity, "0123456789abcdef") != "" {
		return errors.New("native stage identity unavailable")
	}

	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*1e9)
		defer cancel()
		cleanupScript := "$Action='cleanup'; $RunID='" + name + "'; $StageIdentity='" + stageIdentity + "'; $Expected=@{};\n" + profileScript(p) + string(script)
		var cleanupErr error
		if manifestPhase(m) == "P03" || manifestPhase(m) == "P04" || manifestPhase(m) == "P05" || manifestPhase(m) == "P06" {
			_, cleanupErr = remoteScriptP03(cleanup, p, cleanupScript)
		} else {
			_, cleanupErr = remoteScript(cleanup, p, cleanupScript)
		}
		if cleanupErr != nil {
			invalidateResult(output)
			err = errors.Join(err, errors.New("remote owned cleanup failed"))
		}
	}()
	archive := filepath.Join(local, "source.zip")
	if e = sourceZip(root, archive, m); e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(local, "manifest.json"), manifestBytes(m), 0600); e != nil {
		return errEvidence
	}
	if e = os.WriteFile(filepath.Join(local, "remote.ps1"), script, 0600); e != nil {
		return errEvidence
	}
	env := environment("GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
	if raw, e := command(ctx, root, env, "go", "build", "-trimpath", "-buildvcs=false", "-o", filepath.Join(local, "nativep02.exe"), "./tests/integration/nativep02"); e != nil {
		return nativeCommandError("native dispatcher build failed", raw, e)
	}
	if diagnostic {
		fmt.Println("NATIVE_FIXTURE_PROGRESS stage=local-dispatcher-built")
	}
	if e = stageNativeModes(root, local, m); e != nil {
		return e
	}
	hashes := map[string]string{}
	files := []string{"source.zip", "manifest.json", "nativep02.exe", "remote.ps1"}
	if manifestPhase(m) == "P05" || manifestPhase(m) == "P06" {
		files = append(files, "modes.json")
	}
	for _, file := range files {
		b, e := os.ReadFile(filepath.Join(local, file))
		if e != nil {
			return errEvidence
		}
		hashes[file] = digest(b)
		if e = scp(ctx, p, filepath.Join(local, file), p.SSHHost+":"+name+"/"+file); e != nil {
			return e
		}
	}
	if diagnostic {
		fmt.Println("NATIVE_FIXTURE_PROGRESS stage=protected-artifacts-transferred")
	}
	raw, runErr := call("run", hashes)
	resultPath := filepath.Join(local, "result.json")
	transferErr := scp(ctx, p, p.SSHHost+":"+name+"/result.json", resultPath)
	if transferErr != nil {
		failure := remoteResultRetrievalFailure(raw, runErr, transferErr)
		var observed remoteStageRecord
		if errors.As(runErr, &observed) && validRemoteStage(observed) {
			failure = errors.Join(failure, observed)
		}
		return failure
	}
	b, e := os.ReadFile(resultPath)
	if e != nil {
		return rejectEvidence("report-read")
	}
	requirePass := runErr == nil && strings.TrimSpace(string(raw)) == "COMPLETED"
	r, e := decodeResult(b, m, requirePass && !helper && !diagnostic)
	p06FailurePreserved := false
	// Preserve a rejected P06 report before profile/fixture validation and owned
	// runtime cleanup can erase the original failure. These are unaccepted
	// synthetic-test sidecars; validation and its original error remain mandatory.
	if manifestPhase(m) == "P06" && (e != nil || runErr != nil || !r.Passed) {
		diagnosticCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		stderr := raw
		captured := filepath.Join(local, "p06-command-output.txt")
		if transfer := scp(diagnosticCtx, p, p.SSHHost+":"+name+"/result.json.p06-command-output.txt", captured); transfer == nil {
			if capturedOutput, readErr := readP05BoundedFile(captured, p06FailureOutputLimit+64); readErr == nil {
				stderr = capturedOutput
			}
		}
		if preservation := preserveRejectedP06Run(diagnosticCtx, root, output, name, b, stderr); preservation != nil {
			return errors.Join(e, runErr, preservation, errEvidence)
		}
		p06FailurePreserved = true
	}
	if e == nil && diagnostic && r.DiagnosticSelector != selector {
		e = rejectEvidence("selector")
	}
	if diagnostic && e != nil {
		return diagnosticRejectedEnvelope(output, m, b, "envelope", e)
	}
	if diagnostic && e == nil {
		// Basic decoder binds source/platform/profile. This is an unaccepted copy,
		// never a canonical PASS; it survives subsequent strict/archive rejection.
		if e := preserveUnacceptedDiagnostic(output, m, r); e != nil {
			return e
		}
	}
	if diagnostic && e == nil {
		if validateProfileResult(r, p) != nil {
			return diagnosticRejectedEnvelope(output, m, b, "profile-binding", rejectEvidence("profile"))
		}
		if r.DispatcherSHA256 != hashes["nativep02.exe"] {
			return diagnosticRejectedEnvelope(output, m, b, "profile-binding", rejectEvidence("dispatcher"))
		}
		if r.ScriptSHA256 != hashes["remote.ps1"] {
			return diagnosticRejectedEnvelope(output, m, b, "profile-binding", rejectEvidence("script"))
		}
	}
	if e == nil && validateProfileResult(r, p) != nil {
		e = rejectEvidence("profile")
	}
	if e == nil && r.DispatcherSHA256 != hashes["nativep02.exe"] {
		e = rejectEvidence("dispatcher")
	}
	if e == nil && r.ScriptSHA256 != hashes["remote.ps1"] {
		e = rejectEvidence("script")
	}

	if e == nil && helper && requirePass {
		e = validateTraceHelperResult(r, m)
	}
	if e != nil {
		if manifestPhase(m) == "P06" && !p06FailurePreserved {
			e = errors.Join(e, preserveRejectedP06Run(ctx, root, output, name, b, raw))
		}
		return e
	}
	if manifestPhase(m) == "P04" || manifestPhase(m) == "P05" || manifestPhase(m) == "P06" || diagnostic {
		archive := filepath.Join(local, "result-source.zip")
		if e = scp(ctx, p, p.SSHHost+":"+name+"/result.json.sources-"+digest(manifestBytes(m))+".zip", archive); e != nil {
			if diagnostic {
				return diagnosticRejectedEnvelope(output, m, b, "source-archive", rejectEvidence("archive"))
			}
			return errors.New("native source archive unavailable")
		}
		data, e := os.ReadFile(archive)
		if e != nil || digest(data) != r.SourceArchiveSHA256 || verifySourceArchive(archive, m) != nil || ((manifestPhase(m) == "P05" || manifestPhase(m) == "P06") && verifyP05ArchiveModes(archive, r.SourceModes, m) != nil) {
			if diagnostic {
				return diagnosticRejectedEnvelope(output, m, b, "source-archive", rejectEvidence("archive"))
			}
			return errEvidence
		}
		if os.WriteFile(sourceArchivePath(output, m), data, 0600) != nil {
			return errEvidence
		}
	}
	if validateProfileResult(r, p) != nil {
		return errEvidence
	}
	defer func() {
		r.Passed = err == nil
		if err != nil {
			r.Limits = append(r.Limits, "native attempt failed before complete coordinated acceptance")
		}
		if manifestPhase(m) == "P04" || manifestPhase(m) == "P05" || manifestPhase(m) == "P06" || diagnostic {
			r.ReportSHA256 = nativeReportChecksum(r)
		}
		b, writeErr := json.MarshalIndent(r, "", "  ")
		if writeErr == nil {
			if manifestPhase(m) == "P06" {
				writeErr = preserveP06Evidence(output, append(b, '\n'))
			} else {
				writeErr = os.WriteFile(output, append(b, '\n'), 0600)
			}
		}
		if writeErr != nil {
			err = errors.Join(err, errEvidence)
		}
	}()
	if diagnostic {
		if validation := validateFixtureDiagnosticResult(r, m); validation != nil {
			return diagnosticRejectedEnvelope(output, m, b, "closed-case-contract", validation)
		}
		if !requirePass {
			return errors.New("targeted native fixture failed; closed source-bound evidence preserved")
		}
		return verify(root, m)
	}
	if !requirePass {
		return remoteExecutionFailure(raw, runErr, &r)
	}

	if verify(root, m) != nil {
		return errEvidence
	}
	if helper {
		if r.DispatcherSHA256 != hashes["nativep02.exe"] || r.ScriptSHA256 != hashes["remote.ps1"] {
			return errEvidence
		}
		return verify(root, m)
	}
	if manifestPhase(m) == "P05" || manifestPhase(m) == "P06" {
		if verifyReturnedNativeModes(root, m, r.SourceModes) != nil {
			return errEvidence
		}
	}
	if manifestPhase(m) == "P05" {
		if r.DispatcherSHA256 != hashes["nativep02.exe"] || r.ScriptSHA256 != hashes["remote.ps1"] || validateP05NativeResult(r, m) != nil {
			return errEvidence
		}
		return verify(root, m)
	}
	var remoteSYT string
	for _, a := range r.Artifacts {
		if a.Name == "syt" {
			remoteSYT = a.SHA256
		}
	}
	if remoteSYT == "" {
		return errEvidence
	}
	coordinated, e := coordinateControllers(ctx, root, local, p, name, call, remoteSYT, manifestPhase(m))
	if e != nil {
		// The coordinator returns only fixed stage labels, never endpoint output.
		r.Limits = append(r.Limits, e.Error())
		return e
	}
	if manifestPhase(m) == "P03" || manifestPhase(m) == "P04" || manifestPhase(m) == "P05" || manifestPhase(m) == "P06" {
		if r.DispatcherSHA256 != hashes["nativep02.exe"] {
			return errEvidence
		}
		proof, proofErr := call("controller-stdio-proof", nil)
		var stdio struct {
			Version  int      `json:"schema_version"`
			Before   []uint32 `json:"before"`
			Detached []uint32 `json:"detached"`
			Restored []uint32 `json:"restored"`
			Handles  bool     `json:"handles_restored"`
		}
		decoder := json.NewDecoder(bytes.NewReader(proof))
		decoder.DisallowUnknownFields()
		var extra any
		if proofErr != nil || len(proof) > 1024 || decoder.Decode(&stdio) != nil || decoder.Decode(&extra) != io.EOF || stdio.Version != 1 || !stdio.Handles || len(stdio.Before) != 3 || len(stdio.Detached) != 3 || len(stdio.Restored) != 3 || stdio.Before[1] != 3 || stdio.Before[2] != 3 {
			return errors.New("parent redirected streams proof invalid")
		}
		for index := range stdio.Before {
			if stdio.Before[index] > 3 || stdio.Detached[index] > 3 || stdio.Restored[index] != stdio.Before[index] {
				return errors.New("parent redirected streams proof invalid")
			}
		}
		support, proofErr := json.MarshalIndent(struct {
			Source     string          `json:"source_manifest_sha256"`
			Script     string          `json:"script_sha256"`
			Dispatcher string          `json:"dispatcher_sha256"`
			Proof      json.RawMessage `json:"proof"`
		}{digest(manifestBytes(m)), hashes["remote.ps1"], hashes["nativep02.exe"], json.RawMessage(proof)}, "", "  ")
		if proofErr != nil || !ignoredOutput(ctx, root, output+".stdio.json") || os.WriteFile(output+".stdio.json", append(support, '\n'), 0600) != nil {
			return errEvidence
		}
		r.Limits = append(r.Limits, "native console-event helper restored original redirected standard handles and cached managed writers; exact controller response marker preserved", "remote helper PTY shell not exercised: system OpenSSH without a local console requests a zero-size PTY, which the target refuses")
		r.SameSessionControllers = []string{"macos: registered helper key via system OpenSSH ssh -J authentication and exact exec; helper-client PTY shell; cancellation and unknown command not replayed", host + ": registered helper key via system OpenSSH ssh -J authentication and exact exec; console cancellation and unknown command not replayed", "one live compiled target, one registered helper key, loopback gateway forwarding only"}
	} else {
		r.SameSessionControllers = []string{"macos: registered helper key via system OpenSSH ssh -J gateway and inner SSH authentication passed", host + ": registered helper key via system OpenSSH ssh -J gateway and inner SSH authentication passed", "one live compiled target, one registered helper key, loopback gateway forwarding only"}
	}

	r.Artifacts = append(r.Artifacts, coordinated)
	if validateProfileResult(r, p) != nil {
		return errEvidence
	}
	r.Artifacts = append(r.Artifacts, artifact{"nativep02.exe", hashes["nativep02.exe"]}, artifact{"remote.ps1", hashes["remote.ps1"]})
	dispatcherArgv := remoteDispatcherArgvPS7(manifestPhase(m), p.Host, r.ToolchainSHA256 != "", manifestPhase(m) == "P05" || manifestPhase(m) == "P06" || integrationSuitePhase(manifestPhase(m)) && p.PS7Executable != "")
	r.Commands = append(r.Commands, commandRecord{dispatcherArgv, "<protected-run-directory>", true})
	r.Commands = append(r.Commands,
		coordinatedHelperRecords()[0],
		coordinatedHelperRecords()[1])
	// Coordination rebuilds and executes from this candidate too. Bind the
	// returned evidence to source after that final operation, not just before it.
	return verify(root, m)
}

// remoteExecutionFailure observes only an already decoded, source/profile-bound
// report. Its dispatcher result is distinct from failed whole-run acceptance.
func remoteExecutionFailure(raw []byte, runErr error, report *nativeResult) error {
	available, passed := report != nil, false
	if available {
		passed = report.Passed
	}
	observation := fmt.Sprintf("native dispatcher report observation: passed_available=%t passed=%t", available, passed)
	if available {
		report.Limits = append(report.Limits, observation)
	}
	failure := nativeCommandError("native Windows execution failed; sanitized failure report preserved; "+observation, raw, runErr)
	var observed remoteStageRecord
	if errors.As(runErr, &observed) && validRemoteStage(observed) {
		return errors.Join(failure, observed)
	}
	return failure
}

// stageNativeModes creates the portable source-mode contract before transfer.
// P06 uses the same protected archive/mode binding as P05; absent staging cannot
// be replaced with the coordinator's differently located report sidecar.
func stageNativeModes(root, local string, m manifest) error {
	phase := manifestPhase(m)
	switch phase {
	case "P05", "P06":
		modes, e := p05SourceModes(root, m)
		if e != nil || writeP05Modes(filepath.Join(local, "modes.json"), modes) != nil {
			return errEvidence
		}
		return nil
	case "P02", "P03", "P04":
		return nil
	default:
		return errEvidence
	}
}

// verifyReturnedNativeModes binds remote mode claims to the original local
// source, independently of remote archive/before/after self-consistency.
func verifyReturnedNativeModes(root string, m manifest, returned []p05SourceMode) error {
	if manifestPhase(m) != "P05" && manifestPhase(m) != "P06" {
		return errEvidence
	}
	expected, e := p05SourceModes(root, m)
	if e != nil || validateP05Modes(returned, m) != nil || p05ModesDigest(expected) != p05ModesDigest(returned) {
		return errEvidence
	}
	return nil
}

// preserveRejectedP06Run does not decode, repair or authorize a failed report.
// Both destinations must be ignored native evidence, and creation is exclusive.
func preserveRejectedP06Run(ctx context.Context, root, output, run string, report, stderr []byte) error {
	if !strings.HasPrefix(run, "syt-p02-") || !hexValue(strings.TrimPrefix(run, "syt-p02-"), 24) || len(report) > outputLimit {
		return errEvidence
	}
	reportPath := output + "." + run + ".rejected-report.json"
	stderrPath := output + "." + run + ".rejected-stderr.txt"
	if !ignoredOutput(ctx, root, reportPath) || !ignoredOutput(ctx, root, stderrPath) {
		return errEvidence
	}
	return writeRejectedP06Sidecars(reportPath, stderrPath, report, stderr)
}

func writeRejectedP06Sidecars(reportPath, stderrPath string, report, stderr []byte) error {
	if len(report) > outputLimit {
		return errEvidence
	}
	if e := preserveP06Evidence(reportPath, report); e != nil {
		return e
	}
	return preserveP06Evidence(stderrPath, boundedP06CommandOutput(stderr))
}
