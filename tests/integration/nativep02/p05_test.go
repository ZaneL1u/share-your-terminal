package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func TestP05WholeSourceModeArchiveClosure(t *testing.T) {
	root := t.TempDir()
	files := []sourceFile{{"a.sh", digest([]byte("a"))}, {"b.go", digest([]byte("b"))}}
	m := manifest{"P05", 1, strings.Repeat("a", 40), true, files}
	if e := os.WriteFile(filepath.Join(root, "a.sh"), []byte("a"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "b.go"), []byte("b"), 0600); e != nil {
		t.Fatal(e)
	}
	modes, e := p05SourceModes(root, m)
	if e != nil {
		t.Fatal(e)
	}
	archive := filepath.Join(t.TempDir(), "sources.zip")
	if e = ensureP05SourceArchive(root, archive, m, modes); e != nil {
		t.Fatal(e)
	}
	if verifyP05ArchiveModes(archive, modes, m) != nil {
		t.Fatal("genuine archive refused")
	}
	for _, name := range []string{"missing", "duplicate", "path-swapped", "hash", "mode"} {
		t.Run(name, func(t *testing.T) {
			v := append([]p05SourceMode(nil), modes...)
			switch name {
			case "missing":
				v = v[:1]
			case "duplicate":
				v[1] = v[0]
			case "path-swapped":
				v[0], v[1] = v[1], v[0]
			case "hash":
				v[0].SHA256 = strings.Repeat("f", 64)
			case "mode":
				v[0].Executable = !v[0].Executable
			}
			if verifyP05ArchiveModes(archive, v, m) == nil {
				t.Fatal("altered mode binding accepted")
			}
		})
	}
	var raw bytes.Buffer
	z := zip.NewWriter(&raw)
	for i, f := range files {
		h := &zip.FileHeader{Name: f.Path, Method: zip.Deflate}
		mode := os.FileMode(0600)
		if !modes[i].Executable {
			mode = 0700
		}
		h.SetMode(mode)
		w, _ := z.CreateHeader(h)
		w.Write([]byte(strings.TrimSuffix(f.Path, filepath.Ext(f.Path))))
	}
	z.Close()
	changed := filepath.Join(t.TempDir(), "changed.zip")
	os.WriteFile(changed, raw.Bytes(), 0600)
	if verifyP05ArchiveModes(changed, modes, m) == nil {
		t.Fatal("altered archive mode accepted")
	}
	if excludedPhase("docs/testing/p05-bootstrap.md", "P05") || excludedPhase("docs/testing/p04-transfer-activity.md", "P05") {
		t.Fatal("P05 authored source excluded")
	}
}
func TestP05DispatcherAndProofBoundaries(t *testing.T) {
	if len(nativeTestBuilds("P05")) != 2 || nativeTestBuilds("P05")[0].pkg != "./tests/bootstrap" || nativeTestBuilds("P05")[1].pkg != "./tests/native" {
		t.Fatal("test package selector changed")
	}
	if len(p05ExpectedCommands()) != 9 {
		t.Fatal("command cardinality")
	}
	if len(p05ExpectedCases("darwin")) != 11 || len(p05ExpectedCases("windows")) != 23 {
		t.Fatal("closed case set")
	}
	for _, raw := range []string{`{}`, `{"schema_version":1,"unknown":true}`, `{"schema_version":1,"schema_version":1}`, `{} {}`} {
		t.Run(raw, func(t *testing.T) {
			p, e := decodeP05Fixture([]byte(raw))
			if e == nil && validateP05Fixture(p, nativeResult{OS: "darwin", Arch: "arm64"}, manifest{}) == nil {
				t.Fatal("incomplete or duplicate proof accepted")
			}
		})
	}
	r := nativeResult{SchemaVersion: 1, OS: "darwin", Arch: "arm64", Passed: true}
	r.ReportSHA256 = nativeReportChecksum(r)
	m := manifest{"P05", 1, strings.Repeat("a", 40), true, []sourceFile{{"source", strings.Repeat("b", 64)}}}
	for _, name := range []string{"missing-cases", "helper-only", "wrong-phase", "replayed", "profile", "privilege", "command", "output", "assets", "publisher", "test-package"} {
		t.Run(name, func(t *testing.T) {
			v := r
			switch name {
			case "helper-only":
				v.Scope = traceHelperScope
			case "wrong-phase":
				v.Gate.Phase = "P04"
			case "replayed":
				v.SourceAfterSHA256 = strings.Repeat("e", 64)
			case "profile":
				v.Profile = "other"
			case "privilege":
				v.Privilege = "token-unavailable"
			case "command":
				v.Commands = []commandRecord{{[]string{"echo", "PASS"}, "<frozen-source>", true}}
			case "output":
				v.Passed = false
			case "assets":
				v.Artifacts = []artifact{{"syt", strings.Repeat("f", 64)}}
			case "publisher":
				v.P05Fixture = &p05FixtureProof{Publisher: "production"}
			case "test-package":
				v.TestBinaries = []artifact{{"integration.test", strings.Repeat("f", 64)}}
			}
			v.ReportSHA256 = nativeReportChecksum(v)
			if validateP05NativeResult(v, m) == nil {
				t.Fatal("incomplete proof accepted")
			}
			raw, _ := json.Marshal(v)
			if _, e := decodeResultForPlatform(raw, m, true, "darwin", "arm64"); e == nil {
				t.Fatal("strict result consumer accepted incomplete evidence")
			}
		})
	}
}

// A complete synthetic envelope exercises rejection after the positive consumer
// succeeds. These unit values do not claim native execution or release identity.
func p05ConsumerFixture(t *testing.T) (nativeResult, manifest) {
	t.Helper()
	root, e := filepath.Abs(".")
	if e != nil {
		t.Fatal(e)
	}
	var template, remote []byte
	for {
		template, e = os.ReadFile(filepath.Join(root, "scripts", "bootstrap", "bootstrap.sh"))
		if e == nil {
			remote, e = os.ReadFile(filepath.Join(root, "tests", "integration", "nativep02", "remote.ps1"))
			break
		}
		p := filepath.Dir(root)
		if p == root {
			t.Fatal("source template missing")
		}
		root = p
	}
	if e != nil {
		t.Fatal(e)
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	p := release.PublisherPolicy{Publisher: "test-p05-native", Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	want := release.Expectation{Version: "0.0.0-p05-synthetic", OS: "darwin", Arch: "arm64", Asset: "syt.tar.gz"}
	script, e := release.RenderBootstrap(template, p, want)
	if e != nil {
		t.Fatal(e)
	}
	p.ScriptSHA256 = digest(script)
	manifestBytes, e := (release.Manifest{Publisher: p.Publisher, Version: want.Version, OS: want.OS, Arch: want.Arch, Asset: want.Asset, Size: 1, SHA256: digest([]byte("archive")), BinarySize: 1, BinarySHA256: digest([]byte("binary"))}).Encode()
	if e != nil {
		t.Fatal(e)
	}
	sig, e := release.SignManifest(manifestBytes, key, p)
	if e != nil {
		t.Fatal(e)
	}
	mod, exp, e := p.PublicParameters()
	if e != nil {
		t.Fatal(e)
	}
	m := manifest{"P05", 1, strings.Repeat("a", 40), true, []sourceFile{{"scripts/bootstrap/bootstrap.sh", digest(template)}, {"tests/integration/nativep02/remote.ps1", digest(remote)}, {"internal/consent/local.go", digest([]byte("synthetic consent source"))}}}
	hash := strings.Repeat("c", 64)
	gate := checkresult.Registry("P05")
	for _, v := range gate {
		sort.Strings(v)
	}
	gate[checkresult.NativePackage] = p05NativeCaseNames("darwin")
	bootstrapURL := "https://127.0.0.1:443/bootstrap"
	launcher, e := release.TrustedLauncher(script, bootstrapURL, p, want.OS)
	if e != nil {
		t.Fatal(e)
	}
	proof := p05FixtureProof{BootstrapURL: bootstrapURL, Launcher: launcher, LauncherSHA256: digest([]byte(launcher)), Shells: []p05ShellProof{{"sh", "3.2-synthetic", hash}}, SchemaVersion: 1, OS: "darwin", Arch: "arm64", Publisher: p.Publisher, Bindings: []p05Binding{{"syt", digest([]byte("binary"))}, {"syt-server", digest([]byte("server"))}, {"bootstrap", digest(script)}, {"manifest", digest(manifestBytes)}, {"signature", digest(sig)}, {"archive", digest([]byte("archive"))}, {"publisher-certificate", hash}}, Cases: p05ExpectedCases("darwin"), Script: script, Template: template, Manifest: manifestBytes, Signature: sig, Modulus: mod, Exponent: exp}
	r := nativeResult{SchemaVersion: 1, Host: "local", OS: "darwin", Arch: "arm64", OSVersion: "synthetic-unit", Go: "go version " + toolchain.Name() + " darwin/arm64", PowerShell: "not-applicable", OpenSSH: "OpenSSH_synthetic", Commit: m.Commit, Dirty: m.Dirty, SourceSHA256: digest(manifestBytesForP05(m)), SourceArchiveSHA256: hash, DispatcherSHA256: hash, ScriptSHA256: digest(remote), EnvironmentSHA256: hash, InvocationSHA256: hash, WorkingDirectorySHA256: hash, Privilege: "effective_uid=501", Passed: true, Gate: gateResult{SchemaVersion: 1, Phase: "P05", Passed: true, Cases: gate}, P05Fixture: &proof, Commands: p05ExpectedCommands(), NativeCases: gate[checkresult.NativePackage], Artifacts: []artifact{{"checktests", hash}, {"syt", digest([]byte("binary"))}, {"syt-server", digest([]byte("server"))}}, TestBinaries: []artifact{{"bootstrap.test", hash}, {"native.test", hash}}, SourceModes: []p05SourceMode{{m.Files[0].Path, m.Files[0].SHA256, true}, {m.Files[1].Path, m.Files[1].SHA256, false}, {m.Files[2].Path, m.Files[2].SHA256, false}}}

	redirectFixture := proof
	redirectFixture.Cases = []string{}
	redirectFixture.ResultFixtures = nil
	redirect := &p05RedirectProof{SchemaVersion: 1, OS: r.OS, Arch: r.Arch, NativeSHA256: hash, Fixtures: []p05FixtureProof{redirectFixture}}
	for _, name := range p05RedirectCaseNames(r.OS, false) {
		decision := "denied"
		switch {
		case strings.HasSuffix(name, "Yes"):
			decision = "yes"
		case strings.HasSuffix(name, "No"):
			decision = "no"
		case name == "redirected-hidden-invitation":
			decision = "hidden"
		case name == "redirected-local-output":
			decision = "output"
		}
		terminal := name != "absent-terminal-forged-pipe"
		redirect.Facts = append(redirect.Facts, p05RedirectFact{Name: name, Decision: decision, StreamsRedirected: true, TerminalAvailable: terminal, PipeUntouched: true, LocalOnly: true, ModesRestored: terminal, OwnedCleanup: true, ExactStreams: true, Run: true, Passed: true})
	}
	proof.Redirect = redirect
	for _, cases := range p05ConsentUnitCases(r.OS) {
		proof.ConsentUnits = append(proof.ConsentUnits, p05ConsentUnitProof{1, r.OS, p05ConsentSourceDigest(m), cases, true})
	}
	r.SourceBeforeSHA256 = r.SourceSHA256
	r.SourceAfterSHA256 = r.SourceSHA256
	r.SourceModesBeforeSHA256 = p05ModesDigest(r.SourceModes)
	r.SourceModesAfterSHA256 = r.SourceModesBeforeSHA256
	for _, shell := range proof.Shells {
		for _, stage := range []string{"cold", "warm"} {
			fetch := "one"
			if stage == "warm" {
				fetch = "none"
			}
			proof.CachedVersions = append(proof.CachedVersions, p05CachedVersionFact{1, "TestP05NativeOneLine/" + shell.Name + "-cached-version-no-redownload", stage, r.SourceModesBeforeSHA256, hash, shell.SHA256, digest([]byte("binary")), "zero", false, true, true, "empty", fetch, "passed"})
		}
		proof.HeadlessVersions = append(proof.HeadlessVersions, p05HeadlessVersionProof{Name: shell.Name + "-headless-version-exact-result", SourceModesSHA256: r.SourceModesBeforeSHA256, NativeSHA256: hash, ShellSHA256: shell.SHA256, TerminalAbsent: true, ExactStdout: true, EmptyStderr: true, ExitZero: true, SignedFetches: true, OwnedCleanup: true, Run: true, Passed: true})
	}
	redirect.SourceModesSHA256 = r.SourceModesBeforeSHA256
	redirect.CheckerSHA256 = hash
	for range r.Commands {
		r.CommandSHA256 = append(r.CommandSHA256, hash)
	}
	r.ReportSHA256 = nativeReportChecksum(r)
	if validateP05NativeResult(r, m) != nil {
		t.Fatal("complete positive synthetic consumer fixture rejected")
	}
	raw, _ := json.Marshal(r)
	if _, e := decodeResultForPlatform(raw, m, true, "darwin", "arm64"); e != nil {
		t.Fatal("strict positive consumer", e)
	}
	return r, m
}
func manifestBytesForP05(m manifest) []byte { return manifestBytes(m) }
func TestP05CompleteProofMutationClosure(t *testing.T) {
	base, m := p05ConsumerFixture(t)
	for _, name := range []string{"source", "mode", "archive", "script", "signed-manifest", "final-binary", "publisher", "test-package", "profile", "privilege", "command", "stdout-exit", "missing-case", "missing-console-contract", "missing-console-Unicode", "replayed", "helper-only", "before-after", "duplicate-binding", "shell-version", "shell-executable", "launcher", "launcher-digest", "publisher-url"} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(base)
			var r nativeResult
			json.Unmarshal(raw, &r)
			switch name {
			case "launcher":
				r.P05Fixture.Launcher += " exit 0"
				r.P05Fixture.LauncherSHA256 = digest([]byte(r.P05Fixture.Launcher))
			case "launcher-digest":
				r.P05Fixture.LauncherSHA256 = strings.Repeat("d", 64)
			case "publisher-url":
				r.P05Fixture.BootstrapURL = "https://publisher.example/bootstrap"
			case "source":
				r.SourceSHA256 = strings.Repeat("d", 64)
			case "mode":
				r.SourceModesAfterSHA256 = strings.Repeat("d", 64)
			case "archive":
				r.P05Fixture.Bindings[5].SHA256 = strings.Repeat("d", 64)
			case "script":
				r.P05Fixture.Script[0] ^= 1
			case "signed-manifest":
				r.P05Fixture.Manifest[0] ^= 1
			case "final-binary":
				r.Artifacts[1].SHA256 = strings.Repeat("d", 64)
			case "publisher":
				r.P05Fixture.Publisher = "production"
			case "test-package":
				r.TestBinaries[0].Name = "integration.test"
			case "profile":
				r.Profile = "other"
			case "privilege":
				r.Privilege = "token-unavailable"
			case "command":
				r.Commands[6].Argv[0] = "echo"
			case "stdout-exit":
				r.Commands[6].Passed = false
			case "missing-case":
				r.Gate.Cases[checkresult.NativePackage] = r.Gate.Cases[checkresult.NativePackage][:1]
				r.NativeCases = r.Gate.Cases[checkresult.NativePackage]
			case "missing-console-contract", "missing-console-Unicode":
				removed := "TestP05NativeOneLine/local-console-contract"
				if name == "missing-console-Unicode" {
					removed += "/unsupported-Unicode"
				}
				cases := r.Gate.Cases[checkresult.NativePackage]
				kept := []string{}
				for _, c := range cases {
					if c != removed {
						kept = append(kept, c)
					}
				}
				if len(kept) == len(cases) {
					t.Fatal("mandatory console case absent from fixture")
				}
				r.Gate.Cases[checkresult.NativePackage] = kept
				r.NativeCases = kept
			case "replayed":
				r.P05Fixture.Cases[0] = "stale-case"
			case "helper-only":
				r.Scope = traceHelperScope
			case "before-after":
				r.SourceAfterSHA256 = strings.Repeat("d", 64)
			case "duplicate-binding":
				r.P05Fixture.Bindings[1] = r.P05Fixture.Bindings[0]
			case "shell-version":
				r.P05Fixture.Shells = nil
			case "shell-executable":
				r.P05Fixture.Shells[0].SHA256 = "invalid"
			}
			r.ReportSHA256 = nativeReportChecksum(r)
			encoded, _ := json.Marshal(r)
			if _, e := decodeResultForPlatform(encoded, m, true, "darwin", "arm64"); e == nil {
				t.Fatal("altered complete envelope accepted")
			}
		})
	}
}

func TestP05BoundedProofReaders(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "proof")
	m := manifest{"P05", 1, strings.Repeat("a", 40), true, []sourceFile{{"source", strings.Repeat("b", 64)}}}
	for _, spec := range []struct {
		name  string
		limit int
		read  func(string) error
	}{{"fixture", p05FixtureProofLimit, func(path string) error { _, e := readP05Fixture(path); return e }}, {"modes", outputLimit, func(path string) error { _, e := readP05Modes(path, m); return e }}} {
		t.Run(spec.name, func(t *testing.T) {
			f, e := os.Create(p)
			if e != nil {
				t.Fatal(e)
			}
			if e = f.Truncate(int64(spec.limit + 1)); e != nil {
				t.Fatal(e)
			}
			f.Close()
			if spec.read(p) == nil {
				t.Fatal("oversized proof accepted")
			}
			if e = os.WriteFile(p, []byte(`{"schema_version":1`), 0600); e != nil {
				t.Fatal(e)
			}
			if spec.read(p) == nil {
				t.Fatal("truncated proof accepted")
			}
			if _, e = readP05BoundedFile(dir, int64(spec.limit)); e == nil {
				t.Fatal("nonregular input accepted")
			}
		})
	}
}

func TestP05FailureDispatcherConsumer(t *testing.T) {
	d := checkresult.P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: "TestP05NativeOneLine/pwsh.exe-real-terminal-consent/en-Yes"}
	marker := checkresult.EncodeP05Failure(d) + "\n"
	for _, tc := range []struct {
		name, os, raw string
		available     bool
	}{
		{"windows", "windows", marker, true}, {"wrong-os", "darwin", marker, false}, {"duplicate", "windows", marker + "\n" + marker, false}, {"truncated", "windows", marker[:len(marker)-1], false}, {"absent", "windows", "synthetic-secret-error", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := nativeResult{OS: tc.os}
			recordP05Failure(&r, []byte(tc.raw))
			if len(r.Limits) != 1 || r.Passed || r.Gate.Passed || r.Gate.SchemaVersion != 0 || r.P05Fixture != nil {
				t.Fatal("diagnostic changed acceptance")
			}
			if strings.Contains(r.Limits[0], "case=") != tc.available || strings.Contains(r.Limits[0], "synthetic-secret-error") {
				t.Fatal("identity disclosure")
			}
		})
	}
	if _, err := parseGatePhase([]byte(marker), nil, "P05"); err == nil {
		t.Fatal("diagnostic accepted as canonical envelope")
	}
	for _, osName := range []string{"windows", "darwin"} {
		for _, name := range p05NativeCaseNames(osName) {
			if !checkresult.P05FailureCase("native", name) && !strings.Contains(name, "/redirected-") && !strings.HasSuffix(name, "/absent-terminal-forged-pipe") {
				t.Fatal("authored native catalogue mismatch")
			}
		}
	}
}

func TestP05NoTTYDispatcherObservation(t *testing.T) {
	d := checkresult.P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: "TestP05NativeOneLine/powershell.exe-no-tty-exact-refusal", NoTTY: &checkresult.P05NoTTY{Exit: "other-nonzero", StdoutEmpty: true, StderrRefusalPresent: true, InitializerMarked: true, BootstrapRequested: true, StderrShape: "arbitrary-extra"}}
	r := nativeResult{OS: "windows"}
	recordP05Failure(&r, []byte(checkresult.EncodeP05Failure(d)+"\n"))
	if len(r.Limits) != 1 || !strings.Contains(r.Limits[0], "no_tty_exit=other-nonzero stdout_empty=true stderr_empty=false stderr_exact=false stderr_refusal_present=true initializer_marked=true bootstrap_requested=true manifest_requested=false signature_requested=false") || r.Gate.SchemaVersion != 0 || r.Passed {
		t.Fatal("safe observation lost or promoted")
	}
	invalid := nativeResult{OS: "darwin"}
	recordP05Failure(&invalid, []byte(checkresult.EncodeP05Failure(d)+"\n"))
	if strings.Contains(invalid.Limits[0], "no_tty_exit") {
		t.Fatal("wrong OS observation retained")
	}
}

func TestP05ResultFixtureBindings(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	policy := release.PublisherPolicy{Publisher: "test-p05-native", Mode: release.TestCandidate, PublicKey: &key.PublicKey, ScriptSHA256: strings.Repeat("0", 64)}
	template, e := os.ReadFile("../../../scripts/bootstrap/bootstrap.ps1")
	if e != nil {
		t.Fatal(e)
	}
	want := release.Expectation{Version: "0.0.0-p05-synthetic", OS: "windows", Arch: "amd64", Asset: "syt.zip"}
	nativeHash := digest([]byte("bound native test binary"))
	fixture := p05FixtureProof{Publisher: policy.Publisher, Template: template, Bindings: []p05Binding{{"syt", nativeHash}, {"syt-server", digest([]byte("server"))}}}
	result := nativeResult{OS: "windows", Arch: "amd64", TestBinaries: []artifact{{"native.test", nativeHash}}}
	for _, kind := range []string{"completed", "non-executable", "no-result-script", "progress-handoff"} {
		tpl := template
		if kind == "progress-handoff" {
			const checkpoint = "if($ProgressPreference -ne [Management.Automation.ActionPreference]::Continue){throw 'synthetic progress handoff not restored'}\n"
			text := strings.Replace(string(tpl), "$ErrorActionPreference='Stop'", checkpoint+"$ErrorActionPreference='Stop'", 1)
			tpl = []byte(strings.Replace(text, "if(-not $child.Start())", checkpoint+"if(-not $child.Start())", 1))
			const cleanupAnchor = "$sytCleanupProgress=$ProgressPreference\n try {\n $ProgressPreference='SilentlyContinue'"
			tpl = []byte(strings.Replace(string(tpl), cleanupAnchor, cleanupAnchor+"\n if($ProgressPreference -ne [Management.Automation.ActionPreference]::SilentlyContinue){throw 'synthetic cleanup preference not scoped'}", 1))
		}
		script, e := release.RenderBootstrap(tpl, policy, want)
		if e != nil {
			t.Fatal(e)
		}
		if kind == "no-result-script" {
			script = []byte("return\n")
		}
		binaryHash := nativeHash
		if kind == "non-executable" {
			binaryHash = digest([]byte("synthetic invalid Windows executable\n"))
		}
		p := policy
		p.ScriptSHA256 = digest(script)
		manifest := release.Manifest{Publisher: p.Publisher, Version: want.Version, OS: want.OS, Arch: want.Arch, Asset: want.Asset, Size: 7, SHA256: digest([]byte("archive")), BinarySize: 7, BinarySHA256: binaryHash}
		raw, e := manifest.Encode()
		if e != nil {
			t.Fatal(e)
		}
		sig, e := release.SignManifest(raw, key, p)
		if e != nil {
			t.Fatal(e)
		}
		url := "https://127.0.0.1:9443/bootstrap"
		line, e := release.TrustedLauncher(script, url, p, "windows")
		if e != nil {
			t.Fatal(e)
		}
		mod, exp, e := p.PublicParameters()
		if e != nil {
			t.Fatal(e)
		}
		fixture.ResultFixtures = append(fixture.ResultFixtures, p05ResultFixtureProof{Kind: kind, BootstrapURL: url, Launcher: line, Bindings: []p05Binding{{"syt", binaryHash}, {"syt-server", digest([]byte("server"))}, {"bootstrap", digest(script)}, {"manifest", digest(raw)}, {"signature", digest(sig)}, {"archive", manifest.SHA256}, {"publisher-certificate", digest([]byte("certificate"))}}, Script: script, Manifest: raw, Signature: sig, Modulus: mod, Exponent: exp})
	}
	if validateP05ResultFixtures(fixture, result) != nil {
		t.Fatal("complete bound fixtures rejected")
	}
	for _, failure := range []string{"missing", "stale-binary", "signature", "script", "url", "launcher", "kind", "extra", "handoff-bypass", "cleanup-bypass"} {
		t.Run(failure, func(t *testing.T) {
			raw, e := json.Marshal(fixture)
			if e != nil {
				t.Fatal(e)
			}
			var changed p05FixtureProof
			if json.Unmarshal(raw, &changed) != nil {
				t.Fatal("decode")
			}
			switch failure {
			case "missing":
				changed.ResultFixtures = nil
			case "stale-binary":
				changed.ResultFixtures[0].Bindings[0].SHA256 = strings.Repeat("f", 64)
			case "signature":
				changed.ResultFixtures[0].Signature[0] ^= 1
			case "script":
				changed.ResultFixtures[2].Script = []byte("exit 0\n")
			case "url":
				changed.ResultFixtures[0].BootstrapURL = "https://publisher.example/bootstrap"
			case "launcher":
				changed.ResultFixtures[0].Launcher += ";exit 0"
			case "kind":
				changed.ResultFixtures[0].Kind = "helper-only"
			case "handoff-bypass":
				changed.ResultFixtures[3].Script = changed.ResultFixtures[0].Script
				changed.ResultFixtures[3].Bindings[2].SHA256 = digest(changed.ResultFixtures[3].Script)
			case "cleanup-bypass":
				changed.ResultFixtures[3].Script = bytes.ReplaceAll(changed.ResultFixtures[3].Script, []byte("if($ProgressPreference -ne [Management.Automation.ActionPreference]::SilentlyContinue){throw 'synthetic cleanup preference not scoped'}"), []byte("# missing cleanup preference assertion"))
				changed.ResultFixtures[3].Bindings[2].SHA256 = digest(changed.ResultFixtures[3].Script)
			case "extra":
				changed.ResultFixtures = append(changed.ResultFixtures, changed.ResultFixtures[0])
			}
			if validateP05ResultFixtures(changed, result) == nil {
				t.Fatal("unbound result fixture accepted")
			}
		})
	}
	if validateP05ResultFixtures(fixture, nativeResult{OS: "darwin"}) == nil {
		t.Fatal("unrelated native fixture accepted")
	}
}

func TestP05ProgressHandoffAnchorClosure(t *testing.T) {
	template, e := os.ReadFile("../../../scripts/bootstrap/bootstrap.ps1")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p05ProgressHandoffTemplate(template); e != nil {
		t.Fatal("current exact anchors refused")
	}
	for _, anchor := range []string{"$ErrorActionPreference='Stop'", "if(-not $child.Start())", "$sytCleanupProgress=$ProgressPreference\n try {\n $ProgressPreference='SilentlyContinue'"} {
		for _, variant := range []string{"missing", "duplicate"} {
			t.Run(variant+"-"+anchor, func(t *testing.T) {
				text := string(template)
				if variant == "missing" {
					text = strings.ReplaceAll(text, anchor, "renamed synthetic anchor")
				} else {
					text += "\n" + anchor + "\n"
				}
				if _, e := p05ProgressHandoffTemplate([]byte(text)); e == nil {
					t.Fatal("instrumentation without exact anchors accepted")
				}
			})
		}
	}
}

func TestP05LifecycleDispatcherObservation(t *testing.T) {
	d := checkresult.P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: "TestP05NativeOneLine/powershell.exe-explicit-yes-SSH-stop-reconnect-no-replay", Lifecycle: &checkresult.P05Lifecycle{Stage: "bundle-ready"}}
	r := nativeResult{OS: "windows"}
	recordP05Failure(&r, []byte(checkresult.EncodeP05Failure(d)+"\n"))
	if len(r.Limits) != 1 || !strings.Contains(r.Limits[0], "lifecycle_stage=bundle-ready") || r.Passed || r.Gate.SchemaVersion != 0 {
		t.Fatal("closed lifecycle lost or promoted")
	}
	other := nativeResult{OS: "darwin"}
	recordP05Failure(&other, []byte(checkresult.EncodeP05Failure(d)+"\n"))
	if strings.Contains(other.Limits[0], "lifecycle_stage") {
		t.Fatal("wrong OS lifecycle retained")
	}
}

func TestP05TerminalDispatcherObservation(t *testing.T) {
	d := checkresult.P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: "TestP05NativeOneLine/powershell.exe-real-terminal-consent/zh-CN-empty", Terminal: &checkresult.P05Terminal{Stage: "locale", PromptSeen: true, InputSent: true, ResultAvailable: true, HasExit: true, Exit: "expected3", RefusalPresent: true}}
	r := nativeResult{OS: "windows"}
	recordP05Failure(&r, []byte(checkresult.EncodeP05Failure(d)+"\n"))
	if len(r.Limits) != 1 || !strings.Contains(r.Limits[0], "terminal_stage=locale") || !strings.Contains(r.Limits[0], "zh_prompt_present=false") || r.Passed || r.Gate.SchemaVersion != 0 {
		t.Fatal("terminal diagnostics lost or promoted")
	}
	other := nativeResult{OS: "darwin"}
	recordP05Failure(&other, []byte(checkresult.EncodeP05Failure(d)+"\n"))
	if strings.Contains(other.Limits[0], "terminal_stage") {
		t.Fatal("wrong OS terminal retained")
	}
}

func TestP05ConcurrentDispatcherObservation(t *testing.T) {
	v := checkresult.P05Concurrent{Stage: "join", Completed: "one", FirstExit: "nonzero", FirstCode: "other", FirstStdout: "empty", FirstStderr: "nonempty", SecondExit: "unavailable", SecondCode: "unavailable", SecondStdout: "unavailable", SecondStderr: "unavailable", DownloadDelta: "one", Cleanup: true}
	d := checkresult.P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: "TestP05NativeOneLine/pwsh.exe-concurrent-cold-download-once", Concurrent: &v}
	r := nativeResult{OS: "windows"}
	recordP05Failure(&r, []byte(checkresult.EncodeP05Failure(d)+"\n"))
	if len(r.Limits) != 1 || !strings.Contains(r.Limits[0], "concurrent_stage=join") || !strings.Contains(r.Limits[0], "first_exit=nonzero") || r.Passed || r.Gate.SchemaVersion != 0 {
		t.Fatal("concurrent diagnostic lost or promoted")
	}
	other := nativeResult{OS: "darwin"}
	recordP05Failure(&other, []byte(checkresult.EncodeP05Failure(d)+"\n"))
	if strings.Contains(other.Limits[0], "concurrent_stage=") {
		t.Fatal("wrong OS concurrent observation retained")
	}
}

func TestP05RedirectProofMutationClosure(t *testing.T) {
	base, m := p05ConsumerFixture(t)
	for _, name := range []string{"missing", "duplicate", "unknown", "wrong-os", "wrong-arch", "native-hash", "fixture-identity", "case-missing", "terminal-absent", "pipe", "local-output", "restore", "cleanup", "streams", "run", "pass", "decision", "null", "missing-consent-command", "wrong-package", "wrong-flags", "command-order", "command-cwd", "false-outcome", "invalid-command-digest", "missing-command-digest", "source-modes", "checker-hash", "unit-missing", "unit-skip", "unit-source", "unit-cases"} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(base)
			var r nativeResult
			json.Unmarshal(raw, &r)
			p := r.P05Fixture.Redirect
			switch name {
			case "source-modes":
				p.SourceModesSHA256 = strings.Repeat("d", 64)
			case "checker-hash":
				p.CheckerSHA256 = strings.Repeat("d", 64)
			case "unit-missing":
				r.P05Fixture.ConsentUnits = nil
			case "unit-skip":
				r.P05Fixture.ConsentUnits[0].Completed = false
			case "unit-source":
				r.P05Fixture.ConsentUnits[0].SourceSHA256 = strings.Repeat("d", 64)
			case "unit-cases":
				r.P05Fixture.ConsentUnits[0].Cases = nil
			case "missing":
				p.Facts = p.Facts[:len(p.Facts)-1]
			case "duplicate":
				p.Facts[1] = p.Facts[0]
			case "unknown":
				p.Facts[0].Name = "unknown"
			case "wrong-os":
				p.OS = "windows"
			case "wrong-arch":
				p.Arch = "amd64"
			case "native-hash":
				p.NativeSHA256 = strings.Repeat("d", 64)
			case "fixture-identity":
				p.Fixtures[0].Bindings[0].SHA256 = strings.Repeat("d", 64)
			case "case-missing":
				r.Gate.Cases[checkresult.NativePackage] = r.Gate.Cases[checkresult.NativePackage][:1]
			case "terminal-absent":
				for i := range p.Facts {
					if p.Facts[i].Name == "absent-terminal-forged-pipe" {
						p.Facts[i].TerminalAvailable = true
					}
				}
			case "pipe":
				p.Facts[0].PipeUntouched = false
			case "local-output":
				p.Facts[0].LocalOnly = false
			case "restore":
				p.Facts[0].ModesRestored = false
			case "cleanup":
				p.Facts[0].OwnedCleanup = false
			case "streams":
				p.Facts[0].StreamsRedirected = false
			case "run":
				p.Facts[0].Run = false
			case "pass":
				p.Facts[0].Passed = false
			case "decision":
				p.Facts[0].Decision = "yes"
			case "null":
				r.P05Fixture.Redirect = nil
			case "missing-consent-command":
				r.Commands = r.Commands[:8]
			case "wrong-package":
				r.Commands[8].Argv[6] = "./tests/native"
			case "wrong-flags":
				r.Commands[8].Argv[2] = "-p=2"
			case "command-order":
				r.Commands[7], r.Commands[8] = r.Commands[8], r.Commands[7]
			case "command-cwd":
				r.Commands[8].CWD = "."
			case "false-outcome":
				r.Commands[8].Passed = false
			case "invalid-command-digest":
				r.CommandSHA256[8] = "invalid"
			case "missing-command-digest":
				r.CommandSHA256 = r.CommandSHA256[:8]
			}
			r.ReportSHA256 = nativeReportChecksum(r)
			if validateP05NativeResult(r, m) == nil {
				t.Fatal("altered redirect/command proof accepted")
			}
		})
	}
}

func TestP05RedirectFactRequiredJSONFields(t *testing.T) {
	fact := p05RedirectFact{Name: "absent-terminal-forged-pipe", Decision: "denied", StreamsRedirected: true, PipeUntouched: true, LocalOnly: true, OwnedCleanup: true, ExactStreams: true, Run: true, Passed: true}
	raw, _ := json.Marshal(fact)
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	for name := range fields {
		for _, mutation := range []string{"null", "missing"} {
			t.Run(name+"-"+mutation, func(t *testing.T) {
				var changed map[string]json.RawMessage
				json.Unmarshal(raw, &changed)
				if mutation == "null" {
					changed[name] = json.RawMessage("null")
				} else {
					delete(changed, name)
				}
				bad, _ := json.Marshal(changed)
				var decoded p05RedirectFact
				if json.Unmarshal(bad, &decoded) == nil {
					t.Fatal("missing/null required redirected fact accepted")
				}
			})
		}
	}
}

func TestP05WindowsOwnedHandleUnitReceiptBoundary(t *testing.T) {
	_, m := p05ConsumerFixture(t)
	proofs := []p05ConsentUnitProof{}
	for _, cases := range p05ConsentUnitCases("windows") {
		proofs = append(proofs, p05ConsentUnitProof{1, "windows", p05ConsentSourceDigest(m), append([]string(nil), cases...), true})
	}
	const ownedCase = "owned-input-output-restore-close-all-paths"
	seen := 0
	for _, name := range proofs[0].Cases {
		if name == ownedCase {
			seen++
		}
	}
	if seen != 1 || validateP05ConsentUnits(proofs, "windows", m) != nil {
		t.Fatal("complete Windows owned-handle unit catalogue rejected")
	}
	for _, mutation := range []string{"missing", "unknown", "duplicate", "incomplete"} {
		t.Run(mutation, func(t *testing.T) {
			raw, _ := json.Marshal(proofs)
			var changed []p05ConsentUnitProof
			json.Unmarshal(raw, &changed)
			for index, name := range changed[0].Cases {
				if name != ownedCase {
					continue
				}
				switch mutation {
				case "missing":
					changed[0].Cases = append(changed[0].Cases[:index], changed[0].Cases[index+1:]...)
				case "unknown":
					changed[0].Cases[index] = "unobserved-owned-close"
				case "duplicate":
					changed[0].Cases = append(changed[0].Cases, ownedCase)
				case "incomplete":
					changed[0].Completed = false
				}
				break
			}
			if validateP05ConsentUnits(changed, "windows", m) == nil {
				t.Fatal("incomplete or altered owned-handle completion accepted")
			}
		})
	}
}

func TestP05HeadlessVersionProofRejectsIncomplete(t *testing.T) {
	base, m := p05ConsumerFixture(t)
	for _, name := range []string{"missing", "duplicate", "case", "source-modes", "native-binary", "shell", "terminal-present", "stdout", "stderr", "exit", "fetch", "cleanup", "not-run", "not-pass", "missing-catalogue"} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(base)
			var r nativeResult
			json.Unmarshal(raw, &r)
			p := r.P05Fixture
			f := &p.HeadlessVersions[0]
			switch name {
			case "missing":
				p.HeadlessVersions = nil
			case "duplicate":
				p.HeadlessVersions = append(p.HeadlessVersions, *f)
			case "case":
				f.Name = "wrong"
			case "source-modes":
				f.SourceModesSHA256 = strings.Repeat("e", 64)
			case "native-binary":
				f.NativeSHA256 = strings.Repeat("e", 64)
			case "shell":
				f.ShellSHA256 = strings.Repeat("e", 64)
			case "terminal-present":
				f.TerminalAbsent = false
			case "stdout":
				f.ExactStdout = false
			case "stderr":
				f.EmptyStderr = false
			case "exit":
				f.ExitZero = false
			case "fetch":
				f.SignedFetches = false
			case "cleanup":
				f.OwnedCleanup = false
			case "not-run":
				f.Run = false
			case "not-pass":
				f.Passed = false
			case "missing-catalogue":
				for i, v := range p.Cases {
					if strings.Contains(v, "headless-version") {
						p.Cases = append(p.Cases[:i], p.Cases[i+1:]...)
						break
					}
				}
			}
			r.ReportSHA256 = nativeReportChecksum(r)
			if validateP05NativeResult(r, m) == nil {
				t.Fatal("incomplete headless completion accepted")
			}
		})
	}
}

func TestP05LargeAuthoredWindowsProofRead(t *testing.T) {
	// Five maximum-size public rendered scripts/templates, base64 encoded, fit
	// the explicit proof budget. Identity validation remains a separate strict
	// source/signature/asset gate; this tests the bounded transport reader only.
	template := bytes.Repeat([]byte("a"), 65536)
	p := p05FixtureProof{SchemaVersion: 1, OS: "windows", Arch: "amd64", Script: template, Template: template}
	for i := 0; i < 3; i++ {
		p.ResultFixtures = append(p.ResultFixtures, p05ResultFixtureProof{Script: template})
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) <= 200<<10 || len(raw) > p05FixtureProofLimit {
		t.Fatal("authored large proof shape did not exercise budget")
	}
	path := filepath.Join(t.TempDir(), "proof")
	if os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("large proof write failed")
	}
	redirect, e := json.Marshal(p05RedirectProof{SchemaVersion: 1, OS: "windows", Arch: "amd64"})
	if e != nil || os.WriteFile(path+".redirect", redirect, 0600) != nil {
		t.Fatal("large proof sidecar failed")
	}
	got, e := readP05Fixture(path)
	if e != nil || !bytes.Equal(got.Script, template) || len(got.ResultFixtures) != 3 || got.Redirect == nil {
		t.Fatal("large authored proof reader refused")
	}
	// An unknown field stays rejected even inside an otherwise legitimate large
	// record; the larger byte budget does not permit new proof fields.
	invalid := append([]byte(nil), raw[:len(raw)-1]...)
	invalid = append(invalid, []byte(",\"unknown\":true}")...)
	if os.WriteFile(path, invalid, 0600) != nil {
		t.Fatal("unknown field proof write failed")
	}
	if _, e = readP05Fixture(path); e == nil {
		t.Fatal("unknown field accepted in large proof")
	}
}

func TestP05SupplementalKeepsPinnedShellOnly(t *testing.T) {
	env := []string{"PATH=synthetic-system", `SYT_P05_PS7_EXECUTABLE=C:\synthetic\pwsh.exe`, "SYT_P05_PS7_SHA256=" + strings.Repeat("a", 64), "SYT_P05_NATIVE=1", "SYT_P05_FIXTURE_PROOF=synthetic-proof", "SYT_P05_NOTTY_DIAGNOSTIC=1", "SYT_P05_UNKNOWN=1"}
	got := p05SupplementalEnvironment(env)
	if !equalArgv(got, env[:3]) {
		t.Fatal("supplemental lost pinned shell or retained proof switches")
	}
	if !equalArgv(env, []string{"PATH=synthetic-system", `SYT_P05_PS7_EXECUTABLE=C:\synthetic\pwsh.exe`, "SYT_P05_PS7_SHA256=" + strings.Repeat("a", 64), "SYT_P05_NATIVE=1", "SYT_P05_FIXTURE_PROOF=synthetic-proof", "SYT_P05_NOTTY_DIAGNOSTIC=1", "SYT_P05_UNKNOWN=1"}) {
		t.Fatal("supplemental environment changed canonical input")
	}
	missing := p05SupplementalEnvironment([]string{"SYT_P05_NATIVE=1", "PATH=synthetic-system"})
	if !equalArgv(missing, []string{"PATH=synthetic-system"}) {
		t.Fatal("supplemental fabricated missing profile binding")
	}
}

func TestP05CachedVersionCompletionStrict(t *testing.T) {
	base, m := p05ConsumerFixture(t)
	for _, name := range []string{"missing", "duplicate", "case", "stage", "source", "native", "client", "shell", "exit", "stdout", "stderr", "shape", "cold-fetch", "warm-fetch", "incomplete"} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(base)
			var r nativeResult
			if json.Unmarshal(raw, &r) != nil {
				t.Fatal("fixture decode failed")
			}
			p := r.P05Fixture
			f := &p.CachedVersions[0]
			switch name {
			case "missing":
				p.CachedVersions = nil
			case "duplicate":
				p.CachedVersions = append(p.CachedVersions, *f)
			case "case":
				f.Name = "unknown"
			case "stage":
				f.Stage = "warm"
			case "source":
				f.SourceModesSHA256 = strings.Repeat("f", 64)
			case "native":
				f.NativeSHA256 = strings.Repeat("f", 64)
			case "client":
				f.ClientSHA256 = strings.Repeat("f", 64)
			case "shell":
				f.ShellSHA256 = strings.Repeat("f", 64)
			case "exit":
				f.Exit = "other-nonzero"
			case "stdout":
				f.StdoutExact = false
			case "stderr":
				f.StderrEmpty = false
			case "shape":
				f.StderrShape = "arbitrary-extra"
			case "cold-fetch":
				f.AssetFetch = "none"
			case "warm-fetch":
				p.CachedVersions[1].AssetFetch = "one"
			case "incomplete":
				f.Assertion = "owned-residue"
			}
			r.ReportSHA256 = nativeReportChecksum(r)
			if validateP05NativeResult(r, m) == nil {
				t.Fatal("incomplete cached completion accepted")
			}
		})
	}
}

func TestP05CachedScalarReceiptStrict(t *testing.T) {
	base, _ := p05ConsumerFixture(t)
	f := base.P05Fixture.CachedVersions[0]
	good, _ := json.Marshal(f)
	decode := func(raw []byte) error {
		_, e := decodeP05CachedFact(raw, f.Name, f.Stage, f.SourceModesSHA256, f.NativeSHA256, f.ClientSHA256, f.ShellSHA256)
		return e
	}
	if decode(good) != nil {
		t.Fatal("bound scalar receipt rejected")
	}
	for _, name := range []string{"missing-bool", "null-bool", "duplicate", "unknown-field", "secret-enum", "oversized", "unknown-stage", "unknown-exit", "unknown-fetch", "unknown-assertion", "wrong-fetch-assertion-stage", "contradictory-output", "wrong-binding"} {
		t.Run(name, func(t *testing.T) {
			var fields map[string]any
			json.Unmarshal(good, &fields)
			raw := good
			switch name {
			case "missing-bool":
				delete(fields, "stdout_empty")
			case "null-bool":
				fields["stdout_empty"] = nil
			case "duplicate":
				raw = append(append([]byte(nil), good[:len(good)-1]...), []byte(`,"stdout_empty":false}`)...)
			case "unknown-field":
				fields["session_private_bytes"] = "synthetic-secret"
			case "secret-enum":
				fields["stderr_shape"] = "synthetic-secret"
			case "oversized":
				raw = bytes.Repeat([]byte("x"), 2049)
			case "unknown-stage":
				fields["stage"] = "unknown"
			case "unknown-exit":
				fields["exit"] = "unknown"
			case "unknown-fetch":
				fields["asset_fetch"] = "unknown"
			case "unknown-assertion":
				fields["assertion"] = "unknown"
			case "wrong-fetch-assertion-stage":
				fields["assertion"] = "warm-fetch"
			case "contradictory-output":
				fields["stdout_empty"] = true
			case "wrong-binding":
				fields["source_modes_sha256"] = strings.Repeat("f", 64)
			}
			if name != "duplicate" && name != "oversized" {
				raw, _ = json.Marshal(fields)
			}
			if decode(raw) == nil {
				t.Fatal("invalid cached scalar receipt accepted")
			}
		})
	}
}

func TestP05CachedFailureReceiptDoesNotAccept(t *testing.T) {
	base, _ := p05ConsumerFixture(t)
	f := base.P05Fixture.CachedVersions[0]
	bin := t.TempDir()
	label, shellPath := "sh", "/bin/sh"
	if runtime.GOOS == "windows" {
		label = "powershell.exe"
		shellPath = filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", label)
	}
	f.Name = "TestP05NativeOneLine/" + label + "-cached-version-no-redownload"
	sh, e := os.ReadFile(shellPath)
	if e != nil {
		t.Fatal("bound shell unavailable")
	}
	f.ShellSHA256 = digest(sh)
	f.Exit, f.StdoutExact, f.StdoutEmpty, f.Assertion = "zero", false, true, "exact-result"
	r := nativeResult{OS: runtime.GOOS, SourceModesBeforeSHA256: f.SourceModesSHA256, TestBinaries: []artifact{{"native.test", f.NativeSHA256}}, Artifacts: []artifact{{"syt", f.ClientSHA256}}}
	body, _ := json.Marshal(f)
	if os.WriteFile(filepath.Join(bin, "p05-cached-"+label+"-cold.json"), body, 0600) != nil {
		t.Fatal("scalar fixture write failed")
	}
	d := checkresult.P05Failure{SchemaVersion: 1, Phase: "P05", Package: "native", Category: "test-failed", RootAvailable: true, Root: "TestP05NativeOneLine", CaseAvailable: true, Case: f.Name}
	marker := []byte(checkresult.EncodeP05Failure(d) + "\n")
	recordP05CachedFailure(&r, bin, marker)
	if len(r.Limits) != 1 || !strings.Contains(r.Limits[0], "stage=cold exit=zero stdout_empty=true stdout_exact=false") || r.Passed || r.Gate.Passed || r.P05Fixture != nil {
		t.Fatal("failure receipt lost facts or changed acceptance")
	}
	for _, stage := range []string{"cold", "warm"} {
		f.Stage, f.Assertion, f.AssetFetch = stage, stage+"-fetch", "other"
		body, _ = json.Marshal(f)
		os.WriteFile(filepath.Join(bin, "p05-cached-"+label+"-"+stage+".json"), body, 0600)
		r.Limits = nil
		recordP05CachedFailure(&r, bin, marker)
		if len(r.Limits) == 0 || !strings.Contains(r.Limits[len(r.Limits)-1], "asset_fetch=other assertion="+stage+"-fetch") || r.Passed || r.Gate.Passed {
			t.Fatal("failed fetch completion lost or accepted")
		}
	}
	os.Remove(filepath.Join(bin, "p05-cached-"+label+"-warm.json"))
	f.Stage = "cold"
	f.SourceModesSHA256 = strings.Repeat("f", 64)
	body, _ = json.Marshal(f)
	os.WriteFile(filepath.Join(bin, "p05-cached-"+label+"-cold.json"), body, 0600)
	r.Limits = nil
	recordP05CachedFailure(&r, bin, marker)
	if len(r.Limits) != 0 {
		t.Fatal("wrong-source failure receipt retained")
	}
}
