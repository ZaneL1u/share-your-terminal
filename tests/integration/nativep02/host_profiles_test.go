package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func syntheticProfile(host string) hostProfile {
	return hostProfile{Host: host, SSHHost: "synthetic-windows", SSHUser: "synthetic", BatchMode: true, ExpectedOS: "windows", ExpectedArch: "amd64", ExpectedPrivilege: "elevated", GoExecutable: `C:\Validation\go\bin\go.exe`, CCExecutable: `C:\Validation\compiler\bin\clang.exe`, CXXExecutable: `C:\Validation\compiler\bin\clang++.exe`}
}
func encodedProfiles(profiles map[string]hostProfile) []byte {
	b, _ := json.Marshal(hostConfig{2, profiles})
	return b
}
func TestTypedNativeProfiles(t *testing.T) {
	p := syntheticProfile("windows-vm")
	old := hostProfile{SSHHost: "synthetic-legacy", SSHUser: "Test User", BatchMode: true}
	raw := encodedProfiles(map[string]hostProfile{"windows-vm": p, "windows-legacy": old})
	got, e := parseHosts(raw, "windows-vm")
	if e != nil || got != p {
		t.Fatal("selected typed profile failed", e)
	}
	legacy, e := parseHosts(raw, "windows-legacy")
	if e != nil || legacy.SSHHost == p.SSHHost || !legacyProfile(legacy) {
		t.Fatal("legacy profile relabeled", e)
	}
	for _, host := range []string{"", "local", "matrix", "unknown", "-option"} {
		if _, e := parseHosts(raw, host); e == nil {
			t.Fatal("unknown selection accepted", host)
		}
	}
	for name, mutate := range map[string]func(*hostProfile){
		"missing-go": func(v *hostProfile) { v.GoExecutable = "" }, "missing-cc": func(v *hostProfile) { v.CCExecutable = "" }, "missing-cxx": func(v *hostProfile) { v.CXXExecutable = "" }, "wrong-OS": func(v *hostProfile) { v.ExpectedOS = "linux" }, "wrong-arch": func(v *hostProfile) { v.ExpectedArch = "arm64" }, "unknown-privilege": func(v *hostProfile) { v.ExpectedPrivilege = "administrator" }, "SSH-option": func(v *hostProfile) { v.SSHHost = "-option" }, "SSH-argv": func(v *hostProfile) { v.SSHHost = "synthetic --exec" }, "user-script": func(v *hostProfile) { v.SSHUser = "user;command" }, "batch": func(v *hostProfile) { v.BatchMode = false }, "compiler-duplicate": func(v *hostProfile) { v.CXXExecutable = v.CCExecutable },
	} {
		t.Run(name, func(t *testing.T) {
			v := p
			mutate(&v)
			if _, e := parseHosts(encodedProfiles(map[string]hostProfile{"windows-vm": v}), "windows-vm"); e == nil {
				t.Fatal("unsafe profile accepted")
			}
		})
	}
	for _, bad := range []string{strings.Replace(string(raw), `"schema_version":2`, `"schema_version":1`, 1), strings.Replace(string(raw), `"schema_version":2`, `"schema_version":3`, 1), strings.Replace(string(raw), `"schema_version":2`, `"schema_version":2,"schema_version":2`, 1), strings.Replace(string(raw), `"batch_mode":true`, `"batch_mode":true,"batch_mode":true`, 1), strings.Replace(string(raw), `"batch_mode":true`, `"batch_mode":true,"environment":{"GOFLAGS":"-overlay=unsafe"}`, 1), strings.Replace(string(raw), `"batch_mode":true`, `"batch_mode":true,"argv":["unsafe"]`, 1), string(raw) + `{}`, `{"schema_version":2,"hosts":{"unknown":{}}}`} {
		if _, e := parseHosts([]byte(bad), "windows-vm"); e == nil {
			t.Fatal("malformed/duplicate/unknown/override accepted")
		}
	}
	if _, e := parseHosts(encodedProfiles(map[string]hostProfile{"windows-legacy": old}), "windows-vm"); e == nil {
		t.Fatal("missing profile accepted")
	}
}
func TestNativeExecutablePathBoundary(t *testing.T) {
	for _, bad := range []string{`go.exe`, `\\server\go.exe`, `C:go.exe`, `C:\..\go.exe`, `C:\a\..\go.exe`, `C:\a\go.exe;command`, `C:\a\go.exe'`, `C:\a\go.exe$`, `C:\a\go.exe%`, `C:\a\go.exe:stream`, `C:\a\\go.exe`, `C:/a/go.exe`, `C:\a\go.exe.`, `C:\a\go.exe `, `C:\a b\go.exe`, "C:\\a\\go.exe\n"} {
		if windowsExecutable(bad) {
			t.Fatal("unsafe executable accepted", bad)
		}
	}
	if !windowsExecutable(`C:\Synthetic\go.exe`) {
		t.Fatal("absolute synthetic path rejected")
	}
}
func TestNativeProfileBinding(t *testing.T) {
	p := syntheticProfile("windows-vm")
	_, r := p03EvidenceFixture()
	r.Host = p.Host
	r.Profile = p.Host
	r.ProfileSHA256 = profileDigest(p)
	r.ToolchainSHA256 = strings.Repeat("c", 64)
	r.Elevated = true
	r.EffectivePrivilege = "elevated"
	if validateProfileResult(r, p) != nil {
		t.Fatal("valid runtime profile rejected")
	}
	for name, mutate := range map[string]func(*nativeResult){"host": func(v *nativeResult) { v.Host = "windows-legacy" }, "profile": func(v *nativeResult) { v.Profile = "windows-legacy" }, "missing-profile": func(v *nativeResult) { v.Profile = "" }, "profile-digest": func(v *nativeResult) { v.ProfileSHA256 = strings.Repeat("d", 64) }, "OS": func(v *nativeResult) { v.OS = "linux" }, "arch": func(v *nativeResult) { v.Arch = "arm64" }, "token": func(v *nativeResult) { v.Elevated = false }, "runtime-detail": func(v *nativeResult) {
		v.Privilege = "TokenElevation=false;TokenElevationType=1;effective_admin=false;ordinary_user_unverified"
	}, "effective-privilege": func(v *nativeResult) { v.EffectivePrivilege = "non-elevated" }, "toolchain": func(v *nativeResult) { v.ToolchainSHA256 = "" }} {
		t.Run(name, func(t *testing.T) {
			v := r
			mutate(&v)
			if validateMatrixWindows(v, p) == nil {
				t.Fatal("wrong runtime identity accepted")
			}
		})
	}
	other := syntheticProfile("windows-legacy")
	if validateMatrixWindows(r, other) == nil {
		t.Fatal("matrix implicitly relabeled producer")
	}
	for _, o := range []options{{host: "matrix"}, {host: "matrix", windowsHost: "local"}, {host: "windows-vm", windowsHost: "windows-vm"}, {host: "unknown"}, {host: "local", nativeProfile: "windows-vm"}, {host: "windows-vm", nativeProfile: "windows-vm", manifest: "synthetic"}, {host: "local", profileSHA256: strings.Repeat("c", 64)}} {
		if validateOptionsBinding(o) == nil {
			t.Fatal("unsafe binding options accepted")
		}
	}
	for _, o := range []options{{host: "local"}, {host: "windows-vm"}, {host: "matrix", windowsHost: "windows-vm"}} {
		if validateOptionsBinding(o) != nil {
			t.Fatal("explicit host rejected")
		}
	}
}
func TestPrivateProfileDigestAndScriptContainOnlyData(t *testing.T) {
	p := syntheticProfile("windows-vm")
	if !hashValue(profileDigest(p)) {
		t.Fatal("digest missing")
	}
	q := p
	q.GoExecutable = `C:\Other\go.exe`
	if profileDigest(q) == profileDigest(p) {
		t.Fatal("tool selection not bound")
	}
	q = p
	q.Host = "windows-legacy"
	if profileDigest(q) == profileDigest(p) {
		t.Fatal("host not bound")
	}
	script := profileScript(p)
	if strings.Contains(script, p.GoExecutable) || strings.Contains(script, p.SSHUser) || !strings.HasPrefix(script, "$NativeProfileData='") {
		t.Fatal("profile emitted as shell expression")
	}
}

func TestRemoteEnvelopeBindingRejectsWrongEvidence(t *testing.T) {
	m, r := p03EvidenceFixture()
	p := syntheticProfile("windows-vm")
	r.Host = p.Host
	r.Profile = p.Host
	r.ProfileSHA256 = profileDigest(p)
	r.ScriptSHA256 = strings.Repeat("c", 64)
	r.ToolchainSHA256 = strings.Repeat("c", 64)
	r.EffectivePrivilege = "elevated"
	r.Elevated = true
	r.Commands = append(r.Commands, commandRecord{remoteDispatcherArgv("P03", r.Host), "<protected-run-directory>", true}, coordinatedHelperRecords()[0], coordinatedHelperRecords()[1])
	for _, name := range []string{"nativep02.exe", "remote.ps1", "same-session-macos-controller"} {
		r.Artifacts = append(r.Artifacts, artifact{name, strings.Repeat("c", 64)})
	}
	r.SameSessionControllers = []string{"macos", "windows-vm", "one target"}
	if validateRemoteEnvelope(r, m) != nil || validateMatrixWindows(r, p) != nil {
		t.Fatal("valid explicit producer rejected")
	}
	for name, mutate := range map[string]func(*nativeResult){"dispatcher": func(v *nativeResult) { v.DispatcherSHA256 = strings.Repeat("d", 64) }, "script": func(v *nativeResult) { v.ScriptSHA256 = strings.Repeat("d", 64) }, "duplicate-artifact": func(v *nativeResult) { v.Artifacts[5] = v.Artifacts[4] }, "implicit-argv": func(v *nativeResult) { v.Commands[10].Argv = v.Commands[10].Argv[:11] }, "wrong-profile-argv": func(v *nativeResult) { v.Commands[10].Argv[14] = "windows-legacy" }, "missing-controller": func(v *nativeResult) { v.SameSessionControllers = nil }, "failed-controller": func(v *nativeResult) { v.Commands[11].Passed = false }} {
		t.Run(name, func(t *testing.T) {
			b, _ := json.Marshal(r)
			var v nativeResult
			json.Unmarshal(b, &v)
			mutate(&v)
			if validateRemoteEnvelope(v, m) == nil {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
	changed := m
	changed.Files = append([]sourceFile(nil), m.Files...)
	changed.Files[1].SHA256 = strings.Repeat("d", 64)
	if validateRemoteEnvelope(r, changed) == nil {
		t.Fatal("wrong source script accepted")
	}
}

func TestP05RemoteProfileInvocation(t *testing.T) {
	argv := remoteDispatcherArgv("P05", "windows-vm")
	if len(argv) < 3 || argv[1] != "-phase" || argv[2] != "P05" {
		t.Fatal("P05 remote phase lost")
	}
	for _, phase := range []string{"P03", "P04"} {
		if got := remoteDispatcherArgv(phase, "windows-vm"); got[2] != phase {
			t.Fatal("existing remote phase changed")
		}
	}
}

func TestP05PinnedPS7ProfileClosure(t *testing.T) {
	p := syntheticProfile("windows-vm")
	p.PS7Executable = `C:\Validation\ps7\pwsh.exe`
	p.PS7SHA256 = strings.Repeat("a", 64)
	if validateHostProfile(p, 2) != nil {
		t.Fatal("pinned PS7 profile rejected")
	}
	for _, name := range []string{"missing-hash", "missing-path", "relative", "wrong-executable", "bad-hash"} {
		t.Run(name, func(t *testing.T) {
			v := p
			switch name {
			case "missing-hash":
				v.PS7SHA256 = ""
			case "missing-path":
				v.PS7Executable = ""
			case "relative":
				v.PS7Executable = `ps7\pwsh.exe`
			case "wrong-executable":
				v.PS7Executable = `C:\Validation\ps7\powershell.exe`
			case "bad-hash":
				v.PS7SHA256 = "invalid"
			}
			if validateHostProfile(v, 2) == nil {
				t.Fatal("unsafe PS7 profile accepted")
			}
		})
	}
}

func TestP05PS7OptionBinding(t *testing.T) {
	o := options{phase: "P05", host: "local", manifest: "synthetic", ps7Executable: `C:\Validation\ps7\pwsh.exe`, ps7SHA256: strings.Repeat("a", 64)}
	if validateOptionsBinding(o) != nil {
		t.Fatal("explicit P05 PS7 binding refused")
	}
	for _, name := range []string{"other-phase", "missing-hash", "missing-path", "unsafe-path", "unbound-stage"} {
		t.Run(name, func(t *testing.T) {
			v := o
			switch name {
			case "other-phase":
				v.phase = "P04"
			case "missing-hash":
				v.ps7SHA256 = ""
			case "missing-path":
				v.ps7Executable = ""
			case "unsafe-path":
				v.ps7Executable = `C:\Validation\..\pwsh.exe`
			case "unbound-stage":
				v.manifest = ""
			}
			if validateOptionsBinding(v) == nil {
				t.Fatal("unsafe PS7 invocation accepted")
			}
		})
	}
}

func TestP06PinnedPS7DispatchBinding(t *testing.T) {
	o := options{phase: "P06", host: "local", manifest: "frozen-manifest", nativeProfile: "windows-vm", profileSHA256: strings.Repeat("a", 64), expectedPrivilege: "elevated", toolchainSHA256: strings.Repeat("b", 64), remoteScriptSHA256: strings.Repeat("c", 64), ps7Executable: `C:\Validation\ps7\pwsh.exe`, ps7SHA256: strings.Repeat("d", 64)}
	if validateOptionsBinding(o) != nil {
		t.Fatal("actual source-bound P06 remote argv binding rejected")
	}
	args := remoteDispatcherArgv("P06", "windows-vm")
	if !strings.Contains(strings.Join(args, " "), "-p05-ps7-executable <pinned-ps7-executable> -p05-ps7-sha256 <pinned-ps7-sha256>") {
		t.Fatal("P06 producer omitted required verified PS7 flags")
	}
	for _, mutation := range []string{"phase", "missing-executable", "missing-hash", "wrong-executable", "bad-hash", "wrong-host", "no-manifest"} {
		v := o
		switch mutation {
		case "phase":
			v.phase = "P04"
		case "missing-executable":
			v.ps7Executable = ""
		case "missing-hash":
			v.ps7SHA256 = ""
		case "wrong-executable":
			v.ps7Executable = `C:\Validation\ps7\powershell.exe`
		case "bad-hash":
			v.ps7SHA256 = "invalid"
		case "wrong-host":
			v.host = "windows-vm"
		case "no-manifest":
			v.manifest = ""
		}
		if validateOptionsBinding(v) == nil {
			t.Fatal("unsafe P06 PS7 binding admitted", mutation)
		}
	}
}

func TestP06ReturnedPS7FixtureBindsPinnedProfile(t *testing.T) {
	p := syntheticProfile("windows-vm")
	p.PS7Executable = `C:\Validation\ps7\pwsh.exe`
	p.PS7SHA256 = strings.Repeat("a", 64)
	r := nativeResult{Host: p.Host, Profile: p.Host, ProfileSHA256: profileDigest(p), OS: "windows", Arch: "amd64", ToolchainSHA256: strings.Repeat("b", 64), Elevated: true, EffectivePrivilege: "elevated", Privilege: "TokenElevation=true;effective_admin=true;", Gate: gateResult{Phase: "P06"}, P06Fixture: &p06FixtureProof{Shells: []p05ShellProof{{"powershell.exe", "5.1.synthetic", strings.Repeat("c", 64)}, {"pwsh.exe", "7.6.6", p.PS7SHA256}}}}
	if validateProfileResult(r, p) != nil {
		t.Fatal("positive P06 PS7 pinned result rejected")
	}
	for _, mutation := range []string{"nil", "missing", "wrong-hash", "wrong-version", "profile-missing-hash"} {
		v := r
		fixture := *r.P06Fixture
		fixture.Shells = append([]p05ShellProof(nil), r.P06Fixture.Shells...)
		v.P06Fixture = &fixture
		profile := p
		switch mutation {
		case "nil":
			v.P06Fixture = nil
		case "missing":
			v.P06Fixture.Shells = v.P06Fixture.Shells[:1]
		case "wrong-hash":
			v.P06Fixture.Shells[1].SHA256 = strings.Repeat("d", 64)
		case "wrong-version":
			v.P06Fixture.Shells[1].Version = "7.6.5"
		case "profile-missing-hash":
			profile.PS7SHA256 = ""
		}
		if validateProfileResult(v, profile) == nil {
			t.Fatal("unbound P06 PS7 result admitted", mutation)
		}
	}
}
