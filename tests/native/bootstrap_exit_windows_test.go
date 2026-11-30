//go:build windows

package native_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
)

func p05ResultPrefix(cmd *exec.Cmd, prefix string) {
	raw, err := base64.StdEncoding.DecodeString(cmd.Args[len(cmd.Args)-1])
	if err != nil {
		panic(err)
	}
	v := make([]uint16, len(raw)/2)
	for i := range v {
		v[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	cmd.Args[len(cmd.Args)-1] = p05Encoded(prefix + string(utf16.Decode(v)))
}

func p05LocalResultLauncher(t *testing.T, f *p05Fixture, shell string, args []string) *exec.Cmd {
	launch := filepath.Join(p05Source(t), "scripts", "bootstrap", "launch.ps1")
	bootstrap := p05ResultScript(t, f)
	// launch.ps1 takes positional remaining arguments which are forwarded intact
	// to the pinned bootstrap. This is an actual invocation of the shipped file.
	line := "& " + p05Quote(launch) + " -Script " + p05Quote(bootstrap) + " -Digest " + p05Quote(f.policy.ScriptSHA256)
	child := []string{}
	for _, arg := range args {
		child = append(child, p05Quote(arg))
	}
	line += " -Parameters @{BaseURL=" + p05Quote(f.publisher.URL) + ";Mode='ephemeral';Cache=" + p05Quote(f.cache) + ";Arguments=@(" + strings.Join(child, ",") + ")}"
	// -EncodedCommand otherwise derives its host exit from the script's boolean
	// success. Propagate the completed shipped script's integer result explicitly.
	line += ";$sytLocalResult=$global:LASTEXITCODE;if($sytLocalResult -isnot [int]){throw 'fixture local result unavailable'};exit $sytLocalResult"

	// Only the local synthetic TLS identity is accepted, as in the main fixture.
	prefix := "$ErrorActionPreference='Stop';$sytFixtureProgress=$ProgressPreference;try{$ProgressPreference='SilentlyContinue';Add-Type -TypeDefinition $(if($PSEdition -ceq 'Core'){" + p05Quote(p05CoreTLSAPI) + "}else{" + p05Quote(p05TLSAPI) + "});[P05PinnedTLS]::Install('" + strings.ToUpper(p05Hash(f.publisherCertificate)) + "');}finally{$ProgressPreference=$sytFixtureProgress};"
	cmd := p05Launcher(t, f, f.trustedLauncher, "ephemeral", f.cache, shell, args)
	cmd.Args[len(cmd.Args)-1] = p05Encoded(prefix + line)
	return cmd
}

func p05NativeResultContract(t *testing.T, main *p05Fixture, proofs []p05ResultFixtureProof, shell string) {
	if len(proofs) != 4 {
		t.Fatal("signed result fixtures missing")
	}
	args := append([]string{"-test.run=^TestP05NativeOneLine$", "--"}, p05ResultArgs...)
	for _, entry := range []string{"trusted", "local"} {
		makeCmd := func(f *p05Fixture) *exec.Cmd {
			if entry == "local" {
				return p05LocalResultLauncher(t, f, shell, args)
			}
			return f.launcher("ephemeral", f.cache, shell, args...)
		}
		for _, code := range []int{0, 3, 19} {
			t.Run(entry+"-completed-"+strconv.Itoa(code), func(t *testing.T) {
				f := proofs[0].fixture
				cmd := makeCmd(f)
				cmd.Env = append(cmd.Env, "SYT_P05_RESULT_CHILD="+strconv.Itoa(code))
				marker := filepath.Join(f.root, entry+"-"+filepath.Base(shell)+"-"+strconv.Itoa(code))
				p05Write(t, marker, []byte("0"))
				p05NoTTY(cmd, marker)
				var out, stderr bytes.Buffer
				cmd.Stdout = &out
				cmd.Stderr = &stderr
				p05ResultCheck(t, p05Exit(cmd.Run()), out.Bytes(), stderr.Bytes(), code)
				p05NoRuns(t, f.cache)
			})
		}
		t.Run(entry+"-progress-handoff", func(t *testing.T) {
			f := proofs[3].fixture
			cmd := makeCmd(f)
			cmd.Env = append(cmd.Env, "SYT_P05_RESULT_CHILD=0")
			p05ResultPrefix(cmd, "$ProgressPreference='Continue';")
			marker := filepath.Join(f.root, entry+"-"+filepath.Base(shell)+"-handoff")
			p05Write(t, marker, []byte("0"))
			p05NoTTY(cmd, marker)
			var out, stderr bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &stderr
			p05ResultCheck(t, p05Exit(cmd.Run()), out.Bytes(), stderr.Bytes(), 0)
			p05NoRuns(t, f.cache)
		})
		for _, failure := range []string{"non-executable", "fetch", "signature", "verifier-unavailable", "no-result-script", "cleanup"} {
			t.Run(entry+"-reject-"+failure, func(t *testing.T) {
				f := proofs[0].fixture
				if failure == "non-executable" {
					f = proofs[1].fixture
				}
				if failure == "no-result-script" {
					f = proofs[2].fixture
				}
				if failure == "fetch" {
					f.failFetch.Store(true)
					defer f.failFetch.Store(false)
				}
				if failure == "signature" {
					f.badSignature.Store(true)
					defer f.badSignature.Store(false)
				}
				cmd := makeCmd(f)
				cmd.Env = append(cmd.Env, "SYT_P05_RESULT_CHILD=0")
				if failure == "verifier-unavailable" {
					p05ResultAfterInitializer(cmd, "function Get-FileHash { throw 'synthetic missing script' };")
				}
				if failure == "cleanup" {
					p05ResultAfterInitializer(cmd, "$global:sytCleanupPreferenceObserved=$false;function Remove-Item {$global:sytCleanupPreferenceObserved=($ProgressPreference -eq [Management.Automation.ActionPreference]::SilentlyContinue);throw 'synthetic cleanup refused'};")
				}
				p05ResultCallerState(cmd, failure == "cleanup")
				marker := filepath.Join(f.root, entry+"-"+filepath.Base(shell)+"-"+failure)
				p05Write(t, marker, []byte("0"))
				p05NoTTY(cmd, marker)
				var out, stderr bytes.Buffer
				cmd.Stdout = &out
				cmd.Stderr = &stderr
				code := p05Exit(cmd.Run())
				wantOut := []byte("P05-PROGRESS-RESTORED")
				wantErr := []byte(nil)
				if failure == "cleanup" {
					wantOut = append(append([]byte(nil), p05ResultOut...), wantOut...)
					wantErr = p05ResultErr
				}
				if code != 77 || !bytes.Equal(out.Bytes(), wantOut) || !bytes.Equal(stderr.Bytes(), wantErr) {
					t.Fatalf("failed startup state not restored: status_exact=%t stdout_exact=%t stderr_exact=%t", code == 77, bytes.Equal(out.Bytes(), wantOut), bytes.Equal(stderr.Bytes(), wantErr))
				}

			})
		}
	}
}

// Catch only expected startup/cleanup exceptions in the diagnostic parent.
// A legitimate completed child exits the shell and cannot manufacture this
// failure-state witness. No child output or PowerShell error is rewritten.
func p05ResultCallerState(cmd *exec.Cmd, requireCleanup bool) {
	raw, err := base64.StdEncoding.DecodeString(cmd.Args[len(cmd.Args)-1])
	if err != nil {
		panic(err)
	}
	values := make([]uint16, len(raw)/2)
	for i := range values {
		values[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	cleanupCheck := ""
	if requireCleanup {
		cleanupCheck = "if($global:sytCleanupPreferenceObserved -ne $true){exit 78};"
	}
	script := "$ProgressPreference='Continue';$sytFailureCaught=$false;try{" + string(utf16.Decode(values)) + "}catch{$sytFailureCaught=$true};if(-not $sytFailureCaught -or $ProgressPreference -ne [Management.Automation.ActionPreference]::Continue){exit 78};" + cleanupCheck + "[Console]::Out.Write('P05-PROGRESS-RESTORED');exit 77"
	cmd.Args[len(cmd.Args)-1] = p05Encoded(script)
}

// Utility's first import can replace a function injected before Add-Type.
// Instrument only after the fixture restores the caller preference and before
// either real product launcher; ambiguous/missing boundaries cannot pass.
func p05ResultAfterInitializer(cmd *exec.Cmd, injection string) {
	raw, err := base64.StdEncoding.DecodeString(cmd.Args[len(cmd.Args)-1])
	if err != nil || len(raw)%2 != 0 {
		panic("invalid fixture encoded command")
	}
	values := make([]uint16, len(raw)/2)
	for i := range values {
		values[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	script := string(utf16.Decode(values))
	const anchor = "}finally{$ProgressPreference=$sytFixtureProgress};"
	if strings.Count(script, anchor) != 1 {
		panic("fixture initialization boundary unavailable or ambiguous")
	}
	cmd.Args[len(cmd.Args)-1] = p05Encoded(strings.Replace(script, anchor, anchor+injection, 1))
}
