package native_test

import (
	"bytes"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The signed synthetic child is the already source-bound native test binary.
// Its output deliberately includes invalid UTF-8, NUL and no final newline.
var p05ResultOut = []byte{'O', 0, 0xff, '\r', '\n', 'T'}
var p05ResultErr = []byte{'E', 0, 0xfe, '\n', 'R'}

// Assertion-only checkpoints distinguish verified-script and native-child
// handoffs. They retain the production startup, verification and execution.
const p05ProgressCheckpoint = "if($ProgressPreference -ne [Management.Automation.ActionPreference]::Continue){throw 'synthetic progress handoff not restored'}\n"

var p05ResultArgs = []string{"", "space value", `quote"value`, `trailing\`, `two\\"end`, "中文"}

func p05ResultChild() {
	value := os.Getenv("SYT_P05_RESULT_CHILD")
	if value == "" {
		return
	}
	code, err := strconv.Atoi(value)
	if err != nil || (code != 0 && code != 3 && code != 19) {
		os.Exit(97)
	}
	split := -1
	for i, arg := range os.Args {
		if arg == "--" {
			split = i
			break
		}
	}
	if split < 0 || len(os.Args[split+1:]) != len(p05ResultArgs) {
		os.Exit(98)
	}
	for i, arg := range p05ResultArgs {
		if os.Args[split+1+i] != arg {
			os.Exit(99)
		}
	}
	out, stderr := p05ResultOut, p05ResultErr
	if code == 3 {
		out = nil
		stderr = []byte("share-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n")
	}
	if _, err := os.Stdout.Write(out); err != nil {
		os.Exit(96)
	}
	if _, err := os.Stderr.Write(stderr); err != nil {
		os.Exit(96)
	}
	os.Exit(code)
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
	fixture      *p05Fixture
}

func p05ResultFixtures(t *testing.T, main *p05Fixture) []p05ResultFixtureProof {
	if runtime.GOOS != "windows" {
		return nil
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	proofs := []p05ResultFixtureProof{}
	for _, kind := range []string{"completed", "non-executable", "no-result-script", "progress-handoff"} {
		root := p05Directory(t, main.root, "result-"+kind)
		f := &p05Fixture{t: t, root: root, client: main.client, server: main.server}
		f.cache = p05Directory(t, root, "cache")
		payload := binary
		if kind == "non-executable" {
			payload = []byte("synthetic invalid Windows executable\n")
		}
		f.preparePublisherBinary(payload)
		if kind == "no-result-script" {
			f.script = []byte("return\n")
			f.policy.ScriptSHA256 = p05Hash(f.script)
			f.trustedLauncher, err = release.TrustedLauncher(f.script, f.bootstrapURL, f.policy, "windows")
			if err != nil {
				t.Fatal(err)
			}
			f.bindings[2].SHA256 = p05Hash(f.script)
		}
		if kind == "progress-handoff" {
			for _, anchor := range []string{"$ErrorActionPreference='Stop'", "if(-not $child.Start())"} {
				if strings.Count(string(f.template), anchor) != 1 {
					t.Fatal("progress checkpoint anchor unavailable or ambiguous")
				}
			}
			tpl := strings.Replace(string(f.template), "$ErrorActionPreference='Stop'", p05ProgressCheckpoint+"$ErrorActionPreference='Stop'", 1)
			tpl = strings.Replace(tpl, "if(-not $child.Start())", p05ProgressCheckpoint+"if(-not $child.Start())", 1)
			const cleanupAnchor = "$sytCleanupProgress=$ProgressPreference\n try {\n $ProgressPreference='SilentlyContinue'"
			if strings.Count(tpl, cleanupAnchor) != 1 {
				t.Fatal("cleanup checkpoint anchor unavailable or ambiguous")
			}
			tpl = strings.Replace(tpl, cleanupAnchor, cleanupAnchor+"\n if($ProgressPreference -ne [Management.Automation.ActionPreference]::SilentlyContinue){throw 'synthetic cleanup preference not scoped'}", 1)
			f.script, err = release.RenderBootstrap([]byte(tpl), f.policy, release.Expectation{Version: "0.0.0-p05-synthetic", OS: "windows", Arch: runtime.GOARCH, Asset: "syt.zip"})
			if err != nil {
				t.Fatal(err)
			}
			f.policy.ScriptSHA256 = p05Hash(f.script)
			f.trustedLauncher, err = release.TrustedLauncher(f.script, f.bootstrapURL, f.policy, "windows")
			if err != nil {
				t.Fatal(err)
			}
			f.bindings[2].SHA256 = p05Hash(f.script)
		}
		t.Cleanup(f.publisher.Close)
		mod, exp, err := f.policy.PublicParameters()
		if err != nil {
			t.Fatal(err)
		}
		proofs = append(proofs, p05ResultFixtureProof{Kind: kind, BootstrapURL: f.bootstrapURL, Launcher: f.trustedLauncher, Bindings: f.bindings, Script: f.script, Manifest: f.manifest, Signature: f.signature, Modulus: mod, Exponent: exp, fixture: f})
	}
	return proofs
}

func p05ResultCheck(t *testing.T, code int, out, stderr []byte, expected int) {
	t.Helper()
	wantOut, wantErr := p05ResultOut, p05ResultErr
	if expected == 3 {
		wantOut = nil
		wantErr = []byte("share-your-terminal: CONSENT_REQUIRED: local authorization was not granted\n")
	}
	if code != expected || !bytes.Equal(out, wantOut) || !bytes.Equal(stderr, wantErr) {
		t.Fatalf("native result mismatch: status=%d expected=%d stdout_exact=%t stderr_exact=%t", code, expected, bytes.Equal(out, wantOut), bytes.Equal(stderr, wantErr))
	}
}

func p05ResultScript(t *testing.T, f *p05Fixture) string {
	path := filepath.Join(f.root, "reviewed-bootstrap.ps1")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		p05Write(t, path, f.script)
	} else if err != nil {
		t.Fatal(err)
	}
	return path
}
