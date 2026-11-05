package admin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var browserCases = []string{"tls", "login", "unauthenticated", "csrf", "cross_origin", "empty", "dynamic", "traffic", "stale", "reconnect", "privacy", "storage", "selection_copy", "keyboard", "config", "password", "poll_stop", "responsive", "mobile_scroll", "timeout_stale"}

type browserResult struct {
	SchemaVersion int               `json:"schema_version"`
	Mode          string            `json:"mode"`
	Passed        bool              `json:"passed"`
	Nonce         string            `json:"nonce"`
	SourceHash    string            `json:"source_hash"`
	BinaryHash    string            `json:"binary_hash"`
	PID           int               `json:"pid"`
	WaveID        string            `json:"wave_id"`
	SpaceID       int               `json:"space_id"`
	Cases         map[string]bool   `json:"cases"`
	AssetHashes   map[string]string `json:"asset_hashes"`
	Reason        string            `json:"reason,omitempty"`
}

func validateBrowserResult(raw []byte, f *productionFixture, wave string) error {
	if len(raw) == 0 || len(raw) > 16384 || !uniqueJSONKeys(raw) {
		return errors.New("bounded browser proof missing")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var result browserResult
	if d.Decode(&result) != nil {
		return errors.New("closed browser proof invalid")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("trailing browser proof")
	}
	if result.SchemaVersion != 1 || result.Mode != "live" || !result.Passed || result.Reason != "" || result.Nonce != f.nonce || result.SourceHash != f.sourceHash || result.BinaryHash != f.binaryHash || result.PID != f.child.Process.Pid || result.WaveID != wave || result.SpaceID < 1 || len(result.Cases) != len(browserCases) {
		return errors.New("fresh complete browser proof missing")
	}
	if len(result.AssetHashes) != len(f.assetHashes) {
		return errors.New("served asset proof missing")
	}
	for route, hash := range f.assetHashes {
		if result.AssetHashes[route] != hash {
			return errors.New("served asset proof mismatch")
		}
	}
	for _, name := range browserCases {
		if !result.Cases[name] {
			return errors.New("required browser case missing")
		}
	}
	return nil
}

// uniqueJSONKeys rejects ambiguous proof objects before decoding typed fields.
func uniqueJSONKeys(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 8 {
			return false
		}
		token, err := d.Token()
		if err != nil {
			return false
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return true
		}
		switch delimiter {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
				if !value(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim('}')
		case '[':
			for d.More() {
				if !value(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim(']')
		}
		return false
	}
	if !value(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

// TestP07AdminDOMPrivacy selects genuine ego-browser execution explicitly.
// Generic CI validates the closed dispatcher/proof contract, never live proof.
func TestP07AdminDOMPrivacy(t *testing.T) {
	if os.Getenv("SYT_P07_BROWSER_ACCEPTANCE") != "1" {
		testBrowserProofContract(t)
		return
	}
	output, wave := os.Getenv("SA_VERIFY_OUTPUT_DIR"), os.Getenv("SA_VERIFY_WAVE_ID")
	if output == "" || wave == "" {
		t.Fatal("selected browser acceptance requires current SA_VERIFY_OUTPUT_DIR and SA_VERIFY_WAVE_ID")
	}
	output, e := filepath.Abs(output)
	if e != nil {
		t.Fatal("output path")
	}
	// The SDK owns the parent and may create it with 0755 permissions. Never
	// change its mode: all browser artifacts belong to this fresh private child.
	output = filepath.Join(output, "p07-admin-browser")
	if e = os.Mkdir(output, 0700); e != nil {
		t.Fatal("fresh private browser output directory required")
	}
	if info, e := os.Lstat(output); e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 {
		t.Fatal("browser output directory must be owned private 0700")
	}
	stateDir := os.Getenv("SYT_P07_BROWSER_STATE_DIR")
	if stateDir == "" {
		stateDir = output
	}
	if controller.CheckDirectory(output) != nil || controller.CheckDirectory(stateDir) != nil {
		t.Fatal("current-user private browser directories required")
	}
	f := newProductionFixtureIdentity(t, filepath.Join(stateDir, "identity"))
	driver, e := os.ReadFile("browser-driver.js")
	if e != nil {
		t.Fatal("checked-in browser driver")
	}
	ctx, cancel := context.WithTimeout(f.ctx, 8*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "ego-browser", "nodejs")
	prelude, _ := json.Marshal(map[string]any{"output": output, "control_socket": f.controlPath, "state_dir": stateDir, "wave_id": wave, "resume_authorized": os.Getenv("SYT_P07_BROWSER_RESUME") == "1", "capture_screenshots": os.Getenv("SYT_P07_BROWSER_SCREENSHOTS") != "0"})
	input := append([]byte("const p07Context = "+string(prelude)+";\n"), driver...)
	command.Stdin = bytes.NewReader(input)
	command.WaitDelay = 3 * time.Second
	command.Env = append(os.Environ(), "SYT_P07_FIXTURE_SOCKET="+f.controlPath, "SA_VERIFY_OUTPUT_DIR="+output, "SA_VERIFY_WAVE_ID="+wave)
	stdout, stderr := &boundedBuffer{}, &boundedBuffer{}
	command.Stdout = stdout
	command.Stderr = stderr
	// The private handle is secret-free. The owning test retains and joins all
	// fixture/control/browser children on success, failure or deadline.
	handle, _ := json.Marshal(map[string]any{"origin": f.origin, "pid": f.child.Process.Pid, "nonce": f.nonce, "source_hash": f.sourceHash, "binary_hash": f.binaryHash, "control_socket": f.controlPath, "wave_id": wave})
	if e = os.WriteFile(filepath.Join(output, "fixture-handle.json"), handle, 0600); e != nil {
		t.Fatal("private fixture handle")
	}
	runErr := command.Run()
	raw, e := os.ReadFile(filepath.Join(output, "browser-result.json"))
	if e != nil {
		t.Fatal("current browser invocation produced no proof; browser runtime unavailable")
	}
	if e = validateBrowserResult(raw, f, wave); e != nil {
		t.Fatalf("selected browser acceptance failed: %v; current private evidence: %s", e, filepath.Join(output, "browser-result.json"))
	}
	if runErr != nil || stdout.overflow || stderr.overflow {
		t.Fatal("browser child failed or exceeded output bound")
	}
	current, e := sourceDigest(f.root)
	if e != nil || current != f.sourceHash {
		t.Fatal("source changed during browser acceptance")
	}
	binary, e := os.ReadFile(f.binary)
	if e != nil || digestBytes(binary) != f.binaryHash {
		t.Fatal("compiled candidate changed during browser acceptance")
	}
	// No prior PASS is accepted: the file must match current nonce/PID/wave and
	// the direct current command must have produced this same complete proof.
	// Ego nodejs console output may use stderr; both buffers belong to this exact child.
	marker := "P07_RESULT " + string(bytes.TrimSpace(raw))
	if !strings.Contains(string(stdout.data), marker) && !strings.Contains(string(stderr.data), marker) {
		t.Fatal("proof not emitted by current direct driver")
	}
	t.Log("live browser proof bound to current source, binary, invocation and compiled process; manual/native Windows acceptance remains separate")
}
func testBrowserProofContract(t *testing.T) {
	f := &productionFixture{nonce: "current-nonce", sourceHash: strings.Repeat("a", 64), binaryHash: strings.Repeat("b", 64), child: &exec.Cmd{Process: &os.Process{Pid: 123}}, assetHashes: map[string]string{"/": "asset"}}
	cases := map[string]bool{}
	for _, name := range browserCases {
		cases[name] = true
	}
	good := browserResult{SchemaVersion: 1, Mode: "live", Passed: true, Nonce: f.nonce, SourceHash: f.sourceHash, BinaryHash: f.binaryHash, PID: 123, WaveID: "current-wave", SpaceID: 7, Cases: cases, AssetHashes: f.assetHashes}
	raw, _ := json.Marshal(good)
	if validateBrowserResult(raw, f, "current-wave") != nil {
		t.Fatal("complete proof rejected")
	}
	for _, kind := range []string{"stale", "missing", "contract", "pid", "wave", "false", "unknown", "trailing", "empty", "oversized", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			bad := good
			bad.Cases = map[string]bool{}
			for k, v := range cases {
				bad.Cases[k] = v
			}
			switch kind {
			case "stale":
				bad.Nonce = "prior-nonce"
			case "missing":
				delete(bad.Cases, "selection_copy")
			case "contract":
				bad.Mode = "contract"
			case "pid":
				bad.PID = 456
			case "wave":
				bad.WaveID = "old-wave"
			case "false":
				bad.Passed = false
			}
			input, _ := json.Marshal(bad)
			switch kind {
			case "unknown":
				input = append(input[:len(input)-1], []byte(`,"unexpected":true}`)...)
			case "trailing":
				input = append(input, []byte(` {}`)...)
			case "empty":
				input = nil
			case "duplicate":
				input = append(input[:len(input)-1], []byte(`,"passed":true}`)...)
			case "oversized":
				input = bytes.Repeat([]byte("x"), 16385)
			}
			if validateBrowserResult(input, f, "current-wave") == nil {
				t.Fatal("invalid proof accepted")
			}
		})
	}
	t.Log("dispatcher/proof contract only; live browser acceptance not selected")
}
