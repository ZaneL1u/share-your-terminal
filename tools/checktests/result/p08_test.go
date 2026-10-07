package result

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func p08EventStream(stage, pkg string, change string) []byte {
	names := P08Inventory(stage)[pkg]
	var out bytes.Buffer
	emit := func(action, test string) {
		if change == "wrong-package" {
			pkg = "unexpected/package"
		}
		b, _ := json.Marshal(map[string]string{"Action": action, "Package": pkg, "Test": test})
		fmt.Fprintln(&out, string(b))
	}
	// Children must run inside the root, so rewrite below to actual Go ordering.
	emit("start", "")
	root := names[0]
	emit("run", root)
	for i, name := range names[1:] {
		if change == "missing-child" && i == len(names)-2 {
			continue
		}
		emit("run", name)
		action := "pass"
		if change == "skip" && i == len(names)-2 {
			action = "skip"
		}
		emit(action, name)
		if change == "duplicate" && i == len(names)-2 {
			emit("pass", name)
		}
	}
	emit("pass", root)
	if change != "incomplete" {
		emit("pass", "")
	}
	if change == "extra" {
		emit("output", "")
	}
	return out.Bytes()
}
func TestP08ClosedEvents(t *testing.T) {
	for _, stage := range []string{"harness", "candidate", "native", "security", "long-run", "audit", "delivery"} {
		t.Run(stage, func(t *testing.T) {
			for pkg := range P08Inventory(stage) {
				raw := p08EventStream(stage, pkg, "")
				if _, e := ValidateP08EventsForPackage(bytes.NewReader(raw), stage, pkg); e != nil {
					t.Fatal(e)
				}
				for _, kind := range []string{"missing-child", "skip", "duplicate", "wrong-package", "incomplete", "extra", "zero", "malformed"} {
					bad := p08EventStream(stage, pkg, kind)
					if kind == "zero" {
						bad = nil
					}
					if kind == "malformed" {
						bad = []byte(`{"Action":1}`)
					}
					if _, e := ValidateP08EventsForPackage(bytes.NewReader(bad), stage, pkg); e == nil {
						t.Fatal("invalid closed events accepted", kind)
					}
				}
			}
		})
	}
}
func TestP08EvidenceContracts(t *testing.T) {
	t.Run("closed-json", func(t *testing.T) {
		good := P08LongRun{}
		raw, _ := json.Marshal(good)
		var out P08LongRun
		if DecodeP08Evidence(raw, &out) != nil {
			t.Fatal("schema roundtrip")
		}
		for _, bad := range [][]byte{[]byte(`{}`), []byte(`{"mode":"active","mode":"idle"}`), append(raw, []byte(`{}`)...), append(raw[:len(raw)-1], []byte(`,"unexpected":true}`)...), bytes.Repeat([]byte("x"), 128<<10+1)} {
			if DecodeP08Evidence(bad, &out) == nil {
				t.Fatal("bad JSON accepted")
			}
		}
	})
	t.Run("source-binding", func(t *testing.T) {
		b := P08Binding{"candidate", strings.Repeat("a", 40), true, map[string]string{"go.mod": strings.Repeat("b", 64), "go.sum": strings.Repeat("b", 64), "cmd/syt/main.go": strings.Repeat("b", 64)}, strings.Repeat("c", 64), strings.Repeat("d", 64), "wave", strings.Repeat("e", 32)}
		if ValidateP08Binding(b, "wave", b.HarnessSHA256, b.EnvironmentSHA256) != nil {
			t.Fatal("binding")
		}
		for _, kind := range []string{"dirty", "wave", "source", "environment", "build-input"} {
			q := b
			switch kind {
			case "dirty":
				q.Clean = false
			case "wave":
				q.Wave = "old"
			case "source":
				q.HarnessSHA256 = "old"
			case "environment":
				q.EnvironmentSHA256 = "old"
			case "build-input":
				q.BuildInputs = map[string]string{"../outside": "hash"}
			}
			if ValidateP08Binding(q, "wave", b.HarnessSHA256, b.EnvironmentSHA256) == nil {
				t.Fatal("bad binding", kind)
			}
		}
	})
	t.Run("actual-duration", func(t *testing.T) {
		start := time.Now().UTC()
		duration := P08LongRunRequired + time.Minute
		p := P08LongRun{"active", start.Format(time.RFC3339Nano), start.Add(duration).Format(time.RFC3339Nano), int64(duration), P08LongRunSamples + 1, int64(time.Minute), P08LongRunSamples, 1, 1, 0, 1000, 5000, strings.Repeat("a", 64)}
		if ValidateP08LongRun(p) != nil {
			t.Fatal("schema valid actual duration")
		}
		for _, kind := range []string{"wall", "monotonic", "gap", "replay", "active", "cleanup"} {
			q := p
			switch kind {
			case "wall":
				q.Finished = start.Add(time.Hour).Format(time.RFC3339Nano)
			case "monotonic":
				q.MonotonicNanoseconds = int64(time.Hour)
			case "gap":
				q.MaxGapNanoseconds = int64(time.Hour)
			case "replay":
				q.ReplayCount = 1
			case "active":
				q.Operations = 0
			case "cleanup":
				q.CleanupMilliseconds = 5001
			}
			if ValidateP08LongRun(q) == nil {
				t.Fatal("bad long-run accepted", kind)
			}
		}
	})
	t.Run("missing-handoff", func(t *testing.T) {
		for _, path := range []string{"", "relative.json", "/nonexistent/explicit.json"} {
			if _, e := LoadP08Handoff(path, "native", "wave", strings.Repeat("a", 64), strings.Repeat("b", 64)); e == nil {
				t.Fatal("missing explicit handoff accepted")
			}
		}
	})
}

func TestP08ExplicitProtectedHandoff(t *testing.T) {
	hash := strings.Repeat("a", 64)
	dir := filepath.Join(t.TempDir(), "protected")
	if err := controller.PrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	h := P08Handoff{Schema: 1, Stage: "candidate", Binding: P08Binding{"candidate", strings.Repeat("b", 40), true, map[string]string{"go.mod": hash, "go.sum": hash, "cmd/syt/main.go": hash}, hash, hash, "wave", strings.Repeat("c", 32)}, Artifacts: []P08Artifact{{ID: "syt", OS: "darwin", Arch: "arm64", SHA256: hash, Bytes: 1, BinarySHA256: hash, BinaryBytes: 1, BootstrapSHA256: hash, ManifestSHA256: hash, SBOMSHA256: hash, ProvenanceSHA256: hash, Publisher: "test", ManifestSignatureSHA256: hash}}, EvidenceFiles: map[string]string{"proof.json": PS7Digest([]byte("{}"))}}
	proof := filepath.Join(dir, "proof.json")
	path := filepath.Join(dir, "handoff.json")
	if err := controller.WritePrivate(proof, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	write := func(v P08Handoff) {
		t.Helper()
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = os.Stat(path); os.IsNotExist(e) {
			e = controller.WritePrivate(path, b)
		} else {
			e = os.WriteFile(path, b, 0600)
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	write(h)
	if _, e := LoadP08Handoff(path, "candidate", "wave", hash, hash); e != nil {
		t.Fatal(e)
	}
	kinds := []string{"wave", "environment", "source", "proof-hash", "proof-path", "artifact-platform", "duplicate-artifact", "dirty", "stage", "unknown", "missing-field"}
	if runtime.GOOS != "windows" {
		kinds = append(kinds, "permissions", "symlink")
	}
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			q := h
			q.Artifacts = append([]P08Artifact(nil), h.Artifacts...)
			q.EvidenceFiles = map[string]string{"proof.json": h.EvidenceFiles["proof.json"]}
			wave, source, environment := "wave", hash, hash
			switch kind {
			case "wave":
				wave = "old"
			case "environment":
				environment = strings.Repeat("d", 64)
			case "source":
				source = strings.Repeat("e", 64)
			case "proof-hash":
				q.EvidenceFiles["proof.json"] = hash
			case "proof-path":
				q.EvidenceFiles = map[string]string{"../outside": hash}
			case "artifact-platform":
				q.Artifacts[0].OS = "unknown"
			case "duplicate-artifact":
				q.Artifacts = append(q.Artifacts, q.Artifacts[0])
			case "dirty":
				q.Binding.Clean = false
			case "stage":
				q.Stage = "native"
			}
			write(q)
			selected := path
			if kind == "permissions" {
				if e := os.Chmod(path, 0644); e != nil {
					t.Fatal(e)
				}
				defer os.Chmod(path, 0600)
			}
			if kind == "symlink" {
				selected = filepath.Join(dir, "link.json")
				if e := os.Symlink(path, selected); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "unknown" || kind == "missing-field" {
				b, _ := os.ReadFile(path)
				if kind == "unknown" {
					b = append(b[:len(b)-1], []byte(`,"untrusted":true}`)...)
				} else {
					var fields map[string]any
					json.Unmarshal(b, &fields)
					delete(fields, "binding")
					b, _ = json.Marshal(fields)
				}
				if e := os.WriteFile(path, b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := LoadP08Handoff(selected, "candidate", wave, source, environment); e == nil {
				t.Fatal("invalid explicit handoff accepted")
			}
		})
	}
}

func TestP08ObservationSemantics(t *testing.T) {
	hash := strings.Repeat("a", 64)
	now := time.Now().UTC()
	signing := P08Signing{Platform: "windows", Provider: "synthetic", IdentityClass: "test", PublicSubject: "synthetic-subject", CertificateID: "synthetic-certificate", InputSHA256: hash, FinalSHA256: hash, DigestAlgorithm: "sha256", Timestamp: "verified", TimestampEvidenceSHA256: hash, Chain: "verified", Status: "pass", Tool: "fixture-v1", Exit: 0, Started: now.Format(time.RFC3339Nano), Finished: now.Add(time.Second).Format(time.RFC3339Nano)}
	if ValidateP08Signing(signing) != nil {
		t.Fatal("valid signing schema")
	}
	for _, kind := range []string{"timestamp", "chain", "digest", "exit", "identity", "time", "unknown-status"} {
		q := signing
		switch kind {
		case "timestamp":
			q.Timestamp = "unknown"
		case "chain":
			q.Chain = "unknown"
		case "digest":
			q.DigestAlgorithm = "sha1"
		case "exit":
			q.Exit = 1
		case "identity":
			q.IdentityClass = "self-asserted"
		case "time":
			q.Finished = "bad"
		case "unknown-status":
			q.Status = "apparently-ok"
		}
		if ValidateP08Signing(q) == nil {
			t.Fatal("invalid signing accepted", kind)
		}
	}
	native := P08NativeObservation{"local", "darwin", "fixture-os", "arm64", "go1.26.10", "fixture-shell", false, false, hash, map[string]string{"exec": "pass"}, []string{"desktop pending"}}
	if ValidateP08Native(native, hash, "darwin", "arm64", "go1.26.10") != nil {
		t.Fatal("native schema")
	}
	native.Cases["exec"] = "skipped"
	if ValidateP08Native(native, hash, "darwin", "arm64", "go1.26.10") == nil {
		t.Fatal("native skipped accepted")
	}
	support := P08Support{OS: "windows", Arch: "arm64", Compilation: "pass", Exec: "pending", PTY: "pending", Bootstrap: "pending", Cleanup: "pending", Console: "pending", OrdinaryUser: "pending", TerminalProfile: "pending", E2E: "pending"}
	if ValidateP08Support(support) != nil {
		t.Fatal("pending support")
	}
	support.OrdinaryUser = "assumed"
	if ValidateP08Support(support) == nil {
		t.Fatal("assumed support")
	}
	security := P08SecurityEnvironment{"windows-vm", "fixture-os", "amd64", "elevated", "fixture-engine", "fixture-definitions", "on", "on", "enabled-by-policy", "not-applicable", hash, "pass", []string{}}
	if !P08DefaultProtectionPassed(security, hash) {
		t.Fatal("explicit on state")
	}
	security.SmartScreen = "unknown"
	if P08DefaultProtectionPassed(security, hash) {
		t.Fatal("unknown default policy claimed verified")
	}
	security.SmartScreen = "enabled-by-policy"
	security.RealtimeBefore = "off"
	if P08DefaultProtectionPassed(security, hash) {
		t.Fatal("development off claimed default on")
	}
	ci := P08CI{"windows", strings.Repeat("b", 40), "1", "https://github.com/owner/repo/actions/runs/1", "pass", hash}
	if ValidateP08CI(ci, strings.Repeat("b", 40), hash) != nil {
		t.Fatal("CI schema")
	}
	ci.RunID = ""
	if ValidateP08CI(ci, strings.Repeat("b", 40), hash) == nil {
		t.Fatal("absent CI accepted")
	}
	ci.Status = "pending"
	ci.URL = ""
	if ValidateP08CI(ci, strings.Repeat("b", 40), hash) != nil {
		t.Fatal("honest unstarted CI pending rejected")
	}
}
