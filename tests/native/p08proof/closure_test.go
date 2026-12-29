package p08proof

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

// These are rejection contracts using synthetic bytes, not native results.
func TestFrozenClosure(t *testing.T) {
	hash := candidate.Digest([]byte("synthetic"))
	a := model.P08Artifact{OS: "windows", Arch: "amd64", BinarySHA256: hash, SHA256: hash, BootstrapSHA256: hash, ManifestSignatureSHA256: hash}
	names := []string{"candidate.json", "share-your-terminal-windows-amd64.exe", "share-your-terminal-windows-amd64.zip", "windows-amd64.bootstrap.ps1", "windows-amd64.launcher.txt", "windows-amd64.manifest", "windows-amd64.manifest.sig", "sbom.json", "provenance.json"}
	r := candidate.Record{Candidate: model.P08Candidate{Artifacts: []model.P08Artifact{a}}, Files: map[string]candidate.FileMeasurement{}}
	p := HostProof{Observation: model.P08NativeObservation{OS: "windows", Arch: "amd64"}, FrozenBefore: map[string]string{}, FrozenAfter: map[string]string{}, ModesBefore: map[string]uint32{}, ModesAfter: map[string]uint32{}}
	for _, name := range names {
		r.Files[name] = candidate.FileMeasurement{SHA256: hash}
		p.FrozenBefore[name] = hash
		p.FrozenAfter[name] = hash
		p.ModesBefore[name] = 0600
		p.ModesAfter[name] = 0600
	}
	if ValidateFrozen(p, r, hash) != nil {
		t.Fatal("valid synthetic closure rejected")
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			p.FrozenBefore[name] = "changed"
			p.FrozenAfter[name] = "changed"
			if ValidateFrozen(p, r, hash) == nil {
				t.Fatal("self-consistent altered selected digest accepted")
			}
			p.FrozenBefore[name] = hash
			p.FrozenAfter[name] = hash
		})
	}
	p.ModesAfter[names[0]] = 0644
	if ValidateFrozen(p, r, hash) == nil {
		t.Fatal("changed mode accepted")
	}
	p.ModesAfter[names[0]] = 0600
	delete(p.FrozenBefore, names[1])
	if ValidateFrozen(p, r, hash) == nil {
		t.Fatal("missing selected binary accepted")
	}
}

func TestSlotOwnerAndConcurrentWriter(t *testing.T) {
	// os.Chmod does not change a Windows DACL; use the product's primitive.
	dir := filepath.Join(t.TempDir(), "private")
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	slot := filepath.Join(dir, "current-native-handoff.json")
	marker := filepath.Join(dir, "owner-marker.json")
	owner := map[string]any{"schema_version": 1, "owner_token": "synthetic-owner-marker-01234567890123456789", "purpose": "synthetic rejection test"}
	if Write(marker, owner) != nil || Write(slot, map[string]string{"binding": "synthetic"}) != nil {
		t.Fatal("fixture")
	}
	if CheckSlot(slot) == nil {
		t.Fatal("foreign valid-looking slot without immutable ledger accepted")
	}
	if SealSlot(slot) != nil || CheckSlot(slot) != nil {
		t.Fatal("owned ledger rejected")
	}
	if e := os.WriteFile(slot, []byte(`{"binding":"changed"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if CheckSlot(slot) == nil {
		t.Fatal("changed/partial slot accepted")
	}
	unlock, e := (config.OSStore{}).Lock(t.Context(), slot)
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if release, e := (config.OSStore{}).Lock(ctx, slot); e == nil {
		release()
		t.Fatal("concurrent slot writer accepted")
	}
}

func TestSecurityObservationRejectsInvalid(t *testing.T) {
	start := time.Now().UTC()
	finish := start.Add(time.Minute)
	p := Security{OSVersion: "Windows synthetic", Elevated: true, Realtime: "on", DefenderEngine: "synthetic", DefenderDefinitions: "synthetic", SmartScreen: "unknown", SmartAppControl: "unknown", ProbeSource: WindowsProbe, ProbeSHA256: candidate.Digest([]byte(WindowsProbe)), Observed: start.Add(time.Second).Format(time.RFC3339Nano)}
	raw, _ := json.Marshal(p)
	p.Raw = string(raw)
	if ValidateSecurity(p, start, finish, "windows") != nil {
		t.Fatal("synthetic valid observation rejected")
	}
	for name, mutate := range map[string]func(*Security){"off": func(s *Security) { s.Realtime = "off" }, "token": func(s *Security) { s.Elevated = false }, "probe": func(s *Security) { s.ProbeSource = "echo on"; s.ProbeSHA256 = candidate.Digest([]byte(s.ProbeSource)) }, "stale": func(s *Security) { s.Observed = start.Add(-time.Second).Format(time.RFC3339Nano) }, "raw-lie": func(s *Security) { s.Raw = `{"realtime":"off"}` }, "unknown-not-pass": func(s *Security) { s.SmartScreen = "pass" }} {
		t.Run(name, func(t *testing.T) {
			copy := p
			mutate(&copy)
			if ValidateSecurity(copy, start, finish, "windows") == nil {
				t.Fatal("invalid security evidence accepted")
			}
		})
	}
}
