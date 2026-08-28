package candidate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

func TestLargeClosedBuildMetadata(t *testing.T) {
	binding := signingBinding()
	inputs := map[string]string{}
	modes := map[string]uint32{}
	for i := 0; i < 2200; i++ {
		name := fmt.Sprintf("internal/package/file%04d.go", i)
		inputs[name] = strings.Repeat("a", 64)
		modes[name] = 0644
	}
	binding.BuildInputs = inputs
	if e := model.ValidateP08Binding(binding, binding.Wave, binding.HarnessSHA256, binding.EnvironmentSHA256); e != nil {
		t.Fatal(e)
	}
	record := BuildRecord{Schema: 1, Binding: binding, Source: Source{Commit: binding.Commit, Inputs: inputs, Modes: modes}, SourceDir: "/synthetic/structural-metadata", Version: "0.0.0-fixture", Toolchain: "go1.26.10", Parameters: []string{"CGO_ENABLED=0"}, Fixture: true, BinaryFiles: map[string]FileMeasurement{}, ExtraInputs: map[string]string{}, Documentation: FileMeasurement{SHA256: strings.Repeat("b", 64), Bytes: 1}}
	raw, e := json.Marshal(record)
	if e != nil {
		t.Fatal(e)
	}
	if len(raw) <= 128<<10 || len(raw) >= 2<<20 {
		t.Fatal("fixture did not exercise actual larger input inventory", len(raw))
	}
	var decoded BuildRecord
	if e = DecodeBuildRecord(raw, &decoded); e != nil || len(decoded.Source.Inputs) != 2200 {
		t.Fatal("valid >128KiB complete metadata rejected", e)
	}
	if e = DecodeBuildRecord(append(bytes.Repeat([]byte(" "), 2<<20), raw...), &decoded); e == nil {
		t.Fatal("metadata bound exceeded")
	}
	var fields map[string]json.RawMessage
	if e = json.Unmarshal(raw, &fields); e != nil {
		t.Fatal(e)
	}
	for _, badKind := range []string{"missing", "unknown", "duplicate", "case-alias"} {
		var malformed []byte
		switch badKind {
		case "missing":
			delete(fields, "source")
			malformed, _ = json.Marshal(fields)
			fields["source"], _ = json.Marshal(record.Source)
		case "unknown":
			fields["unexpected"] = json.RawMessage(`true`)
			malformed, _ = json.Marshal(fields)
			delete(fields, "unexpected")
		case "duplicate":
			malformed = append([]byte(`{"schema_version":1,`), raw[1:]...)
		case "case-alias":
			malformed = append([]byte(`{"SCHEMA_VERSION":1,`), raw[1:]...)
		}
		if DecodeBuildRecord(malformed, &decoded) == nil {
			t.Fatal("closed metadata accepted", badKind)
		}
	}
}
func TestSigningProofClosedRoundTrip(t *testing.T) {
	b := signingBinding()
	raw := []byte("owned fake-system PE")
	key := []byte("isolated fixture key")
	proof := FixtureProof(b, "windows-amd64", "windows", raw, key)
	encoded, e := json.Marshal(proof)
	if e != nil {
		t.Fatal(e)
	}
	var decoded SigningProof
	if e = DecodeSigningProof(encoded, &decoded); e != nil {
		t.Fatal(e)
	}
	if e = ValidateFixtureProof(decoded, b, "windows-amd64", raw, key); e != nil {
		t.Fatal(e)
	}
	if DecodeSigningProof(bytes.Replace(encoded, []byte(`"sidecar":`), []byte(`"unknown":`), 1), &decoded) == nil {
		t.Fatal("unknown proof field accepted")
	}
}
