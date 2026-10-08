package result

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func validPS7Fixture() (PS7Proof, PS7Source) {
	h := strings.Repeat("a", 64)
	s := PS7Source{SchemaVersion: 1, Commit: strings.Repeat("b", 40), Files: []PS7File{{"tests/integration/nativep02/ps7.go", h}, {"tests/integration/ps7_shell_test.go", h}}}
	d := PS7SourceDigest(s)
	invocation, _ := json.Marshal(PS7TestArguments())
	return PS7Proof{SchemaVersion: 1, Phase: "P03-PS7", OS: "windows", Arch: "amd64", OSVersion: "10.0", Go: "go version go1.26.10 windows/amd64", Commit: s.Commit, Source: s, SourceBeforeSHA256: d, SourceAfterSHA256: d, PublicBinaries: []PS7File{{"syt", h}, {"syt-server", h}}, InvocationSHA256: PS7Digest(invocation), EnvironmentSHA256: h, DispatcherSHA256: h, DispatcherSourceSHA256: h, ScriptSHA256: h, ParentVersion: "7.5.2", ChildVersions: []string{"5.1.26100.1", "5.1.26100.1"}, Privilege: "non-elevated", Cleanup: true, Applicable: true, Passed: true, Cases: map[string][]string{PS7Package: PS7RequiredCases()}}, s
}
func TestPS7ProofClosedAcceptance(t *testing.T) {
	p, s := validPS7Fixture()
	if ValidatePS7Proof(p, s) != nil {
		t.Fatal("complete proof rejected")
	}
	for name, mutate := range map[string]func(*PS7Proof){
		"missing-root":            func(p *PS7Proof) { p.Cases[PS7Package] = p.Cases[PS7Package][1:] },
		"duplicate-case":          func(p *PS7Proof) { p.Cases[PS7Package][1] = p.Cases[PS7Package][0] },
		"zero-match":              func(p *PS7Proof) { p.Cases = nil },
		"missing-subcase":         func(p *PS7Proof) { p.Cases[PS7Package] = p.Cases[PS7Package][:3] },
		"wrong-os":                func(p *PS7Proof) { p.OS = "darwin" },
		"wrong-invocation":        func(p *PS7Proof) { p.InvocationSHA256 = strings.Repeat("c", 64) },
		"wrong-dispatcher-source": func(p *PS7Proof) { p.DispatcherSourceSHA256 = strings.Repeat("c", 64) },
		"wrong-source":            func(p *PS7Proof) { p.SourceBeforeSHA256 = strings.Repeat("c", 64) },
		"wrong-commit":            func(p *PS7Proof) { p.Commit = strings.Repeat("c", 40) },
		"wrong-binary":            func(p *PS7Proof) { p.PublicBinaries[0].Path = "helper" },
		"unverified-parent":       func(p *PS7Proof) { p.ParentVersion = "unknown" },
		"inapplicable-pass":       func(p *PS7Proof) { p.Applicable = false },
		"incomplete-cleanup":      func(p *PS7Proof) { p.Cleanup = false },
		"unavailable-token":       func(p *PS7Proof) { p.Privilege = "token-unavailable" },
		"wrong-child":             func(p *PS7Proof) { p.ChildVersions[0] = "7.5.2" },
		"skipped":                 func(p *PS7Proof) { p.Passed = false },
	} {
		t.Run(name, func(t *testing.T) {
			p, s := validPS7Fixture()
			mutate(&p)
			if ValidatePS7Proof(p, s) == nil {
				t.Fatal("invalid proof accepted")
			}
		})
	}
}
func TestPS7ProofStrictJSON(t *testing.T) {
	p, _ := validPS7Fixture()
	b, _ := json.Marshal(p)
	for _, raw := range [][]byte{append(b, []byte(" {}")...), bytes.Replace(b, []byte(`"phase":"P03-PS7"`), []byte(`"phase":"P03-PS7","PHASE":"P03-PS7"`), 1), bytes.Replace(b, []byte(`"phase":"P03-PS7"`), []byte(`"phase":"P03-PS7","unknown":1`), 1)} {
		if _, e := DecodePS7Proof(raw); e == nil {
			t.Fatal("invalid JSON accepted")
		}
	}
}
func TestPS7SkippedEventRejected(t *testing.T) {
	raw := `{"Action":"start","Package":"` + PS7Package + `"}
{"Action":"run","Package":"` + PS7Package + `","Test":"` + PS7Root + `"}
{"Action":"skip","Package":"` + PS7Package + `","Test":"` + PS7Root + `"}
{"Action":"pass","Package":"` + PS7Package + `"}
`
	if _, e := ValidateEvents(strings.NewReader(raw), map[string][]string{PS7Package: {PS7Root}}); e == nil {
		t.Fatal("skip accepted")
	}
}

func TestPS7WrongBinaryDigestRejected(t *testing.T) {
	p, _ := validPS7Fixture()
	expected := append([]PS7File(nil), p.PublicBinaries...)
	p.PublicBinaries[0].SHA256 = strings.Repeat("c", 64)
	if ComparePS7Binaries(p.PublicBinaries, expected) == nil {
		t.Fatal("unrelated binary accepted")
	}
}

func TestPS7TruthfulElevatedProof(t *testing.T) {
	p, s := validPS7Fixture()
	p.Privilege = "elevated"
	if ValidatePS7Proof(p, s) != nil {
		t.Fatal("truthful elevated hosted proof rejected")
	}
}
