package candidate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

type fakeNative struct {
	envs        [][]string
	status      string
	chainPolicy string
	calls       [][]string
	wrong       bool
	noTimestamp bool
	fail        bool
	cert        []byte
	subject     string
}

func (f *fakeNative) Run(_ context.Context, name string, args, env []string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	f.envs = append(f.envs, append([]string(nil), env...))
	if f.fail {
		return []byte("unknown"), errors.New("unknown system result")
	}
	if args[0] == "-NoProfile" {
		subject := "expected synthetic signer"
		if f.subject != "" {
			subject = f.subject
		}
		if f.wrong {
			subject = "unrelated"
		}
		status := "Valid"
		if f.status != "" {
			status = f.status
		}
		policy := "authenticode-winverifytrust-timestamp"
		if f.chainPolicy != "" {
			policy = f.chainPolicy
		}
		return json.Marshal(windowsResult{ChainPolicy: policy, ObservedUTC: time.Now().UTC().Format(time.RFC3339Nano), LeafNotAfterUTC: time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339Nano), SignatureType: "Authenticode", ToolVersion: "10.0.fixture", Status: status, Subject: subject, CertificateID: strings.Repeat("a", 40), Timestamp: !f.noTimestamp, Chain: true})
	}
	if args[0] == "verify" {
		return []byte("isolated fake SignTool system verifier\n"), nil
	}
	if args[0] == "notarytool" {
		if args[1] == "submit" {
			return []byte(`{"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","status":"In Progress","message":"submitted"}`), nil
		}
		return []byte(`{"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","status":"Accepted","message":"Accepted","createdDate":"fixture"}`), nil
	}
	if len(args) > 1 && args[1] == "--extract-certificates" {
		if e := os.WriteFile(args[2]+"0", f.cert, 0600); e != nil {
			return nil, e
		}
		return nil, nil
	}
	if args[0] == "-d" {
		return []byte("Authority=" + f.subject + "\nTimestamp=fixture-time\n"), nil
	}
	return []byte("isolated fake system passed"), nil
}
func signingBinding() model.P08Binding {
	return model.P08Binding{CandidateID: "fixture-signing", Commit: strings.Repeat("a", 40), Clean: true, BuildInputs: map[string]string{"go.mod": strings.Repeat("a", 64), "go.sum": strings.Repeat("b", 64), "cmd/syt/main.go": strings.Repeat("c", 64)}, HarnessSHA256: strings.Repeat("d", 64), EnvironmentSHA256: strings.Repeat("e", 64), Wave: "native-fake-system", Nonce: strings.Repeat("f", 32)}
}
func TestNativeWindowsAdapterFakeSystem(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "public path ; $data.exe")
	if e := os.WriteFile(file, []byte("MZ isolated synthetic file"), 0600); e != nil {
		t.Fatal(e)
	}
	id := model.P08SigningIdentity{Schema: 1, Platform: "windows", Provider: "certificate-store", Class: "test", Subject: "expected synthetic signer", CertificateID: strings.Repeat("a", 40), PolicyVersion: "1"}
	policy := SigningPolicy{Identity: id, Tool: filepath.Join(dir, "signtool.exe"), Verifier: filepath.Join(dir, "powershell.exe"), TimestampURL: "https://timestamp.example.invalid"}
	fake := &fakeNative{}
	signer := NativeSigner{Policy: policy, Runner: fake}
	p, e := signer.SignWindows(context.Background(), file, signingBinding(), "windows-amd64")
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(file)
	if e = ValidateProof(p, signingBinding(), "windows-amd64", raw, id, false); e != nil {
		t.Fatal(e)
	}
	if len(fake.calls) != 3 || strings.Join(fake.calls[0][1:9], " ") != "sign /sha1 "+id.CertificateID+" /fd SHA256 /tr https://timestamp.example.invalid /td" {
		t.Fatal("structured SignTool signing arguments changed", fake.calls)
	}
	observe := fake.calls[2]
	if len(observe) != 5 || observe[3] != "-Command" || strings.Contains(observe[4], file) {
		t.Fatal("PowerShell filename interpolated as command")
	}
	found := false
	for _, entry := range fake.envs[2] {
		if entry == "SYT_RELEASE_VERIFICATION_INPUT="+file {
			found = true
		}
	}
	if !found {
		t.Fatal("exact public staging path was not supplied as data")
	}
	for _, which := range []string{"wrong-signer", "missing-timestamp", "unknown"} {
		bad := &fakeNative{wrong: which == "wrong-signer", noTimestamp: which == "missing-timestamp", fail: which == "unknown"}
		signer.Runner = bad
		if _, e = signer.SignWindows(context.Background(), file, signingBinding(), "windows-amd64"); e == nil {
			t.Fatal("native adapter accepted", which)
		}
	}
}
func TestNativeMacOnlineTicketFakeSystem(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "codesign")
	if e := os.WriteFile(tool, []byte("isolated fake codesign tool version"), 0700); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(dir, "syt")
	if e := os.WriteFile(file, []byte("isolated Mach-O substitute, fake-system only"), 0600); e != nil {
		t.Fatal(e)
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	subject := "Developer ID Application: Isolated Fixture"
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: subject}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	thumb := sha1.Sum(der)
	id := model.P08SigningIdentity{Schema: 1, Platform: "darwin", Provider: "developer-id", Class: "test", Subject: subject, CertificateID: hex.EncodeToString(thumb[:]), PolicyVersion: "1"}
	fake := &fakeNative{subject: subject, cert: der}
	signer := NativeSigner{Policy: SigningPolicy{Identity: id, Tool: tool, Verifier: filepath.Join(dir, "xcrun"), KeychainProfile: "isolated-profile", Container: "zip-online-ticket"}, Runner: fake}
	ledger := filepath.Join(dir, "request.json")
	p, e := signer.SignMac(context.Background(), file, filepath.Join(dir, "submission.zip"), ledger, signingBinding(), "darwin-arm64")
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(file)
	if ValidateProof(p, signingBinding(), "darwin-arm64", raw, id, false) == nil {
		t.Fatal("pending notary result accepted")
	}
	query, e := signer.QueryNotary(context.Background(), p.NotaryID)
	if e != nil {
		t.Fatal(e)
	}
	p, e = signer.VerifyMac(context.Background(), file, p, query)
	if e != nil {
		t.Fatal(e)
	}
	if e = ValidateProof(p, signingBinding(), "darwin-arm64", raw, id, false); e != nil {
		t.Fatal(e)
	}
	if p.Staple != "online-ticket-required" {
		t.Fatal("ZIP/CLI incorrectly claimed staple")
	}
	for _, call := range fake.calls {
		for _, arg := range call {
			if arg == "stapler" {
				t.Fatal("unsupported ZIP staple attempted")
			}
		}
	}
	count := len(fake.calls)
	if _, e = signer.SignMac(context.Background(), file, filepath.Join(dir, "new-container.zip"), ledger, signingBinding(), "darwin-arm64"); e == nil {
		t.Fatal("unknown request replayed")
	}
	for _, call := range fake.calls[count:] {
		if len(call) > 2 && call[1] == "notarytool" && call[2] == "submit" {
			t.Fatal("unknown notary request resubmitted")
		}
	}
	wrong := p
	wrong.Sidecar.Identity.CertificateID = strings.Repeat("b", 40)
	if ValidateProof(wrong, signingBinding(), "darwin-arm64", raw, wrong.Sidecar.Identity, false) == nil {
		t.Fatal("wrong macOS certificate accepted")
	}
}

type remoteFake struct {
	calls     int
	id, hash  string
	queryOnly bool
}

func (f *remoteFake) Run(_ context.Context, _ string, args, _ []string) ([]byte, error) {
	f.calls++
	if f.queryOnly && args[0] != "query" {
		return nil, errors.New("unexpected replay")
	}
	return json.Marshal(RemoteResult{Schema: 1, RequestID: f.id, InputSHA256: f.hash, Status: "unknown", OutputSHA256: ""})
}
func TestRemoteUnknownNeverReplayed(t *testing.T) {
	parent, e := privateTemp(t.TempDir(), "remote-")
	if e != nil {
		t.Fatal(e)
	}
	input := filepath.Join(parent, "input.exe")
	if e = os.WriteFile(input, []byte("owned public fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	id := "synthetic-remote-request-000001"
	fake := &remoteFake{id: id, hash: Digest([]byte("owned public fixture"))}
	r := RemoteSigner{Tool: filepath.Join(parent, "provider"), Runner: fake}
	ledger := filepath.Join(parent, "request.json")
	output := filepath.Join(parent, "output.exe")
	result, e := r.Submit(context.Background(), ledger, input, output, id)
	if e != nil || result.Status != "unknown" || fake.calls != 1 {
		t.Fatal("unknown result lost", e)
	}
	fake.queryOnly = true
	if _, e = r.Submit(context.Background(), ledger, input, output, id); e == nil || fake.calls != 1 {
		t.Fatal("remote submit blindly replayed")
	}
	if result, e = r.Query(context.Background(), ledger); e != nil || result.Status != "unknown" || fake.calls != 2 {
		t.Fatal("query-by-ID not preserved", e)
	}
	fake.id = "another-request-00000001"
	if _, e = r.Query(context.Background(), ledger); e == nil {
		t.Fatal("unrelated provider result accepted")
	}
}

func TestWindowsTimestampPolicyDoesNotRevalidateExpiredLeafAtNow(t *testing.T) {
	id := model.P08SigningIdentity{Subject: "expected synthetic signer", CertificateID: strings.Repeat("a", 40)}
	o := windowsResult{Status: "Valid", Subject: id.Subject, CertificateID: id.CertificateID, Timestamp: true, Chain: true, ToolVersion: "10.0.fixture", ChainPolicy: "authenticode-winverifytrust-timestamp", ObservedUTC: time.Now().UTC().Format(time.RFC3339Nano), LeafNotAfterUTC: time.Now().Add(-365 * 24 * time.Hour).UTC().Format(time.RFC3339Nano), SignatureType: "Authenticode"}
	if !validWindowsPolicy(o, id) {
		t.Fatal("native timestamp-valid expired leaf rejected by current-time policy")
	}
	for _, status := range []string{"NotTrusted", "HashMismatch", "UnknownError", "NotSigned"} {
		bad := o
		bad.Status = status
		if validWindowsPolicy(bad, id) {
			t.Fatal("revoked/invalid/unknown native result accepted", status)
		}
	}
	bad := o
	bad.Timestamp = false
	if validWindowsPolicy(bad, id) {
		t.Fatal("missing timestamp accepted")
	}
	bad = o
	bad.ChainPolicy = "current-time-X509Chain.Build"
	if validWindowsPolicy(bad, id) {
		t.Fatal("wrong chain policy accepted")
	}
}

func TestWindowsUnsignedAndUnicodeObservation(t *testing.T) {
	var o windowsResult
	raw := []byte(`{"chain_policy":"authenticode-winverifytrust-timestamp","observed_utc":"2026-10-16T00:00:00Z","leaf_not_after_utc":"","signature_type":"None","tool_version":"10.0.fixture","status":"NotSigned","subject":"","certificate_id":"","timestamp":false,"chain":false}`)
	if jsonToolDecode(raw, &o) != nil {
		t.Fatal("unsigned observation is not deterministic JSON")
	}
	if validWindowsPolicy(o, model.P08SigningIdentity{}) {
		t.Fatal("unsigned/null certificate accepted")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "中文 fixture.exe")
	if e := os.WriteFile(file, []byte("owned synthetic PE"), 0600); e != nil {
		t.Fatal(e)
	}
	identity := model.P08SigningIdentity{Schema: 1, Platform: "windows", Provider: "certificate-store", Class: "test", Subject: "CN=签名测试夹具", CertificateID: strings.Repeat("a", 40), PolicyVersion: "1"}
	fake := &fakeNative{subject: identity.Subject}
	signer := NativeSigner{Policy: SigningPolicy{Identity: identity, Tool: filepath.Join(dir, "signtool.exe"), Verifier: filepath.Join(dir, "powershell.exe"), TimestampURL: "https://timestamp.example.invalid"}, Runner: fake}
	p, e := signer.SignWindows(context.Background(), file, signingBinding(), "windows-amd64")
	if e != nil {
		t.Fatal(e)
	}
	data, _ := os.ReadFile(file)
	if ValidateProof(p, signingBinding(), "windows-amd64", data, identity, false) != nil {
		t.Fatal("UTF8 identity bytes changed")
	}
}
