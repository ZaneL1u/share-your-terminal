package candidate

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

// SigningPolicy is public configuration. Executables must be trusted local
// absolute paths, never supplied by a download manifest or an untrusted PR.
// Tokens and key passwords are intentionally not fields of this structure.
type SigningPolicy struct {
	Identity        model.P08SigningIdentity `json:"identity"`
	Tool            string                   `json:"tool"`
	Verifier        string                   `json:"verifier"`
	TimestampURL    string                   `json:"timestamp_url"`
	KeychainProfile string                   `json:"keychain_profile"`
	Container       string                   `json:"container"`
}

// SigningProof keeps actual tool bytes separate from their interpretation.
type SigningProof struct {
	ToolSHA256      string                  `json:"tool_binary_sha256"`
	LeafCertificate []byte                  `json:"leaf_certificate_der"`
	Schema          int                     `json:"schema_version"`
	Sidecar         model.P08SigningSidecar `json:"sidecar"`
	VerifyArgv      []string                `json:"verify_argv"`
	Raw             []byte                  `json:"raw_verification"`
	NotaryID        string                  `json:"notary_id"`
	NotaryRaw       []byte                  `json:"notary_raw"`
	Staple          string                  `json:"staple"`
}

// ToolRunner executes structured argv. Implementations must bound output and
// honor cancellation; tests use an isolated fake system, never OS trust changes.
type ToolRunner interface {
	Run(context.Context, string, []string, []string) ([]byte, error)
}
type SystemRunner struct{}

func (SystemRunner) Run(ctx context.Context, name string, args, env []string) ([]byte, error) {
	if !filepath.IsAbs(name) {
		return nil, rejected
	}
	i, e := os.Lstat(name)
	if e != nil || !i.Mode().IsRegular() {
		return nil, rejected
	}
	c := exec.CommandContext(ctx, name, args...)
	c.Env = env
	c.WaitDelay = 5 * time.Second
	var b boundedBuffer
	c.Stdout = &b
	c.Stderr = &b
	e = c.Run()
	if b.exceeded {
		return nil, rejected
	}
	return b.Bytes(), e
}

// NativeSigner implements certificate-store/HSM SignTool and Developer ID
// adapters. Native production proofs require successful native tool execution.
type NativeSigner struct {
	Policy SigningPolicy
	Runner ToolRunner
}

func (n NativeSigner) validate() error {
	p := n.Policy
	if model.ValidateP08SigningIdentity(p.Identity) != nil || !filepath.IsAbs(p.Tool) || !filepath.IsAbs(p.Verifier) {
		return rejected
	}
	if p.Identity.Platform == "windows" {
		u, e := url.Parse(p.TimestampURL)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(p.TimestampURL) > 2048 {
			return rejected
		}
		if !regexp.MustCompile(`^[A-Fa-f0-9]{40}$`).MatchString(p.Identity.CertificateID) || !strings.HasPrefix(p.TimestampURL, "https://") || strings.ContainsAny(p.TimestampURL, "\r\n?#@") {
			return rejected
		}
		if p.Identity.Provider != "certificate-store" && p.Identity.Provider != "hsm" {
			return rejected
		}
	}
	if p.Identity.Platform == "darwin" && (p.Identity.Provider != "developer-id" || p.KeychainProfile == "" || p.Container != "zip-online-ticket" || !regexp.MustCompile(`^[A-Fa-f0-9]{40}$`).MatchString(p.Identity.CertificateID)) {
		return rejected
	}
	return nil
}
func (n NativeSigner) runner() ToolRunner {
	if n.Runner != nil {
		return n.Runner
	}
	return SystemRunner{}
}

// SignWindows mutates the executable once, then captures two independent native
// verification observations. Failure never returns a passing sidecar.
func (n NativeSigner) SignWindows(ctx context.Context, path string, binding model.P08Binding, id string) (SigningProof, error) {
	var p SigningProof
	if n.validate() != nil || n.Policy.Identity.Platform != "windows" {
		return p, rejected
	}
	raw, e := ReadFile(path, 1<<30)
	if e != nil {
		return p, e
	}
	started := time.Now()
	args := []string{"sign", "/sha1", n.Policy.Identity.CertificateID, "/fd", "SHA256", "/tr", n.Policy.TimestampURL, "/td", "SHA256", path}
	if _, e = n.runner().Run(ctx, n.Policy.Tool, args, ToolEnvironment()); e != nil {
		return p, errors.New("windows signing failed or unknown; do not replay")
	}
	args = []string{"verify", "/pa", "/all", "/v", "/tw", path}
	sig, e := n.runner().Run(ctx, n.Policy.Tool, args, ToolEnvironment())
	if e != nil {
		return p, rejected
	}
	// The filename is passed as a distinct argv parameter, not interpolated code.
	script := windowsVerificationScript
	observe, e := n.runner().Run(ctx, n.Policy.Verifier, []string{"-NoProfile", "-NonInteractive", "-Command", script}, append(ToolEnvironment(), "SYT_RELEASE_VERIFICATION_INPUT="+path, "SYT_RELEASE_VERIFICATION_TOOL="+n.Policy.Tool))
	if e != nil {
		return p, rejected
	}
	var o windowsResult
	if model.DecodeP08Evidence(observe, &o) != nil || !validWindowsPolicy(o, n.Policy.Identity) {
		return p, rejected
	}
	final, e := ReadFile(path, 1<<30)
	if e != nil {
		return p, e
	}
	p = n.proof(binding, id, Digest(raw), Digest(final), started, append(sig, observe...), args)
	p.Sidecar.Signing.Tool = "signtool/" + o.ToolVersion
	p.Staple = "not-applicable"
	return p, nil
}

type windowsResult struct {
	ChainPolicy     string `json:"chain_policy"`
	ObservedUTC     string `json:"observed_utc"`
	LeafNotAfterUTC string `json:"leaf_not_after_utc"`
	SignatureType   string `json:"signature_type"`
	ToolVersion     string `json:"tool_version"`
	Status          string `json:"status"`
	Subject         string `json:"subject"`
	CertificateID   string `json:"certificate_id"`
	Timestamp       bool   `json:"timestamp"`
	Chain           bool   `json:"chain"`
}

func (n NativeSigner) proof(b model.P08Binding, id, input, final string, start time.Time, raw []byte, args []string) SigningProof {
	ident := n.Policy.Identity
	return SigningProof{Schema: 1, Sidecar: model.P08SigningSidecar{Schema: 1, Binding: b, ArtifactID: id, Identity: ident, Signing: model.P08Signing{Platform: ident.Platform, Provider: ident.Provider, IdentityClass: ident.Class, PublicSubject: ident.Subject, CertificateID: ident.CertificateID, InputSHA256: input, FinalSHA256: final, DigestAlgorithm: "sha256", Timestamp: "verified", TimestampEvidenceSHA256: Digest(raw), Chain: "verified", Status: "pass", Tool: filepath.Base(n.Policy.Tool), Exit: 0, Started: start.UTC().Format(time.RFC3339Nano), Finished: time.Now().UTC().Format(time.RFC3339Nano)}}, VerifyArgv: args, Raw: raw, Staple: "not-applicable"}
}

// ValidateProof compares independent expected policy, artifact bytes and recorded
// native results. A header claiming pass is insufficient.
func ValidateProof(p SigningProof, b model.P08Binding, id string, final []byte, identity model.P08SigningIdentity, production bool) error {
	sidecarBytes, e := json.Marshal(p.Sidecar)
	if e != nil || len(sidecarBytes) > 128<<10 {
		return rejected
	}
	if production && identity.Class != "production" {
		return rejected
	}
	if p.Sidecar.Signing.Status != "pass" || p.Schema != 1 || len(p.Raw) == 0 || p.Sidecar.Signing.TimestampEvidenceSHA256 != Digest(p.Raw) || model.ValidateP08SigningSidecar(p.Sidecar, b.Wave, b.HarnessSHA256, b.EnvironmentSHA256, id, Digest(final), identity) != nil {
		return rejected
	}
	if identity.Provider == "fixture" {
		if production || identity.Class != "test" || !strings.HasPrefix(string(p.Raw), "isolated-fake-system:") {
			return rejected
		}
		return nil
	}
	if identity.Platform == "windows" {
		pos := strings.LastIndex(string(p.Raw), "{")
		if pos < 0 {
			return rejected
		}
		var o windowsResult
		if model.DecodeP08Evidence(p.Raw[pos:], &o) != nil || !validWindowsPolicy(o, identity) {
			return rejected
		}
		observed, e := time.Parse(time.RFC3339Nano, o.ObservedUTC)
		start, e2 := time.Parse(time.RFC3339Nano, p.Sidecar.Signing.Started)
		finish, e3 := time.Parse(time.RFC3339Nano, p.Sidecar.Signing.Finished)
		if e != nil || e2 != nil || e3 != nil || observed.Before(start.Add(-time.Second)) || observed.After(finish.Add(time.Second)) {
			return rejected
		}
		if p.Sidecar.Signing.Tool != "signtool/"+o.ToolVersion {
			return rejected
		}
		if len(p.VerifyArgv) != 6 || strings.Join(p.VerifyArgv[:5], " ") != "verify /pa /all /v /tw" {
			return rejected
		}
	} else if identity.Platform == "darwin" {
		if !strings.Contains(string(p.Raw), "Authority="+identity.Subject) || !strings.Contains(string(p.Raw), "Timestamp=") || len(p.NotaryRaw) == 0 || p.NotaryID == "" || p.Staple != "online-ticket-required" {
			return rejected
		}
		var o map[string]any
		if decodeToolJSON(p.NotaryRaw, &o) != nil || o["id"] != p.NotaryID || o["status"] != "Accepted" {
			return rejected
		}
		if len(p.ToolSHA256) != 64 || p.Sidecar.Signing.Tool != "codesign@sha256:"+p.ToolSHA256 {
			return rejected
		}
		certificate, e := x509.ParseCertificate(p.LeafCertificate)
		if e != nil || certificate.Subject.CommonName != identity.Subject {
			return rejected
		}
		thumb := sha1.Sum(certificate.Raw)
		if !strings.EqualFold(hex.EncodeToString(thumb[:]), identity.CertificateID) {
			return rejected
		}
	} else {
		return rejected
	}
	return nil
}

// RequestLedger is durable before any remote submit. An unknown submission may
// only be queried by its existing ID; it can never be submitted again.
type RequestLedger struct {
	Schema      int    `json:"schema_version"`
	ID          string `json:"id"`
	InputSHA256 string `json:"input_sha256"`
	State       string `json:"state"`
}

func BeginRequest(path, id, hash string) error {
	if !regexp.MustCompile(`^[a-zA-Z0-9-]{16,128}$`).MatchString(id) || len(hash) != 64 {
		return rejected
	}
	return writeJSON(path, RequestLedger{1, id, hash, "unknown"})
}
func QueryRequest(ctx context.Context, ledgerPath, tool string, runner ToolRunner) ([]byte, error) {
	raw, e := ReadFile(ledgerPath, 4096)
	if e != nil {
		return nil, e
	}
	var l RequestLedger
	if model.DecodeP08Evidence(raw, &l) != nil || l.Schema != 1 || l.State != "unknown" || !regexp.MustCompile(`^[a-zA-Z0-9-]{16,128}$`).MatchString(l.ID) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(l.InputSHA256) {
		return nil, rejected
	}
	return runner.Run(ctx, tool, []string{"query", "--request-id", l.ID, "--input-sha256", l.InputSHA256}, ToolEnvironment())
}

type notaryResult struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Message string `json:"message"`
}

// SignMac prepares a signed CLI and submits its supported ZIP container exactly
// once. It deliberately does not staple a CLI or ZIP. Notary completion requires
// explicit QueryNotary followed by VerifyMac; no automatic submit retry occurs.
func (n NativeSigner) SignMac(ctx context.Context, path, zipPath, ledgerPath string, b model.P08Binding, id string) (SigningProof, error) {
	var p SigningProof
	if _, e := os.Lstat(ledgerPath); !os.IsNotExist(e) {
		return p, errors.New("existing notarization request must be queried, never resubmitted")
	}
	if n.validate() != nil || n.Policy.Identity.Platform != "darwin" {
		return p, rejected
	}
	raw, e := ReadFile(path, 1<<30)
	if e != nil {
		return p, e
	}
	start := time.Now()
	if _, e = n.runner().Run(ctx, n.Policy.Tool, []string{"--force", "--options", "runtime", "--timestamp", "--sign", n.Policy.Identity.CertificateID, path}, ToolEnvironment()); e != nil {
		return p, errors.New("codesign failed or unknown; do not replay")
	}
	final, e := ReadFile(path, 1<<30)
	if e != nil {
		return p, e
	}
	if e = ArchiveZIP(zipPath, filepath.Base(path), final); e != nil {
		return p, e
	}
	requestID := Digest(append([]byte(id), final...))[:32]
	if e = BeginRequest(ledgerPath, requestID, Digest(final)); e != nil {
		return p, e
	}
	output, e := n.runner().Run(ctx, n.Policy.Verifier, []string{"notarytool", "submit", zipPath, "--keychain-profile", n.Policy.KeychainProfile, "--output-format", "json"}, ToolEnvironment())
	if e != nil {
		return p, errors.New("notarization result unknown; query existing request, never resubmit")
	}
	// Apple adds fields to actual responses; bounded typed decoding deliberately
	// selects only public ID/status. Input envelopes remain closed separately.
	var submission map[string]any
	if decodeToolJSON(output, &submission) != nil {
		return p, rejected
	}
	notaryID, _ := submission["id"].(string)
	if notaryID == "" {
		return p, rejected
	}
	if e = writeJSON(ledgerPath+".provider", map[string]string{"request_id": requestID, "notary_id": notaryID, "input_sha256": Digest(final)}); e != nil {
		return p, e
	}
	p = n.proof(b, id, Digest(raw), Digest(final), start, output, nil)
	p.NotaryID = notaryID
	p.Sidecar.Signing.Status = "unknown"
	p.Sidecar.Signing.Timestamp = "unknown"
	p.Sidecar.Signing.Chain = "unknown"
	p.Staple = "online-ticket-required"
	return p, nil
}
func decodeToolJSON(raw []byte, out any) error {
	if len(raw) > 1<<20 {
		return rejected
	}
	return jsonToolDecode(raw, out)
}

// QueryNotary never accepts a filename as a submission fallback.
func (n NativeSigner) QueryNotary(ctx context.Context, id string) ([]byte, error) {
	if n.validate() != nil || !regexp.MustCompile(`^[a-fA-F0-9-]{32,36}$`).MatchString(id) {
		return nil, rejected
	}
	return n.runner().Run(ctx, n.Policy.Verifier, []string{"notarytool", "info", id, "--keychain-profile", n.Policy.KeychainProfile, "--output-format", "json"}, ToolEnvironment())
}

// VerifyMac requires accepted notarization and actual online Gatekeeper
// assessment on the same final CLI. A ZIP has no stapled offline ticket.
func (n NativeSigner) VerifyMac(ctx context.Context, path string, p SigningProof, notaryRaw []byte) (SigningProof, error) {
	if n.validate() != nil || p.NotaryID == "" {
		return p, rejected
	}
	var o map[string]any
	if decodeToolJSON(notaryRaw, &o) != nil || o["id"] != p.NotaryID || o["status"] != "Accepted" {
		return p, rejected
	}
	args := []string{"--verify", "--strict", "--verbose=4", path}
	if _, e := n.runner().Run(ctx, n.Policy.Tool, args, ToolEnvironment()); e != nil {
		return p, e
	}
	raw, e := n.runner().Run(ctx, n.Policy.Tool, []string{"-d", "--verbose=4", path}, ToolEnvironment())
	if e != nil {
		return p, e
	}
	certDir, e := privateTemp(filepath.Dir(path), ".codesign-cert-")
	if e != nil {
		return p, e
	}
	defer os.RemoveAll(certDir)
	prefix := filepath.Join(certDir, "certificate-")
	if _, e = n.runner().Run(ctx, n.Policy.Tool, []string{"-d", "--extract-certificates", prefix, path}, ToolEnvironment()); e != nil {
		return p, e
	}
	certificate, e := ReadFile(prefix+"0", 1<<20)
	if e != nil {
		return p, e
	}
	p.LeafCertificate = certificate
	// Gatekeeper executable is an independently configured trusted verifier path
	// adjacent to Apple's codesign; never a caller-provided shell fragment.
	spctl := filepath.Join(filepath.Dir(n.Policy.Tool), "spctl")
	gate, e := n.runner().Run(ctx, spctl, []string{"--assess", "--type", "execute", "--verbose=4", path}, ToolEnvironment())
	if e != nil {
		return p, e
	}
	raw = append(raw, gate...)
	toolBytes, e := ReadFile(n.Policy.Tool, 32<<20)
	if e != nil {
		return p, e
	}
	p.ToolSHA256 = Digest(toolBytes)
	p.Sidecar.Signing.Tool = "codesign@sha256:" + p.ToolSHA256
	p.Raw = raw
	p.VerifyArgv = args
	p.NotaryRaw = append([]byte(nil), notaryRaw...)
	p.Sidecar.Signing.TimestampEvidenceSHA256 = Digest(raw)
	p.Sidecar.Signing.Status = "pass"
	p.Sidecar.Signing.Timestamp = "verified"
	p.Sidecar.Signing.Chain = "verified"
	p.Sidecar.Signing.Finished = time.Now().UTC().Format(time.RFC3339Nano)
	final, e := ReadFile(path, 1<<30)
	if e != nil {
		return p, e
	}
	if ValidateProof(p, p.Sidecar.Binding, p.Sidecar.ArtifactID, final, n.Policy.Identity, false) != nil {
		return p, rejected
	}
	return p, nil
}

// FixtureProof is exclusively an isolated synthetic-system test observation.
// Its HMAC proves fake-system execution, never native OS signing or public trust.
func FixtureProof(b model.P08Binding, id, platform string, raw, key []byte) SigningProof {
	identity := model.P08SigningIdentity{Schema: 1, Platform: platform, Provider: "fixture", Class: "test", Subject: "isolated synthetic signer", CertificateID: "synthetic-" + Digest(key)[:24], PolicyVersion: "1"}
	mac := hmac.New(sha256.New, key)
	mac.Write(raw)
	observation := []byte(fmt.Sprintf("isolated-fake-system:%s", hex.EncodeToString(mac.Sum(nil))))
	n := NativeSigner{Policy: SigningPolicy{Identity: identity, Tool: "/isolated/fake-system"}}
	return n.proof(b, id, Digest(raw), Digest(raw), time.Now(), observation, []string{"isolated-fake-system"})
}

// ValidateFixtureProof independently verifies the fake-system authenticator.
// Fixture observations are never accepted by production or native readiness.
func ValidateFixtureProof(p SigningProof, b model.P08Binding, id string, raw, key []byte) error {
	expected := FixtureProof(b, id, p.Sidecar.Identity.Platform, raw, key)
	if !hmac.Equal(p.Raw, expected.Raw) {
		return rejected
	}
	return ValidateProof(p, b, id, raw, expected.Sidecar.Identity, false)
}

// RemoteSigner is a replaceable provider-helper protocol. The trusted helper
// obtains its credentials from its own protected store, never argv or payloads.
// A completed transfer is not an OS signature proof; native verification still
// has to produce a policy-bound sidecar before production Freeze can accept it.
type RemoteSigner struct {
	Tool   string
	Runner ToolRunner
}
type RemoteResult struct {
	Schema       int    `json:"schema_version"`
	RequestID    string `json:"request_id"`
	InputSHA256  string `json:"input_sha256"`
	Status       string `json:"status"`
	OutputSHA256 string `json:"output_sha256"`
}

func (r RemoteSigner) runner() ToolRunner {
	if r.Runner != nil {
		return r.Runner
	}
	return SystemRunner{}
}

// Submit records unknown durably before calling a potentially remote signer.
// It is deliberately single-shot; existing ledger or output forbids resubmission.
func (r RemoteSigner) Submit(ctx context.Context, ledger, input, output, id string) (RemoteResult, error) {
	var result RemoteResult
	if !filepath.IsAbs(r.Tool) || !filepath.IsAbs(input) || !filepath.IsAbs(output) || !filepath.IsAbs(ledger) || controller.CheckDirectory(filepath.Dir(ledger)) != nil || controller.CheckDirectory(filepath.Dir(output)) != nil {
		return result, rejected
	}
	if _, e := os.Lstat(output); !os.IsNotExist(e) {
		return result, rejected
	}
	raw, e := ReadFile(input, 1<<30)
	if e != nil {
		return result, e
	}
	hash := Digest(raw)
	if e = BeginRequest(ledger, id, hash); e != nil {
		return result, e
	}
	observed, e := r.runner().Run(ctx, r.Tool, []string{"submit", "--request-id", id, "--input", input, "--input-sha256", hash, "--output", output}, ToolEnvironment())
	if e != nil {
		return result, errors.New("remote signing result unknown; query existing request ID")
	}
	if model.DecodeP08Evidence(observed, &result) != nil || validateRemoteResult(result, id, hash) != nil {
		return result, rejected
	}
	if result.Status == "completed" {
		signed, e := ReadFile(output, 1<<30)
		if e != nil || Digest(signed) != result.OutputSHA256 {
			return result, rejected
		}
	}
	return result, nil
}

// Query resolves only the existing ledger's ID and expected input. It cannot
// fall back to submitting the original file, even when the provider says unknown.
func (r RemoteSigner) Query(ctx context.Context, ledger string) (RemoteResult, error) {
	var result RemoteResult
	raw, e := ReadFile(ledger, 4096)
	if e != nil {
		return result, e
	}
	var l RequestLedger
	if model.DecodeP08Evidence(raw, &l) != nil {
		return result, rejected
	}
	observed, e := QueryRequest(ctx, ledger, r.Tool, r.runner())
	if e != nil {
		return result, e
	}
	if model.DecodeP08Evidence(observed, &result) != nil || validateRemoteResult(result, l.ID, l.InputSHA256) != nil {
		return result, rejected
	}
	return result, nil
}
func validateRemoteResult(r RemoteResult, id, input string) error {
	if r.Schema != 1 || r.RequestID != id || r.InputSHA256 != input {
		return rejected
	}
	switch r.Status {
	case "completed":
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(r.OutputSHA256) {
			return rejected
		}
	case "pending", "unknown", "failed", "timeout", "rejected", "unavailable":
		if r.OutputSHA256 != "" {
			return rejected
		}
	default:
		return rejected
	}
	return nil
}

// validWindowsPolicy deliberately does not build a new chain at today's time.
// Authenticode's native policy checks trusted signing time, timestamp and
// revocation. An expired leaf may remain valid under that authenticated policy;
// unknown/revoked/invalid results never become verified through an ignore flag.
func validWindowsPolicy(o windowsResult, identity model.P08SigningIdentity) bool {
	observed, e := time.Parse(time.RFC3339Nano, o.ObservedUTC)
	_, e2 := time.Parse(time.RFC3339Nano, o.LeafNotAfterUTC)
	return e == nil && e2 == nil && observed.Location() == time.UTC && strings.HasSuffix(o.ObservedUTC, "Z") && strings.HasSuffix(o.LeafNotAfterUTC, "Z") && o.Status == "Valid" && o.Subject == identity.Subject && strings.EqualFold(o.CertificateID, identity.CertificateID) && o.Timestamp && o.Chain && o.ToolVersion != "" && o.ChainPolicy == "authenticode-winverifytrust-timestamp" && o.SignatureType == "Authenticode"
}

// windowsVerificationScript writes UTF-8 bytes straight to its inherited pipe.
// This avoids PowerShell 5.1 host JSON code pages without changing console/system
// encoding, registry, execution policy or trust settings. Unsigned files produce
// explicit empty strings/false rather than dereferencing null certificates.
const windowsVerificationScript = `$ErrorActionPreference='Stop'; $Path=$env:SYT_RELEASE_VERIFICATION_INPUT; $Tool=$env:SYT_RELEASE_VERIFICATION_TOOL; $s=Get-AuthenticodeSignature -LiteralPath $Path; $subject='';$certificate='';$expiry='';if($null -ne $s.SignerCertificate){$subject=$s.SignerCertificate.Subject;$certificate=$s.SignerCertificate.Thumbprint;$expiry=$s.SignerCertificate.NotAfter.ToUniversalTime().ToString('o')};$signatureType='None';if($null -ne $s.SignatureType){$signatureType=$s.SignatureType.ToString()};$version=[string](Get-Item -LiteralPath $Tool).VersionInfo.ProductVersion;$observation=[ordered]@{status=$s.Status.ToString();subject=$subject;certificate_id=$certificate;timestamp=($null -ne $s.TimeStamperCertificate);chain=($s.Status.ToString() -eq 'Valid');tool_version=$version;chain_policy='authenticode-winverifytrust-timestamp';observed_utc=[DateTime]::UtcNow.ToString('o');leaf_not_after_utc=$expiry;signature_type=$signatureType};$json=$observation|ConvertTo-Json -Compress;$utf8=New-Object System.Text.UTF8Encoding($false);$bytes=$utf8.GetBytes($json);$pipe=[Console]::OpenStandardOutput();$pipe.Write($bytes,0,$bytes.Length);$pipe.Flush()`
