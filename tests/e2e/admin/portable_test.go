package admin_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

type portableProof struct {
	Schema  int               `json:"schema_version"`
	Backend string            `json:"backend"`
	Passed  bool              `json:"passed"`
	Nonce   string            `json:"nonce"`
	Source  string            `json:"source_hash"`
	Binary  string            `json:"binary_hash"`
	PID     int               `json:"pid"`
	Wave    string            `json:"wave_id"`
	Assets  map[string]string `json:"asset_hashes"`
	Cases   map[string]bool   `json:"cases"`
	Checks  map[string]bool   `json:"p10_checks"`
	Browser string            `json:"browser_version"`
	Node    string            `json:"node_version"`
}

// Portable backends are closed. Chromium (default) trusts only this run's
// synthetic leaf by SPKI pin; Firefox trusts the synthetic CA in a fresh NSS
// profile. The proof names the backend that actually ran.
var portableBackends = map[string]string{"chromium": "playwright-chromium-spki-v1", "firefox": "playwright-firefox-nss-v1"}

// p10Checks are the P10 admin UI observations (SC-011, SC-012) carried next
// to the P08 case inventory, whose 20 names stay a closed external contract.
var p10Checks = []string{"assets", "csp", "page_errors", "login_cleared", "helpers", "confirm_cancel", "switches", "totp", "unauthorized", "confirm_reset_cleared", "password_cleared", "logout", "mobile_nav", "screenshots"}

func selectedPortableBrowser() (string, string, bool) {
	name := os.Getenv("SYT_TEST_BROWSER")
	if name == "" {
		name = "chromium"
	}
	backend, ok := portableBackends[name]
	return name, backend, ok
}
func checkPortable(raw []byte, f *productionFixture, wave, backend string) error {
	var p portableProof
	if e := checkresult.DecodeP07Evidence(raw, &p); e != nil {
		return e
	}
	if backend == "" || p.Backend != backend || len(p.Checks) != len(p10Checks) || !strings.HasPrefix(p.Browser, strings.SplitN(strings.TrimPrefix(backend, "playwright-"), "-", 2)[0]+" ") {
		return os.ErrInvalid
	}
	for _, name := range p10Checks {
		if !p.Checks[name] {
			return os.ErrInvalid
		}
	}
	if p.Schema != 1 || !p.Passed || p.Nonce != f.nonce || p.Source != f.sourceHash || p.Binary != f.binaryHash || p.PID != f.child.Process.Pid || p.Wave != wave || wave == "" || p.Browser == "" || !strings.HasPrefix(p.Node, "v") || !reflect.DeepEqual(p.Assets, f.assetHashes) || len(p.Cases) != len(browserCases) {
		return os.ErrInvalid
	}
	for _, name := range browserCases {
		if !p.Cases[name] {
			return os.ErrInvalid
		}
	}
	return nil
}
func TestP08PortableAdminBrowser(t *testing.T) {
	if os.Getenv("SYT_P08_BROWSER_ACCEPTANCE") != "1" {
		t.Run("dispatch-contract", testPortableContract)
		return
	}
	output, wave := os.Getenv("SA_VERIFY_OUTPUT_DIR"), os.Getenv("SA_VERIFY_WAVE_ID")
	if !filepath.IsAbs(output) || wave == "" {
		t.Fatal("selected browser requires explicit absolute output and wave")
	}
	browserName, backend, ok := selectedPortableBrowser()
	if !ok {
		t.Fatal("SYT_TEST_BROWSER must be chromium or firefox")
	}
	owned, e := os.MkdirTemp(output, "p08-browser-")
	if e != nil {
		t.Fatal(e)
	}
	if e = controller.CheckDirectory(owned); e != nil {
		t.Fatal(e)
	}
	identity := filepath.Join(owned, "identity")
	if controller.PrivateDirectory(identity) != nil {
		t.Fatal("private identity")
	}
	now := time.Now()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic P08 loopback only"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	// The SPKI pin names this run's synthetic leaf public key only.
	spki, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	pin := sha256.Sum256(spki)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	origin, _ := json.Marshal(map[string]any{"origin": "https://" + reserveAddress(t), "synthetic_only": true})
	for name, data := range map[string][]byte{"tls.pem": certPEM, "tls.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), "origin.json": origin, "ca.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})} {
		if controller.WritePrivate(filepath.Join(identity, name), data) != nil {
			t.Fatal("private synthetic TLS input")
		}
	}
	// Secrets and trust databases are ephemeral, result and safe diagnostics remain.
	t.Cleanup(func() { os.RemoveAll(identity) })
	f := newProductionFixtureIdentity(t, identity)
	context, _ := json.Marshal(map[string]string{"output": owned, "wave_id": wave, "control_socket": f.controlPath, "certificate": filepath.Join(identity, "ca.pem"), "browser": browserName, "spki_pin": base64.StdEncoding.EncodeToString(pin[:])})
	cmd := exec.CommandContext(f.ctx, "node", filepath.Join(f.root, "tests/e2e/admin/portable-driver.mjs"))
	cmd.Dir = f.root
	cmd.Env = append(os.Environ(), "SYT_P08_BROWSER_CONTEXT="+string(context))
	cmd.WaitDelay = 3 * time.Second
	stdout, stderr := &boundedBuffer{}, &boundedBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	raw, e := os.ReadFile(filepath.Join(owned, "portable-result.json"))
	if err != nil || e != nil || stdout.overflow || stderr.overflow {
		t.Fatalf("portable browser failed; safe diagnostics: %s", owned)
	}
	if e = checkPortable(raw, f, wave, backend); e != nil {
		t.Fatal("fresh portable proof rejected", e)
	}
	if !bytes.Contains(stdout.data, append([]byte("P08_PORTABLE_RESULT "), bytes.TrimSpace(raw)...)) {
		t.Fatal("proof not emitted by current child")
	}
	after, e := sourceDigest(f.root)
	if e != nil || after != f.sourceHash {
		t.Fatal("source changed")
	}
	binary, e := os.ReadFile(f.binary)
	if e != nil || digestBytes(binary) != f.binaryHash {
		t.Fatal("binary changed")
	}
	var observed portableProof
	if e = json.Unmarshal(raw, &observed); e != nil {
		t.Fatal("observations unavailable")
	}
	for _, name := range browserCases {
		t.Run(name, func(t *testing.T) {
			if !observed.Cases[name] {
				t.Fatal("real browser case not observed")
			}
		})
	} // Only after direct complete proof validation.
	t.Logf("backend %s (%s); P10 checks %s; screenshots and layout review: %s", observed.Backend, observed.Browser, strings.Join(p10Checks, ","), filepath.Join(owned, "screenshots"))
}
func testPortableContract(t *testing.T) {
	f := &productionFixture{nonce: "nonce", sourceHash: strings.Repeat("a", 64), binaryHash: strings.Repeat("b", 64), child: &exec.Cmd{Process: &os.Process{Pid: 42}}, assetHashes: map[string]string{"/": "hash"}}
	chromiumBackend := portableBackends["chromium"]
	p := portableProof{1, chromiumBackend, true, f.nonce, f.sourceHash, f.binaryHash, 42, "wave", f.assetHashes, map[string]bool{}, map[string]bool{}, "chromium 156.0.8078.4", "v26.5.0"}
	for _, n := range browserCases {
		p.Cases[n] = true
	}
	for _, n := range p10Checks {
		p.Checks[n] = true
	}
	raw, _ := json.Marshal(p)
	if checkPortable(raw, f, "wave", chromiumBackend) != nil {
		t.Fatal("valid proof")
	}
	firefoxProof := p
	firefoxProof.Backend, firefoxProof.Browser = portableBackends["firefox"], "firefox 157.0"
	if raw, _ := json.Marshal(firefoxProof); checkPortable(raw, f, "wave", portableBackends["firefox"]) != nil {
		t.Fatal("valid firefox proof")
	}
	for _, kind := range []string{"missing", "stale", "asset", "pid", "backend", "other-backend", "browser-label", "check-missing", "check-false", "duplicate", "unknown", "trailing"} {
		t.Run(kind, func(t *testing.T) {
			q := p
			q.Cases = map[string]bool{}
			for k, v := range p.Cases {
				q.Cases[k] = v
			}
			q.Assets = map[string]string{}
			for k, v := range p.Assets {
				q.Assets[k] = v
			}
			q.Checks = map[string]bool{}
			for k, v := range p.Checks {
				q.Checks[k] = v
			}
			switch kind {
			case "missing":
				delete(q.Cases, "tls")
			case "stale":
				q.Source = "old"
			case "asset":
				q.Assets["/"] = "old"
			case "pid":
				q.PID++
			case "backend":
				q.Backend = "live"
			case "other-backend":
				q.Backend = portableBackends["firefox"]
			case "browser-label":
				q.Browser = "firefox 157.0"
			case "check-missing":
				delete(q.Checks, "csp")
			case "check-false":
				q.Checks["csp"] = false
			}
			bad, _ := json.Marshal(q)
			switch kind {
			case "duplicate":
				bad = append(bad[:len(bad)-1], []byte(`,"passed":true}`)...)
			case "unknown":
				bad = append(bad[:len(bad)-1], []byte(`,"space_id":14}`)...)
			case "trailing":
				bad = append(bad, []byte(`{}`)...)
			}
			if checkPortable(bad, f, "wave", chromiumBackend) == nil {
				t.Fatal("invalid proof accepted")
			}
		})
	}
}
