// Package helperfixture starts a local platform (the production relay service with
// its HTTPS origin and SSH gateway on loopback) and targets (the compiled
// `syt host --yes --show-tui=false` or the same in-process execution target),
// and hands tests everything a helper needs: the target's printed
// `ssh -J` line, the platform's /ssh/known_hosts lines and registered helper
// keys. All material is synthetic, test-local and removed with the test.
package helperfixture

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"golang.org/x/crypto/ssh"
)

// Options adjust the platform before it starts.
type Options struct {
	// AdminPassword, when set, provisions the single administrator account
	// with this password (hashed exactly as the platform stores it).
	AdminPassword string
	// Configure edits the document after the fixture defaults are applied.
	Configure func(*config.Document)
}

// Platform is one running local platform.
type Platform struct {
	// Dir is the protected directory holding TLS material and test keys.
	Dir string
	// URL is the HTTPS origin passed to `syt host --relay`.
	URL string
	// CAFile is the self-signed TLS certificate for `--tls-ca-file`.
	CAFile string
	// Client trusts CAFile only.
	Client *http.Client
	// Service is the production relay service.
	Service *relay.Service
	// SSHAddress is the gateway listener (host:port).
	SSHAddress string
	// KnownHostsText is the exact /ssh/known_hosts response body.
	KnownHostsText []byte
	// Known is KnownHostsText parsed independently of product code.
	Known helperclient.KnownHosts

	mu       sync.Mutex
	document config.Document
	http     *http.Server
	cancel   context.CancelFunc
	sshDone  chan error
	httpDone chan error
	closed   bool
}

// Start runs a platform on loopback. It is closed by t.Cleanup.
func Start(t testing.TB, o Options) *Platform {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "protected")
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	httpListener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	sshListener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		_ = httpListener.Close()
		t.Fatal(e)
	}
	p := &Platform{Dir: dir, SSHAddress: sshListener.Addr().String(), sshDone: make(chan error, 1), httpDone: make(chan error, 1)}
	p.URL = "https://" + httpListener.Addr().String()
	p.CAFile = filepath.Join(dir, "tls-cert.pem")
	d := config.Defaults()
	d.TLS.Mode = "direct"
	d.TLS.CertificateFile = p.CAFile
	d.TLS.PrivateKeyFile = filepath.Join(dir, "tls-key.pem")
	d.Server.PublicURL = p.URL
	d.Server.HTTPListen = httpListener.Addr().String()
	d.Server.SSHListen = p.SSHAddress
	host, port, _ := net.SplitHostPort(p.SSHAddress)
	d.Server.SSHAdvertiseHost = host
	d.Server.SSHAdvertisePort = uint16(portNumber(t, port))
	d.Server.RoutingTicketSigningKey = newPrivate(t)
	d.Server.GatewayHostPrivateKey = newPrivate(t)
	d.Infrastructure.HostCAPrivateKey = newPrivate(t)
	// Every connection in these tests comes from 127.0.0.1; the per-source
	// rates are raised so that only the behavior under test refuses.
	d.Limits.MaxRegistrationAttemptsPerMinutePerSource = 1000
	d.Limits.MaxLoginAttemptsPerMinutePerSource = 1000
	d.Revision = 1
	if o.AdminPassword != "" {
		hash, e := admin.NewHasher().Hash(context.Background(), o.AdminPassword)
		if e != nil {
			t.Fatal(e)
		}
		d.Admin.PasswordHash, d.Admin.BootstrapPending = hash, false
	}
	if o.Configure != nil {
		o.Configure(&d)
	}
	writeTLS(t, d)
	if e = d.Validate(); e != nil {
		t.Fatal("fixture configuration invalid: ", e)
	}
	infrastructure, cert, e := relay.LoadInfrastructure(d)
	if e != nil {
		t.Fatal(e)
	}
	s, e := relay.NewConfiguredService(d, infrastructure)
	if e != nil {
		t.Fatal(e)
	}
	s.ApplyConfig(d)
	p.Service, p.document = s, d
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.http = s.HTTPServer(cert)
	go func() { p.sshDone <- s.ServeSSH(ctx, sshListener) }()
	go func() { p.httpDone <- p.http.ServeTLS(httpListener, "", "") }()
	t.Cleanup(func() {
		if e := p.Close(); e != nil {
			t.Error(e)
		}
	})
	if p.Client, e = controller.TrustedTLSClient(p.CAFile); e != nil {
		t.Fatal(e)
	}
	p.Client.Timeout = 5 * time.Second
	p.KnownHostsText = p.fetchKnownHosts(t)
	if p.Known, e = helperclient.ParseKnownHosts(p.KnownHostsText); e != nil {
		t.Fatalf("published known_hosts %q: %v", p.KnownHostsText, e)
	}
	if !p.Known.Covers(p.SSHAddress) {
		t.Fatalf("published known_hosts does not name the gateway %s", p.SSHAddress)
	}
	return p
}

func (p *Platform) fetchKnownHosts(t testing.TB) []byte {
	t.Helper()
	resp, e := p.Client.Get(p.URL + relay.KnownHostsPath)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if e != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("known_hosts: %d %v", resp.StatusCode, e)
	}
	return b
}

// Close stops the gateway and HTTPS listeners and joins them.
func (p *Platform) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()
	p.cancel()
	p.Service.Close()
	sshErr := <-p.sshDone
	_ = p.http.Close()
	httpErr := <-p.httpDone
	if errors.Is(httpErr, http.ErrServerClosed) {
		httpErr = nil
	}
	return errors.Join(sshErr, httpErr)
}

// Document returns a copy of the platform's current configuration.
func (p *Platform) Document() config.Document {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.document
	d.Helpers = append([]config.Helper(nil), d.Helpers...)
	return d
}

// Update commits one configuration change the way the admin API does: a new
// revision is validated and applied to the running service before Update
// returns, so a disabled or deleted helper key is already revoked.
func (p *Platform) Update(t testing.TB, edit func(*config.Document)) {
	t.Helper()
	p.mu.Lock()
	d := p.document
	d.Helpers = append([]config.Helper(nil), d.Helpers...)
	edit(&d)
	d.Revision = p.document.Revision + 1
	if e := d.Validate(); e != nil {
		p.mu.Unlock()
		t.Fatal("configuration update invalid: ", e)
	}
	p.document = d
	p.mu.Unlock()
	p.Service.ApplyConfig(d)
}

// HelperConnections counts live authenticated gateway connections.
func (p *Platform) HelperConnections() int { return p.Service.Authority().HelperConnections() }

// Helper is one helper's long-term SSH key pair. The private key never
// leaves the test; the platform only ever receives AuthorizedKey.
type Helper struct {
	Name          string
	Signer        ssh.Signer
	PrivateKeyPEM []byte
	// AuthorizedKey is canonical "type base64" text without a comment.
	AuthorizedKey string
}

// NewHelper generates an unregistered Ed25519 helper key.
func NewHelper(t testing.TB, name string) *Helper {
	t.Helper()
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(key)
	if e != nil {
		t.Fatal(e)
	}
	block, e := ssh.MarshalPrivateKey(key, "")
	if e != nil {
		t.Fatal(e)
	}
	return &Helper{Name: name, Signer: signer, PrivateKeyPEM: pem.EncodeToMemory(block), AuthorizedKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}
}

// Register generates a helper key and registers it, enabled.
func (p *Platform) Register(t testing.TB, name string) *Helper {
	t.Helper()
	h := NewHelper(t, name)
	p.Update(t, func(d *config.Document) {
		d.Helpers = append(d.Helpers, config.Helper{Name: name, PublicKey: h.AuthorizedKey, Enabled: true, AddedAt: time.Now().UTC().Truncate(time.Second)})
	})
	return h
}

// SetEnabled enables or disables a registered helper key.
func (p *Platform) SetEnabled(t testing.TB, h *Helper, enabled bool) {
	t.Helper()
	found := false
	p.Update(t, func(d *config.Document) {
		for i := range d.Helpers {
			if d.Helpers[i].PublicKey == h.AuthorizedKey {
				d.Helpers[i].Enabled, found = enabled, true
			}
		}
	})
	if !found {
		t.Fatal("helper not registered")
	}
}

// Delete removes a registered helper key.
func (p *Platform) Delete(t testing.TB, h *Helper) {
	t.Helper()
	p.Update(t, func(d *config.Document) {
		kept := d.Helpers[:0]
		for _, x := range d.Helpers {
			if x.PublicKey != h.AuthorizedKey {
				kept = append(kept, x)
			}
		}
		d.Helpers = kept
	})
}

// Config is the helper client configuration for h connecting to target.
func (p *Platform) Config(h *Helper, target *Target) helperclient.Config {
	return helperclient.Config{Endpoint: target.Endpoint, Known: p.Known, Signer: h.Signer}
}

// Dial connects h to target exactly as `ssh -J` would.
func (p *Platform) Dial(t testing.TB, h *Helper, target *Target) *helperclient.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, e := helperclient.Dial(ctx, p.Config(h, target))
	if e != nil {
		t.Fatal("helper connection refused: ", e)
	}
	t.Cleanup(c.Close)
	return c
}

func newPrivate(t testing.TB) string {
	t.Helper()
	_, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return base64.StdEncoding.EncodeToString(k)
}

// writeTLS writes a synthetic self-signed loopback certificate.
func writeTLS(t testing.TB, d config.Document) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-local-test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	if e = controller.WritePrivate(d.TLS.CertificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); e != nil {
		t.Fatal(e)
	}
	if e = controller.WritePrivate(d.TLS.PrivateKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})); e != nil {
		t.Fatal(e)
	}
}

func portNumber(t testing.TB, s string) uint64 {
	t.Helper()
	n, e := strconv.ParseUint(s, 10, 16)
	if e != nil {
		t.Fatal(e)
	}
	return n
}
