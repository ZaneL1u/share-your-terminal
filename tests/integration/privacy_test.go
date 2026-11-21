package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/consent"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/platform"
	"github.com/ZaneL1u/share-your-terminal/internal/process"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	"golang.org/x/crypto/ssh"
)

// p07Gateway is the stack's native helper gateway: one registered helper key,
// the published known_hosts lines and the loopback listener they name.
type p07Gateway struct {
	helper    *helperfixture.Helper
	address   string
	known     helperclient.KnownHosts
	hostCA    string
	serveDone chan error
}

// serve runs service's SSH gateway on the advertised address.
func (g *p07Gateway) serve(t *testing.T, service *relay.Service) {
	t.Helper()
	l, e := net.Listen("tcp", g.address)
	if e != nil {
		t.Fatal(e)
	}
	g.serveDone = make(chan error, 1)
	go func() { g.serveDone <- service.ServeSSH(context.Background(), l) }()
}

// route is a helper route to session ID sessionID through this gateway.
func (g *p07Gateway) route(proxy *httptest.Server, sessionID string) helperRoute {
	return helperRoute{SessionID: sessionID, f: &fixture{server: proxy, native: p07Address(g.address), known: g.known, helper: g.helper}}
}

// p07Address is a closed listener whose Addr is the gateway address, so a
// helperRoute can name it without owning a socket.
type p07Address string

func (a p07Address) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (a p07Address) Close() error              { return nil }
func (a p07Address) Addr() net.Addr {
	host, port, _ := net.SplitHostPort(string(a))
	n, _ := strconv.Atoi(port)
	return &net.TCPAddr{IP: net.ParseIP(host), Port: n}
}

func p07PrivacySetup(t *testing.T) (p07Stack, *p07Gateway) {
	trusted := []string{}
	t.Helper()
	backend := httptest.NewUnstartedServer(nil)
	proxy := httptest.NewUnstartedServer(nil)
	d := config.Defaults()
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	d.Server.RoutingTicketSigningKey = base64.StdEncoding.EncodeToString(signing)
	d.Server.GatewayHostPrivateKey = base64.StdEncoding.EncodeToString(gateway)
	var e error
	if d.Infrastructure.HostCAPrivateKey, e = config.NewHostCAPrivateKey(rand.Reader); e != nil {
		t.Fatal(e)
	}
	g := &p07Gateway{helper: helperfixture.NewHelper(t, "privacy-helper"), address: freeAddress(t), hostCA: d.Infrastructure.HostCAPrivateKey}
	d.Helpers = []config.Helper{{Name: g.helper.Name, PublicKey: g.helper.AuthorizedKey, Enabled: true, AddedAt: time.Now().UTC().Truncate(time.Second)}}
	d.Server.SSHListen = g.address
	advertise(t, &d, g.address)
	d.TLS.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
	if len(trusted) > 0 {
		d.TLS.TrustedProxyCIDRs = trusted
	}
	d.Server.PublicURL = "https://" + proxy.Listener.Addr().String()
	d.Server.HTTPListen = backend.Listener.Addr().String()
	d.Admin.BootstrapPending = false
	d.Admin.AuthEpoch = 1
	password := "synthetic-password-012345"
	d.Admin.PasswordHash, e = admin.NewHasher().Hash(context.Background(), password)
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(t.TempDir(), "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "server.toml")
	writer, e := config.Initialize(context.Background(), path, d, config.Overrides{})
	if e != nil {
		t.Fatal(e)
	}
	account, e := admin.Open(context.Background(), writer)
	if e != nil {
		t.Fatal(e)
	}
	management, e := admin.NewHTTP(account, admin.HTTPOptions{})
	if e != nil {
		t.Fatal(e)
	}
	hostCA, e := d.Infrastructure.HostCA()
	if e != nil {
		t.Fatal(e)
	}
	infrastructure := relay.Infrastructure{Signing: signing, Gateway: gateway, HostCA: hostCA}
	service, e := relay.NewConfiguredService(writer.Snapshot().Values(), infrastructure)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := infrastructure.KnownHosts(d.Server.SSHAdvertiseHost, d.Server.SSHAdvertisePort)
	if e != nil {
		t.Fatal(e)
	}
	if g.known, e = helperclient.ParseKnownHosts(raw); e != nil {
		t.Fatal(e)
	}
	g.serve(t, service)
	ready := &atomic.Bool{}
	ready.Store(true)
	service.MountManagement(management, func() bool { return ready.Load() && !writer.Degraded() })
	service.SetAdmissionRates(func() (uint64, uint64) {
		v := writer.Snapshot().Values()
		return v.Limits.MaxRegistrationAttemptsPerMinutePerSource, v.Limits.MaxLoginAttemptsPerMinutePerSource
	})
	backend.Config = service.HTTPServer(tls.Certificate{})
	backend.Start()
	u, _ := url.Parse(backend.URL)
	reverse := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(u)
		p.Out.Host = proxy.Listener.Addr().String()
		for k := range p.Out.Header {
			low := strings.ToLower(k)
			if low == "forwarded" || low == "x-real-ip" || strings.HasPrefix(low, "x-forwarded-") {
				p.Out.Header.Del(k)
			}
		}
		source, _, err := net.SplitHostPort(p.In.RemoteAddr)
		if err != nil {
			return
		}
		p.Out.Header.Set("X-Forwarded-Proto", "https")
		p.Out.Header.Set("X-Forwarded-Host", p.Out.Host)
		p.Out.Header.Set("X-Forwarded-For", source)
	}, ErrorLog: backend.Config.ErrorLog}
	proxy.Config.Handler = reverse
	proxy.Config.ErrorLog = backend.Config.ErrorLog
	proxy.StartTLS()
	proxy.Client().Timeout = 4 * time.Second
	t.Cleanup(func() { management.Close(); service.Close(); backend.Close(); proxy.Close(); account.Close() })
	return p07Stack{ready, writer, account, management, service, backend, proxy, path, password}, g
}

// TestP07SessionIndependence keeps the target's local grant and inner identity
// alive across unrelated management mutations. All content is synthetic.
func TestP07SessionIndependence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	f, gw := p07PrivacySetup(t)
	cookie, csrf := p07Login(t, f)
	id, admission := target(t)
	settings := f.writer.Snapshot().Values()
	settings.Server.PublicURL = f.proxy.URL
	operationDir := t.TempDir()
	options := process.Options{Cwd: operationDir}
	if runtime.GOOS != "windows" {
		options.Shell = "/bin/sh"
	}
	invite, err := f.relay.Authority().Issue()
	if err != nil {
		t.Fatal(err)
	}
	registration, err := id.DialExecutionConfigured(ctx, settings, invite, f.proxy.Client(), options)
	if err != nil {
		t.Fatal("authorized target", err)
	}
	defer func() { registration.Close() }()
	route := gw.route(f.proxy, sessionIDOf(t, id))
	tuple, _ := id.Tuple()
	routeHex := hex.EncodeToString(tuple.RouteID[:])
	hostSigner, _ := id.HostSigner()
	certificate := base64.StdEncoding.EncodeToString(hostSigner.PublicKey().Marshal())
	dial := func(cfg helperclient.Config) (*helperclient.Client, error) {
		return helperclient.Dial(ctx, cfg)
	}
	connection, err := dial(route.config())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	exact := func(t *testing.T, c *helperclient.Client) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		result := p03Exec(ctx, c.Inner(), exactCommand(37), strings.NewReader(""), &stdout, &stderr)
		if !result.HasExit || result.Exit != 37 || result.Missing || !bytes.Equal(stdout.Bytes(), []byte{0, 255, 'o'}) || !bytes.Equal(stderr.Bytes(), []byte{0, 254, 'e'}) {
			t.Fatal("exact binary streams or exit lost")
		}
	}
	exact(t, connection)
	var display string
	t.Run("management-data-is-not-session-authority", func(t *testing.T) {
		status, raw, _ := p07Request(t, f, "/api/session-status", "GET", "", cookie, "")
		var rows []platform.AdminSessionDTO
		if status != 200 || json.Unmarshal(raw, &rows) != nil || len(rows) != 1 {
			t.Fatal("live operational DTO")
		}
		display = rows[0].DisplayID
		if display == "" || display == routeHex || display == route.SessionID {
			t.Fatal("display identity overlaps route")
		}
		configStatus, configRaw, _ := p07Request(t, f, "/api/config", "GET", "", cookie, "")
		if configStatus != 200 {
			t.Fatal("config DTO")
		}
		// Neither the routable session ID, the route, the host certificate, the
		// helper's private key nor any infrastructure secret reaches management.
		for _, secret := range []string{routeHex, route.SessionID, certificate, f.password, string(gw.helper.PrivateKeyPEM), gw.hostCA, f.writer.Snapshot().DiskValues().Server.GatewayHostPrivateKey} {
			if secret != "" && (bytes.Contains(raw, []byte(secret)) || bytes.Contains(configRaw, []byte(secret))) {
				t.Fatal("management response disclosed session authority")
			}
		}
		gs := gw.helper.Signer
		gateway, e := gatewayClient(t, route.f, route, gs)
		if e != nil {
			t.Fatal(e)
		}
		defer gateway.Close()
		for _, address := range []string{"localhost:22", "127.0.0.1:22", "192.0.2.1:443", net.JoinHostPort(display, "22"), net.JoinHostPort(route.SessionID, "23")} {
			if c, e := gateway.Dial("tcp", address); e == nil {
				c.Close()
				t.Fatal("management/arbitrary destination routed")
			}
		}
		// An account-derived key has no inner authority, even when an authorized
		// gateway transports the attempted inner authentication.
		seed := make([]byte, ed25519.SeedSize)
		copy(seed, []byte(f.writer.Snapshot().DiskValues().Admin.PasswordHash))
		accountSigner, _ := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
		for _, signer := range []ssh.Signer{p02UnregisteredSigner(t), accountSigner} {
			if inner, e := innerClient(t, gateway, route, signer); e == nil {
				inner.Close()
				t.Fatal("non-session key authenticated target")
			}
		}
		bad := route.config()
		bad.Endpoint.SessionID = display
		if c, e := dial(bad); e == nil || !helperclient.FailedAt(e, helperclient.StageTunnel) {
			if c != nil {
				c.Close()
			}
			t.Fatal("display ID authenticated route", e)
		}
		_, wrong, _ := ed25519.GenerateKey(rand.Reader)
		wrongSigner, _ := ssh.NewSignerFromKey(wrong)
		bad = route.config()
		bad.InnerSigner = wrongSigner
		if c, e := dial(bad); e == nil || !helperclient.FailedAt(e, helperclient.StageInner) {
			if c != nil {
				c.Close()
			}
			t.Fatal("wrong inner credential", e)
		}
		bad = route.config()
		bad.Known.HostCA = wrongSigner.PublicKey()
		if c, e := dial(bad); e == nil || !helperclient.FailedAt(e, helperclient.StageInner) {
			if c != nil {
				c.Close()
			}
			t.Fatal("substituted target host", e)
		}
		login := gw.helper.Signer
		inner, e := innerClient(t, gateway, route, login)
		if e != nil {
			t.Fatal(e)
		}
		defer inner.Close()
		for _, kind := range []string{"direct-tcpip", "forwarded-tcpip", "auth-agent@openssh.com", "x11", "local-rpc"} {
			if ch, _, e := inner.OpenChannel(kind, nil); e == nil {
				ch.Close()
				t.Fatal("reverse capability accepted")
			}
		}
		for _, kind := range []string{"tcpip-forward", "cancel-tcpip-forward", "streamlocal-forward@openssh.com"} {
			if ok, _, e := inner.SendRequest(kind, true, nil); e != nil || ok {
				t.Fatal("reverse request accepted", kind)
			}
		}
	})
	t.Run("password-epoch-consent-and-rate-do-not-revoke", func(t *testing.T) {
		before := f.writer.Snapshot()
		epoch := before.DiskValues().Admin.AuthEpoch
		if _, e := f.account.Reset(ctx, "synthetic-independent-new-password-2026"); e != nil {
			t.Fatal(e)
		}
		if f.writer.Snapshot().DiskValues().Admin.AuthEpoch <= epoch {
			t.Fatal("epoch did not change")
		}
		if status, _, _ := p07Request(t, f, "/api/session-status", "GET", "", cookie, ""); status != 401 {
			t.Fatal("old login retained")
		}
		f.password = "synthetic-independent-new-password-2026"
		cookie, csrf = p07Login(t, f)
		_ = csrf
		snap := f.writer.Snapshot()
		d := snap.DiskValues()
		d.Launch.Consent = "skip"
		if _, e := f.writer.Update(ctx, snap.Revision(), snap.Digest(), d); e != nil {
			t.Fatal(e)
		}
		denied, e := consent.Request(ctx, false, nil)
		if e == nil {
			denied.Revoke()
			t.Fatal("new default launch consent bypassed")
		}
		granted, e := consent.Request(ctx, true, func(context.Context) (consent.Decision, error) {
			t.Fatal("explicit yes prompted")
			return consent.No, nil
		})
		if e != nil {
			t.Fatal(e)
		}
		granted.Revoke()
		exhausted := false
		for range 8 {
			status, _, _ := p07Request(t, f, "/api/login", "POST", passwordJSON("synthetic-wrong-password"), nil, "")
			if status == 429 {
				exhausted = true
				break
			}
		}
		if !exhausted {
			t.Fatal("admin rate budget not exhausted")
		}
		if admission.Check() != nil {
			t.Fatal("management revoked local grant")
		}
		exact(t, connection)
	})
	t.Run("recovery-retains-grant-and-fresh-process-drops-management-memory", func(t *testing.T) {
		oldRows := platform.Sessions(f.relay.Authority())
		if len(oldRows) != 1 {
			t.Fatal("missing target")
		}
		// Observe a real command before dropping the encrypted transport. Its
		// incomplete result must stay unknown, and recovery must not replay it.
		observed := &barrierWriter{ready: make(chan struct{})}
		unknown := make(chan helperclient.Result, 1)
		command := "printf x >> once; printf READY; while :; do sleep 1; done"
		if runtime.GOOS == "windows" {
			command = "[IO.File]::AppendAllText('once','x');[Console]::Write('READY');while($true){Start-Sleep -Seconds 1}"
		}
		go func() {
			unknown <- p03Exec(ctx, connection.Inner(), command, strings.NewReader(""), observed, io.Discard)
		}()
		p03Await(t, observed.ready, 5*time.Second, "operation did not start")
		registration.Close()
		select {
		case result := <-unknown:
			if !result.Missing || result.HasExit || result.Signal != "" {
				t.Fatal("lost operation invented completion")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("lost operation did not join")
		}
		connection.Close()
		f.admin.Close()
		f.relay.Close()
		f.backend.Close()
		f.account.Close()
		// Infrastructure/account configuration survives; no session registry does.
		writer, e := config.Open(ctx, f.path, config.Overrides{}, config.OSStore{})
		if e != nil {
			t.Fatal(e)
		}
		account, e := admin.Open(ctx, writer)
		if e != nil {
			t.Fatal(e)
		}
		defer account.Close()
		management, e := admin.NewHTTP(account, admin.HTTPOptions{})
		if e != nil {
			t.Fatal(e)
		}
		defer management.Close()
		disk := writer.Snapshot().Values()
		signing, _ := base64.StdEncoding.DecodeString(disk.Server.RoutingTicketSigningKey)
		gateway, _ := base64.StdEncoding.DecodeString(disk.Server.GatewayHostPrivateKey)
		hostCA, e := disk.Infrastructure.HostCA()
		if e != nil {
			t.Fatal(e)
		}
		select {
		case <-gw.serveDone:
		case <-time.After(5 * time.Second):
			t.Fatal("old gateway listener not joined")
		}
		service, e := relay.NewConfiguredService(disk, relay.Infrastructure{Signing: signing, Gateway: gateway, HostCA: hostCA})
		if e != nil {
			t.Fatal(e)
		}
		defer service.Close()
		gw.serve(t, service)
		service.MountManagement(management, func() bool { return true })
		listener, e := net.Listen("tcp", strings.TrimPrefix(f.backend.URL, "http://"))
		if e != nil {
			t.Fatal(e)
		}
		backend := httptest.NewUnstartedServer(service)
		backend.Listener.Close()
		backend.Listener = listener
		backend.Config = service.HTTPServer(tls.Certificate{})
		backend.Start()
		defer backend.Close()
		f.writer, f.account, f.admin, f.relay = writer, account, management, service
		if len(platform.Sessions(service.Authority())) != 0 {
			t.Fatal("session list persisted")
		}
		if status, _, _ := p07Request(t, f, "/api/session-status", "GET", "", cookie, ""); status != 401 {
			t.Fatal("login persisted")
		}
		if account.Verify(ctx, f.password) != nil {
			t.Fatal("account not retained")
		}
		registration, e = id.DialExecutionConfigured(ctx, settings, [32]byte{}, f.proxy.Client(), options)
		if e != nil {
			t.Fatal("possession recovery", e)
		}
		recovered := platform.Sessions(service.Authority())
		if len(recovered) != 1 || recovered[0].DisplayID == display || recovered[0].RXBytes != 0 || recovered[0].TXBytes != 0 {
			t.Fatal("volatile identity/counters restored")
		}
		if admission.Check() != nil {
			t.Fatal("recovery revoked grant")
		}
		// The same printed session ID reaches the recovered target with the
		// same registered key and the same known_hosts lines.
		c, e := dial(route.config())
		if e != nil {
			t.Fatal("recovered gateway binding", e)
		}
		defer c.Close()
		exact(t, c)
		once, e := os.ReadFile(filepath.Join(operationDir, "once"))
		if e != nil || string(once) != "x" {
			t.Fatal("unknown operation replayed or lost")
		}
		data, e := os.ReadFile(f.path)
		if e != nil {
			t.Fatal(e)
		}
		for _, secret := range []string{routeHex, display, route.SessionID, certificate, string(gw.helper.PrivateKeyPEM)} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("session history persisted")
			}
		}
	})
}
