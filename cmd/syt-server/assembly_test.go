package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/coder/websocket"
)

func TestP07CompiledTransportAssembly(t *testing.T) {
	base, e := os.MkdirTemp("", "syt-asm-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	dir := filepath.Join(base, "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	binary := filepath.Join(dir, "server")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	buildCtx, cancelBuild := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancelBuild()
	if out, e := exec.CommandContext(buildCtx, "go", "build", "-o", binary, ".").CombinedOutput(); e != nil {
		t.Fatalf("build %v %s", e, out)
	}
	password := "synthetic-assembly-password-012345"
	hash, e := admin.NewHasher().Hash(context.Background(), password)
	if e != nil {
		t.Fatal(e)
	}
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	hostCA, e := config.NewHostCAPrivateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	address := func() string {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		a := l.Addr().String()
		l.Close()
		return a
	}
	for _, mode := range []string{"empty-proxy", "untrusted-proxy", "trusted-proxy", "direct"} {
		t.Run(mode, func(t *testing.T) {
			d := config.Defaults()
			d.Admin = config.Admin{Username: "admin", PasswordHash: hash, AuthEpoch: 1}
			d.Server.RoutingTicketSigningKey = base64.StdEncoding.EncodeToString(signing)
			d.Server.GatewayHostPrivateKey = base64.StdEncoding.EncodeToString(gateway)
			// trusted-proxy starts from a pre-P09 file: no host CA and the
			// retired launch.registration marker. serve must provision the
			// CA through the atomic writer and still load the old marker.
			legacy := mode == "trusted-proxy"
			if !legacy {
				d.Infrastructure.HostCAPrivateKey = hostCA
			}
			d.Server.HTTPListen = address()
			d.Server.SSHListen = address()
			d.Server.PublicURL = "https://" + d.Server.HTTPListen
			d.TLS.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
			if mode == "empty-proxy" {
				d.TLS.TrustedProxyCIDRs = nil
			}
			if mode == "untrusted-proxy" {
				d.TLS.TrustedProxyCIDRs = []string{"192.0.2.1/32"}
			}
			client := &http.Client{Timeout: time.Second}
			defer client.CloseIdleConnections()
			scheme := "http"
			if mode == "direct" {
				scheme = "https"
				d.TLS.Mode = "direct"
				d.TLS.CertificateFile = filepath.Join(dir, "tls-cert")
				d.TLS.PrivateKeyFile = filepath.Join(dir, "tls-key")
				pub, key, _ := ed25519.GenerateKey(rand.Reader)
				certificate := &x509.Certificate{SerialNumber: big.NewInt(11), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
				der, e := x509.CreateCertificate(rand.Reader, certificate, certificate, pub, key)
				if e != nil {
					t.Fatal(e)
				}
				private, e := x509.MarshalPKCS8PrivateKey(key)
				if e != nil {
					t.Fatal(e)
				}
				certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
				if e = controller.WritePrivate(d.TLS.CertificateFile, certPEM); e != nil {
					t.Fatal(e)
				}
				if e = controller.WritePrivate(d.TLS.PrivateKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})); e != nil {
					t.Fatal(e)
				}
				roots := x509.NewCertPool()
				roots.AppendCertsFromPEM(certPEM)
				client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
			}
			raw, e := config.Encode(d)
			if e != nil {
				t.Fatal(e)
			}
			if legacy {
				if !bytes.Contains(raw, []byte("[launch]\n")) {
					t.Fatal("launch table missing")
				}
				raw = bytes.Replace(raw, []byte("[launch]\n"), []byte("[launch]\nregistration = 'invite'\n"), 1)
			}
			path := filepath.Join(dir, mode+".toml")
			if e = controller.WritePrivate(path, raw); e != nil {
				t.Fatal(e)
			}
			issuer := filepath.Join(dir, "i-"+mode)
			if runtime.GOOS == "windows" {
				issuer = `\\.\pipe\syt-asm-` + filepath.Base(base) + "-" + mode
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			command := exec.CommandContext(ctx, binary, "serve", "--config", path, "--issuer", issuer)
			command.Env = configurationEnvironment()
			command.WaitDelay = 3 * time.Second
			var stdout, stderr bytes.Buffer
			command.Stdout = &stdout
			command.Stderr = &stderr
			if mode == "empty-proxy" {
				e = command.Run()
				var exit *exec.ExitError
				if !errors.As(e, &exit) || exit.ExitCode() != 2 || stdout.Len() != 0 || stderr.String() != "share-your-terminal-server: INVALID_CONFIG: invalid configuration\n" {
					t.Fatal("empty proxy did not fail closed")
				}
				unchanged, _ := os.ReadFile(path)
				if !bytes.Equal(unchanged, raw) {
					t.Fatal("invalid proxy changed account")
				}
				return
			}
			if e = command.Start(); e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- command.Wait() }()
			t.Cleanup(func() {
				cancel()
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Error("owned compiled server did not join")
				}
				if stdout.Len() != 0 || stderr.Len() != 0 {
					t.Error("compiled server emitted output")
				}
			})
			endpoint := scheme + "://" + d.Server.HTTPListen
			readyCtx, readyCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer readyCancel()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				response, err := client.Get(endpoint + "/health")
				if err == nil {
					body, _ := io.ReadAll(response.Body)
					response.Body.Close()
					if response.StatusCode == 200 && string(body) == "ok\n" {
						break
					}
				}
				select {
				case <-readyCtx.Done():
					t.Fatal("compiled assembly readiness failed")
				case result := <-done:
					done <- result
					t.Fatal("compiled server exited early")
				case <-ticker.C:
				}
			}
			// The assembled server publishes the helper known_hosts from the
			// persisted host CA and gateway key, identical to the local command.
			if legacy {
				current, e := os.ReadFile(path)
				if e != nil {
					t.Fatal(e)
				}
				provisioned, e := config.Load(current, config.Overrides{})
				if e != nil {
					t.Fatal(e)
				}
				p := provisioned.DiskValues()
				if p.Infrastructure.HostCAPrivateKey == "" || p.Infrastructure.HostCAPrivateKey == hostCA || p.Infrastructure.HostCAPrivateKey == d.Server.GatewayHostPrivateKey || p.Launch.Registration != "" || bytes.Contains(current, []byte("registration = 'invite'")) {
					t.Fatal("serve did not provision the host CA for a pre-P09 configuration")
				}
				d.Infrastructure.HostCAPrivateKey = p.Infrastructure.HostCAPrivateKey
				raw = current
			}
			knownHosts, e := relay.KnownHosts(d)
			if e != nil {
				t.Fatal(e)
			}
			response, e := client.Get(endpoint + relay.KnownHostsPath)
			if e != nil {
				t.Fatal(e)
			}
			body, _ := io.ReadAll(response.Body)
			response.Body.Close()
			if response.StatusCode != 200 || !bytes.Equal(body, knownHosts) {
				t.Fatalf("compiled known_hosts %d %q", response.StatusCode, body)
			}
			request, _ := http.NewRequest("POST", endpoint+"/api/login", strings.NewReader(`{"password":"`+password+`"}`))
			request.Header.Set("Origin", d.Server.PublicURL)
			request.Header.Set("Content-Type", "application/json")
			if mode != "direct" {
				request.Header.Set("X-Forwarded-Proto", "https")
				request.Header.Set("X-Forwarded-Host", d.Server.HTTPListen)
				request.Header.Set("X-Forwarded-For", "192.0.2.20")
			}
			response, e = client.Do(request)
			if e != nil {
				t.Fatal(e)
			}
			response.Body.Close()
			want := 200
			if mode == "untrusted-proxy" {
				want = 403
			}
			if response.StatusCode != want {
				t.Fatal("compiled management assembly", response.StatusCode)
			}
			headers := http.Header{}
			if mode != "direct" {
				headers.Set("X-Forwarded-Proto", "https")
				headers.Set("X-Forwarded-Host", d.Server.HTTPListen)
				headers.Set("X-Forwarded-For", "192.0.2.20")
			}
			dialCtx, dialCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer dialCancel()
			c, response, e := websocket.Dial(dialCtx, "ws"+endpoint[4:]+"/v1/target", &websocket.DialOptions{HTTPClient: client, HTTPHeader: headers, Subprotocols: []string{protocol.Subprotocol}})
			if mode == "untrusted-proxy" {
				if e == nil {
					c.CloseNow()
					t.Fatal("untrusted WSS accepted")
				}
				if response == nil || response.StatusCode != 403 {
					t.Fatal("untrusted WSS rejection")
				}
				response.Body.Close()
				return
			}
			if e != nil {
				t.Fatal("compiled WSS", e)
			}
			c.CloseNow()
			unchanged, _ := os.ReadFile(path)
			if !bytes.Equal(unchanged, raw) {
				t.Fatal("serving changed claimed account")
			}
		})
	}
}
