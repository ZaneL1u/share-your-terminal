package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

func TestP07HealthCommand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	binary := filepath.Join(dir, "syt-server")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	buildCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if out, e := exec.CommandContext(buildCtx, "go", "build", "-o", binary, ".").CombinedOutput(); e != nil {
		t.Fatalf("build %v %s", e, out)
	}
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	base := config.Defaults()
	base.Server.RoutingTicketSigningKey = base64.StdEncoding.EncodeToString(signing)
	base.Server.GatewayHostPrivateKey = base64.StdEncoding.EncodeToString(gateway)
	sequence := 0
	execute := func(t *testing.T, d config.Document, ca string, want int) {
		t.Helper()
		raw, e := config.Encode(d)
		if e != nil {
			t.Fatal(e)
		}
		sequence++
		path := filepath.Join(dir, fmt.Sprint(sequence)+"-config-"+strings.ReplaceAll(t.Name(), "/", "-")+".toml")
		if e = controller.WritePrivate(path, raw); e != nil {
			t.Fatal(e)
		}
		args := []string{"health", "--config", path}
		if ca != "" {
			args = append(args, "--tls-ca-file", ca)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, binary, args...)
		command.Env = []string{}
		for _, v := range os.Environ() {
			if !strings.HasPrefix(v, "SYT_") {
				command.Env = append(command.Env, v)
			}
		}
		var stdout, stderr bytes.Buffer
		command.Stdout = &stdout
		command.Stderr = &stderr
		started := time.Now()
		e = command.Run()
		exit := 0
		if e != nil {
			if ee, ok := e.(*exec.ExitError); ok {
				exit = ee.ExitCode()
			} else {
				t.Fatal("probe failed to exit", e)
			}
		}
		if exit != want || stdout.Len() != 0 || (want == 0 && stderr.Len() != 0) || (want == 1 && stderr.String() != "share-your-terminal-server: INTERNAL: operation failed\n") || time.Since(started) >= 5*time.Second {
			t.Fatalf("exact health result exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
		}
	}
	cases := []struct {
		name   string
		status int
		body   string
		delay  bool
	}{{"healthy", 200, "ok\n", false}, {"degraded", 503, "", false}, {"malformed", 200, "ok", false}, {"oversized", 200, "ok\nprivate metadata", false}, {"redirect", 302, "", false}, {"timeout", 200, "ok\n", true}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/health" || r.TLS != nil || r.Header.Get("X-Forwarded-Proto") != "" {
					t.Error("local health identity spoof")
				}
				if tc.delay {
					<-r.Context().Done()
					return
				}
				w.Header().Set("Content-Type", "text/plain")
				if tc.status == 302 {
					w.Header().Set("Location", "/private")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			d := base
			d.Server.HTTPListen = server.Listener.Addr().String()
			want := 1
			if tc.name == "healthy" {
				want = 0
			}
			execute(t, d, "", want)
		})
	}
	t.Run("refused", func(t *testing.T) {
		listener, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		address := listener.Addr().String()
		listener.Close()
		d := base
		d.Server.HTTPListen = address
		execute(t, d, "", 1)
	})
	t.Run("direct-ca", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil {
				t.Error("TLS absent")
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("ok\n"))
		}))
		defer server.Close()
		d := base
		d.TLS.Mode = "direct"
		d.TLS.CertificateFile = "synthetic-cert"
		d.TLS.PrivateKeyFile = "synthetic-key"
		d.Server.PublicURL = server.URL
		ca := filepath.Join(dir, "trusted-ca")
		if e := controller.WritePrivate(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})); e != nil {
			t.Fatal(e)
		}
		execute(t, d, ca, 0)
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		cert := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, e := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
		if e != nil {
			t.Fatal(e)
		}
		wrong := filepath.Join(dir, "wrong-ca")
		if e = controller.WritePrivate(wrong, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); e != nil {
			t.Fatal(e)
		}
		execute(t, d, wrong, 1)
	})
}
