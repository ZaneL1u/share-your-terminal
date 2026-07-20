package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"strconv"

	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// coordinatedHelperRecords are the two coordinated helper command shapes:
// each machine runs its own system OpenSSH client against the same live
// compiled target through the line it printed, `ssh -J GATEWAY SESSION-ID`,
// with only private test-owned identity, config and known_hosts files.
func coordinatedHelperRecords() []commandRecord {
	return []commandRecord{
		{[]string{"ssh", "-F", "<private-helper-config>", "-J", "<loopback-gateway>", "<session-id>"}, "<frozen-source>", true},
		{[]string{"ssh.exe", "-F", "<private-helper-config>", "-J", "<loopback-gateway>", "<session-id>"}, "<protected-run-directory>", true},
	}
}

// coordinatedHelper is one synthetic registered helper key. The platform
// receives only its public key; the private key stays in private test files.
type coordinatedHelper struct {
	signer        ssh.Signer
	privatePEM    []byte
	authorizedKey string
}

func newCoordinatedHelper() (coordinatedHelper, error) {
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return coordinatedHelper{}, e
	}
	signer, e := ssh.NewSignerFromKey(key)
	if e != nil {
		return coordinatedHelper{}, e
	}
	block, e := ssh.MarshalPrivateKey(key, "")
	if e != nil {
		return coordinatedHelper{}, e
	}
	return coordinatedHelper{signer: signer, privatePEM: pem.EncodeToMemory(block), authorizedKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}, nil
}

// coordinateControllers keeps one synthetic compiled target alive while the
// two real hosts each connect as a registered helper with their own system
// OpenSSH client. Only loopback forwarding of the SSH gateway bridges the
// machines; no personal SSH key bytes are inspected.
func coordinateControllers(ctx context.Context, root, local string, p hostProfile, runID string, call func(string, map[string]string) ([]byte, error), remoteSYT string, phases ...string) (result artifact, resultErr error) {
	phase := "P02"
	if len(phases) > 0 {
		phase = phases[0]
	}
	if len(phases) > 1 || phase != "P02" && phase != "P03" && phase != "P04" && phase != "P05" && phase != "P06" {
		return artifact{}, errors.New("unsupported coordinator phase")
	}
	stage := "certificate"
	fail := func() error { return errors.New("same-session native controller acceptance failed: " + stage) }
	_, sign, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-native"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		return artifact{}, fail()
	}
	stage = "helper-key"
	helper, e := newCoordinatedHelper()
	if e != nil {
		return artifact{}, fail()
	}
	stage = "service"
	d := coordinatorDocument(phase)
	if d.Infrastructure.HostCAPrivateKey, e = config.NewHostCAPrivateKey(rand.Reader); e != nil {
		return artifact{}, fail()
	}
	hostCA, e := d.Infrastructure.HostCA()
	if e != nil {
		return artifact{}, fail()
	}
	d.Helpers = []config.Helper{{Name: "coordinated-helper", PublicKey: helper.authorizedKey, Enabled: true, AddedAt: time.Now().UTC().Truncate(time.Second)}}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return artifact{}, fail()
	}
	gatewayHost, gatewayPort, _ := net.SplitHostPort(listener.Addr().String())
	port64, _ := strconv.ParseUint(gatewayPort, 10, 16)
	d.Server.SSHAdvertiseHost, d.Server.SSHAdvertisePort = gatewayHost, uint16(port64)
	infrastructure := relay.Infrastructure{Signing: sign, Gateway: gateway, HostCA: hostCA}
	service, e := relay.NewService(d, infrastructure)
	if e != nil {
		listener.Close()
		return artifact{}, fail()
	}
	defer service.Close()
	serveDone := make(chan error, 1)
	serveCtx, stopServe := context.WithCancel(ctx)
	go func() { serveDone <- service.ServeSSH(serveCtx, listener) }()
	defer func() { stopServe(); <-serveDone }()
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	server := httptest.NewUnstartedServer(service)
	server.TLS = service.HTTPServer(cert).TLSConfig
	server.StartTLS()
	defer server.Close()
	d.Server.PublicURL = server.URL
	knownHosts, e := infrastructure.KnownHosts(gatewayHost, uint16(port64))
	if e != nil {
		return artifact{}, fail()
	}
	stage = "public-target"
	endpoint, binary, stopTarget, e := publicCoordinatedTarget(ctx, root, local, service, server.URL, der)
	if e != nil {
		return artifact{}, fail()
	}
	defer func() { resultErr = errors.Join(resultErr, stopTarget()) }()
	binaryBytes, e := os.ReadFile(binary)
	if e != nil {
		return artifact{}, fail()
	}
	stage = "local-helper"
	tools, e := newCoordinatedOpenSSH(local, "local-helper", helper.privatePEM, knownHosts)
	if e != nil {
		return artifact{}, fail()
	}
	stage = "local-auth"
	if out, errout, code, e := tools.run(ctx, root, endpoint, nil, "exit 0"); e != nil || code != 0 || len(out) != 0 || len(errout) != 0 {
		return artifact{}, errors.Join(fail(), nativeCommandError("coordinated helper authentication failed", errout, e))
	}
	if phase == "P03" || phase == "P04" || phase == "P06" {
		known, e := helperclient.ParseKnownHosts(knownHosts)
		if e != nil {
			return artifact{}, fail()
		}
		if e = localCoordinatedExecution(ctx, root, local, tools, helperclient.Config{Endpoint: endpoint, Known: known, Signer: helper.signer, Timeout: 5 * time.Second}); e != nil {
			return artifact{}, e
		}
	}
	// Ask the host for an available loopback port, then own one exit-on-forward-
	// failure SSH process. The listener is explicitly bound to remote loopback
	// and forwards only the platform's SSH gateway.
	stage = "remote-port"
	raw, e := call("port", nil)
	if e != nil {
		return artifact{}, fail()
	}
	port := strings.TrimSpace(string(raw))
	if len(port) < 1 || len(port) > 5 || strings.Trim(port, "0123456789") != "" {
		return artifact{}, fail()
	}
	stage = "forward-start"
	forward := exec.CommandContext(ctx, "ssh", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-l", p.SSHUser, "-N", "-R", "127.0.0.1:"+port+":"+listener.Addr().String(), p.SSHHost)
	forward.Stdout = nil
	forward.Stderr = nil
	stop, wait, e := controller.StartOpenSSH(forward)
	if e != nil {
		return artifact{}, fail()
	}
	defer func() {
		stopErr := stop()
		waitErr := wait()
		waitErr = interruptedExit(waitErr)
		if errors.Join(stopErr, waitErr) != nil {
			resultErr = errors.Join(resultErr, errors.New("owned loopback forward cleanup failed"))
		}
	}()
	stage = "remote-fixtures"
	// The remote helper reaches the same gateway through its own loopback
	// forward, so its known_hosts names that address for the same gateway key.
	remoteGateway := net.JoinHostPort("127.0.0.1", port)
	caLine, _, _ := strings.Cut(string(knownHosts), "\n")
	gatewayPublic, e := ssh.NewPublicKey(gateway.Public())
	if e != nil {
		return artifact{}, fail()
	}
	fixtures := map[string][]byte{
		"controller-helper-key":  helper.privatePEM,
		"controller-known-hosts": []byte(caLine + "\n" + knownhosts.Line([]string{knownhosts.Normalize(remoteGateway)}, gatewayPublic) + "\n"),
		"controller-line":        []byte("ssh -J " + remoteGateway + " " + endpoint.SessionID + "\n"),
	}
	for name, content := range fixtures {
		if controller.WritePrivate(filepath.Join(local, name), content) != nil {
			return artifact{}, fail()
		}
	}
	stage = "remote-stage-check"
	if raw, e := call("check", nil); e != nil || strings.TrimSpace(string(raw)) != "CHECKED" {
		return artifact{}, fail()
	}
	stage = "remote-fixture-prepare"
	raw, e = call("controller-prepare", nil)
	identities := strings.Split(strings.TrimSpace(string(raw)), ":")
	if e != nil || len(identities) != 4 || identities[0] != "FIXTURES" {
		return artifact{}, fail()
	}
	for _, id := range identities[1:] {
		if len(id) != 24 || strings.Trim(id, "0123456789abcdef") != "" {
			return artifact{}, fail()
		}
	}
	stage = "remote-fixture-transfer"
	for _, name := range coordinatedRemoteFixtures {
		if scp(ctx, p, filepath.Join(local, name), p.SSHHost+":"+runID+"/"+name) != nil {
			return artifact{}, fail()
		}
	}
	// The remote command performs both SSH handshakes against this still-live
	// target with its system OpenSSH and validates exact results. Its retry is
	// limited to transport establishment; no command/file operation exists to
	// replay.
	stage = "remote-controller"
	raw, e = call("controller", map[string]string{coordinatedRemoteFixtures[0]: identities[1], coordinatedRemoteFixtures[1]: identities[2], coordinatedRemoteFixtures[2]: identities[3]})
	if e != nil || strings.TrimSpace(string(raw)) != "CONTROLLER-PASSED" {
		for _, label := range []string{"auth", "cancel-fixtures", "cancel-result", "cancel", "exec-result", "exec", "source-recheck"} {
			if strings.Contains(string(raw), "P03_CONTROLLER_STAGE="+label) {
				detail := ""
				for _, fixed := range []string{"parent redirected streams unavailable", "parent redirected streams restoration failed", "console CLI readiness failed", "console CLI readiness timeout", "console attachment unavailable", "console cancellation event failed", "console CLI cancellation did not join", "controller start failed", "controller wait failed", "controller exit mismatch", "controller raw mismatch", "controller cancellation result invalid", "controller cancellation bytes invalid"} {
					if strings.Contains(string(raw), "P03_CONTROLLER_FAILURE="+fixed) {
						detail = "; " + fixed
						break
					}
				}
				for _, code := range []string{"0", "1", "2", "19", "37", "130", "255", "-1"} {
					if strings.Contains(string(raw), "P03_CONTROLLER_EXIT="+code+"\n") || strings.Contains(string(raw), "P03_CONTROLLER_EXIT="+code+"\r\n") {
						detail += "; exit=" + code
						break
					}
				}
				return artifact{}, errors.New("same-session native controller acceptance failed: " + label + detail)
			}
		}
		for _, known := range []string{"helper OpenSSH unavailable", "controller handshake failed", "controller output invalid", "controller error output", "source changed", "controller fixture identity changed", "controller fixture reparse invalid", "controller fixture permissions invalid"} {
			if strings.Contains(string(raw), "native staging failed: "+known) {
				return artifact{}, errors.New("same-session native controller acceptance failed: " + known)
			}
		}
		if strings.Contains(string(raw), "CONTROLLER-PASSED") {
			if e != nil {
				return artifact{}, errors.New("same-session native controller acceptance failed: success marker with failed remote call")
			}
			return artifact{}, errors.New("same-session native controller acceptance failed: unexpected data alongside success marker")
		}
		return artifact{}, fail()
	}
	stage = "remote-effects"
	if phase == "P03" || phase == "P04" || phase == "P06" {
		if effects, e := os.ReadFile(filepath.Join(local, "same-session-remote-effects")); e != nil || string(effects) != "x" {
			return artifact{}, errors.New("same-session remote unknown command replayed")
		}
	}
	stage = "local-binary-recheck"
	finalBytes, e := os.ReadFile(binary)
	if e != nil || !bytes.Equal(binaryBytes, finalBytes) {
		return artifact{}, fail()
	}
	return artifact{"same-session-macos-controller", digest(binaryBytes)}, nil
}

// coordinatedRemoteFixtures are the private files the remote helper receives:
// its registered private key, its known_hosts lines and the line to run.
var coordinatedRemoteFixtures = []string{"controller-helper-key", "controller-known-hosts", "controller-line"}

// coordinatorDocument budgets the deliberately fresh loopback controllers in
// this synthetic fixture. P03 has four local logins, at most five auth-only
// remote establishment attempts, then three remote operations. This does not
// change production defaults or retry an execution with an unknown result.
func coordinatorDocument(phase string) config.Document {
	d := config.Defaults()
	if phase == "P03" || phase == "P04" || phase == "P06" {
		d.Limits.MaxLoginAttemptsPerMinutePerSource = 4 + 5 + 3
	}
	return d
}
