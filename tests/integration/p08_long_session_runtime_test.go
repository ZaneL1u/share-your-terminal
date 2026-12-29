package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"github.com/ZaneL1u/share-your-terminal/internal/release/candidate"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08soak"
	"github.com/pkg/sftp"
)

type p08SoakTarget struct {
	cmd      *exec.Cmd
	done     chan error
	input    io.WriteCloser
	identity p08soak.Process
	out      p08LockedBound
	errout   containerBound
	joined   bool
	// line is the one helper command the target printed; helper is the
	// registered-key helper configuration for it.
	line   string
	helper helperclient.Config
	tools  *helperfixture.OpenSSH
}

func p08SoakProcess(t *testing.T, pid int, executable string) p08soak.Process {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	b, e := exec.CommandContext(ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "lstart=").Output()
	if e != nil || len(bytes.TrimSpace(b)) == 0 {
		t.Fatal("owned process birth unavailable")
	}
	h, e := p08soak.HashFile(executable)
	if e != nil {
		t.Fatal(e)
	}
	return p08soak.Process{PID: pid, Birth: strings.TrimSpace(string(b)), ExecutableSHA: h}
}
func p08SoakAddress(t *testing.T) string {
	t.Helper()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	a := ln.Addr().String()
	ln.Close()
	return a
}
func p08SoakTLS(t *testing.T) ([]byte, []byte, *x509.CertPool) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "synthetic-soak-loopback"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(48 * time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	secret := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("soak CA")
	}
	return ca, secret, pool
}
func p08SoakStartTarget(t *testing.T, f *containerFixture, name, client, local, ca string, known []byte, helper *helperfixture.Helper, mode string) *p08SoakTarget {
	t.Helper()
	inv := filepath.Join(local, mode+".invitation")
	if os.WriteFile(inv, relay.InvitationText(f.invite(name)), 0600) != nil {
		t.Fatal("soak private invitation")
	}
	h := &p08SoakTarget{done: make(chan error, 1)}
	h.cmd = exec.CommandContext(f.ctx, client, "host", "--yes", "--show-tui=false", "--lang", "en", "--relay", f.origin, "--invitation-file", inv, "--tls-ca-file", ca)
	p08SecurityProcess(h.cmd)
	h.cmd.Dir = local
	h.cmd.Env = p08ProductEnv()
	h.cmd.WaitDelay = 5 * time.Second
	h.cmd.Stdout = &h.out
	h.cmd.Stderr = &h.errout
	var e error
	h.input, e = h.cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	if h.cmd.Start() != nil {
		t.Fatal("frozen soak target start")
	}
	h.identity = p08SoakProcess(t, h.cmd.Process.Pid, client)
	go func() { h.done <- h.cmd.Wait() }()
	t.Cleanup(func() {
		if !h.joined {
			p08SecurityKill(h.cmd)
			h.input.Close()
			select {
			case <-h.done:
				h.joined = true
			case <-time.After(5 * time.Second):
				t.Error("soak target join exceeded5s")
			}
		}
	})
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if line, rest, ok := strings.Cut(h.out.String(), "\n"); ok {
			endpoint, e := helperclient.ParseCommand(line)
			if e != nil || rest != "" {
				t.Fatal("soak target stdout is not exactly the helper line")
			}
			parsed, e := helperclient.ParseKnownHosts(known)
			if e != nil {
				t.Fatal(e)
			}
			h.line = line
			h.helper = helperclient.Config{Endpoint: endpoint, Known: parsed, Signer: helper.Signer, Timeout: 2 * time.Second}
			h.tools = helperfixture.NewOpenSSH(t, known, helper)
			break
		}
		select {
		case <-h.done:
			h.joined = true
			t.Fatal("frozen soak target ended before admission")
		case <-deadline.C:
			t.Fatal("soak target admission timeout")
		case <-tick.C:
		}
	}
	return h
}
func p08SoakAlive(t *testing.T, h *p08SoakTarget) {
	t.Helper()
	select {
	case <-h.done:
		h.joined = true
		t.Fatal("soak target ended without local stop")
	default:
	}
	if p08SoakProcess(t, h.identity.PID, h.cmd.Path) != h.identity {
		t.Fatal("soak process identity replaced")
	}
	// The original session ID is retained: the one printed line is unchanged
	// and never reprinted.
	if h.out.String() != h.line+"\n" {
		t.Fatal("soak session identity replaced")
	}
}
func p08SoakOperation(t *testing.T, f *containerFixture, client, ca string, h *p08SoakTarget, endpoint, local string, seq int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	// The helper's standard OpenSSH through the printed line.
	exact, e := h.tools.Run(ctx, local, nil, h.tools.SSH, h.tools.SSHArgsTo(h.helper.Endpoint, "printf '\\000\\377o';printf '\\000\\376e' >&2;exit 37")...)
	if e != nil || exact.Exit != 37 || !bytes.Equal(exact.Stdout, []byte{0, 255, 'o'}) || !bytes.Equal(exact.Stderr, []byte{0, 254, 'e'}) {
		t.Fatal("soak helper exact stdout/stderr/status")
	}
	c := p08DockerInner(t, h.helper)
	defer c.Close()
	s, e := sftp.NewClient(c.Inner())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	data := bytes.Repeat([]byte(fmt.Sprintf("synthetic-soak-%08d-", seq)), 256)
	path := filepath.Join(local, "bounded-roundtrip")
	w, e := s.Create(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = w.Write(data); e != nil {
		t.Fatal(e)
	}
	if w.Close() != nil {
		t.Fatal("soak SFTP close")
	}
	r, e := s.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	got, e := io.ReadAll(io.LimitReader(r, int64(len(data)+1)))
	r.Close()
	if e != nil || candidate.Digest(got) != candidate.Digest(data) {
		t.Fatal("soak SFTP hash mismatch")
	}
	if s.Remove(path) != nil {
		t.Fatal("soak bounded SFTP cleanup")
	}
}
func p08SoakRecover(t *testing.T, b helperclient.Config) *helperclient.Client {
	t.Helper()
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		c, e := p08DockerTryInner(b)
		if e == nil {
			return c
		}
		select {
		case <-deadline.C:
			t.Fatal("same-identity reconnect timeout")
		case <-tick.C:
		case <-t.Context().Done():
			t.Fatal("reconnect cancelled")
		}
	}
}
func p08SoakFault(t *testing.T, f *containerFixture, name, endpoint, local string, h *p08SoakTarget, attach **p08Attach, parent, network string, o *p08soak.Outcome) {
	t.Helper()
	c := p08DockerInner(t, h.helper)
	defer c.Close()
	session, e := c.Inner().NewSession()
	if e != nil {
		t.Fatal(e)
	}
	defer session.Close()
	marker := filepath.Join(local, "unknown-exec")
	ready := &barrierWriter{ready: make(chan struct{})}
	session.Stdout = ready
	if session.Start("printf x >> '"+marker+"';printf READY;sleep 600") != nil {
		t.Fatal("soak unknown exec start")
	}
	p03Await(t, ready.ready, 5*time.Second, "soak unknown exec effect")
	wire, e := p08NewLossWire(endpoint)
	if e != nil {
		t.Fatal(e)
	}
	defer wire.Close()
	fileInner, e := p08DockerWireInner(h.helper, wire)
	if e != nil {
		t.Fatal(e)
	}
	defer fileInner.Close()
	s, e := sftp.NewClient(fileInner.Inner())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	writePath := filepath.Join(local, "unknown-write")
	w, e := s.OpenFile(writePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
	if e != nil {
		t.Fatal(e)
	}
	data := []byte("synthetic-soak-unknown-write")
	wire.gate.Store(true)
	writeDone := make(chan error, 1)
	go func() { _, e := w.Write(data); writeDone <- e }()
	writeJoined := false
	defer func() {
		wire.Close()
		fileInner.Close()
		if !writeJoined {
			select {
			case <-writeDone:
			case <-time.After(5 * time.Second):
				t.Error("soak write worker leaked")
			}
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, e := os.ReadFile(writePath)
		if e == nil && bytes.Equal(b, data) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("held SFTP ACK effect not observed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-writeDone:
		writeJoined = true
		t.Fatal("SFTP response not held")
	default:
	}
	wire.Close()
	select {
	case e := <-writeDone:
		writeJoined = true
		if e == nil {
			t.Fatal("unknown SFTP write fabricated success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("unknown write not joined")
	}
	fileInner.Close()
	s.Close()
	if w.Close() == nil {
		t.Fatal("interrupted file close reported success")
	}
	oldDone := make(chan error, 1)
	go func() { oldDone <- session.Wait() }()
	beforeIP := p08SoakNetwork(t, f, name, network, parent, "network-before.json")
	f.must(nil, "network", "disconnect", network, name)
	p08SoakNetwork(t, f, name, network, parent, "network-disconnected.json")
	// Observe transport loss from the actual published server while detached.
	probeCtx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
	req, _ := http.NewRequestWithContext(probeCtx, "GET", f.origin+"/health", nil)
	response, probeErr := f.client().Do(req)
	cancel()
	if response != nil {
		response.Body.Close()
	}
	if probeErr == nil {
		t.Fatal("actual network disconnection was not observed")
	}
	loss := struct{ Observed, Error string }{time.Now().UTC().Format(time.RFC3339Nano), probeErr.Error()}
	if p08soak.Write(filepath.Join(parent, "network-loss.json"), loss) != nil {
		t.Fatal("network loss raw evidence")
	}
	o.NetworkDisconnected = true
	f.must(nil, "network", "connect", "--ip", beforeIP, network, name)
	afterIP := p08SoakNetwork(t, f, name, network, parent, "network-after.json")
	if afterIP != beforeIP {
		t.Fatal("owned network reconnect IP changed")
	}

	recovered := p08SoakRecover(t, h.helper)
	recovered.Close()
	o.NetworkReconnected = true
	f.must(nil, "stop", "-t", "5", name)
	(*attach).join()
	*attach = p08AttachServer(t, f, name, parent, 1)
	p08FrozenHealth(t, f, name)
	fresh := p08SoakRecover(t, h.helper)
	fresh.Close()
	o.RelayRestarted = true
	select {
	case e := <-oldDone:
		if e == nil {
			t.Fatal("unknown exec fabricated success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("old exec worker not joined")
	}
	b, e := os.ReadFile(marker)
	if e != nil || string(b) != "x" {
		t.Fatal("unknown exec replayed")
	}
	b, e = os.ReadFile(writePath)
	if e != nil || !bytes.Equal(b, data) {
		t.Fatal("unknown write replayed")
	}
	o.UnknownExec = true
	o.UnknownWrite = true
	os.Remove(marker)
	os.Remove(writePath)
}
func p08SoakStop(t *testing.T, f *containerFixture, endpoint, local string, h *p08SoakTarget, index int, o *p08soak.Outcome) {
	t.Helper()
	c := p08DockerInner(t, h.helper)
	defer c.Close()
	s, e := c.Inner().NewSession()
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	marker := filepath.Join(local, fmt.Sprintf("managed-%d.pid", index))
	ready := &barrierWriter{ready: make(chan struct{})}
	s.Stdout = ready
	if s.Start("printf '%s' \"$$\" > '"+marker+"';printf READY;sleep 600") != nil {
		t.Fatal("managed soak command start")
	}
	p03Await(t, ready.ready, 5*time.Second, "managed soak command ready")
	pidRaw, e := os.ReadFile(marker)
	if e != nil {
		t.Fatal(e)
	}
	managedPID, e := strconv.Atoi(string(pidRaw))
	if e != nil || managedPID <= 1 {
		t.Fatal("managed process identity absent")
	}
	child := p08SoakProcess(t, managedPID, "/bin/sh")
	commandDone := make(chan error, 1)
	go func() { commandDone <- s.Wait() }()
	start := time.Now()
	if p08SecurityStop(h.cmd) != nil {
		t.Fatal("local stop signal failed")
	}
	h.input.Close()
	deadline := start.Add(time.Second)
	refused := false
	for time.Now().Before(deadline) {
		probe, e := p08DockerTryInner(h.helper)
		if e != nil {
			refused = true
			break
		}
		probe.Close()
		time.Sleep(5 * time.Millisecond)
	}
	if !refused || time.Since(start) > time.Second {
		t.Fatal("new operation rejection exceeded1s")
	}
	o.StopRejectNS[index] = int64(time.Since(start))
	select {
	case e := <-h.done:
		h.joined = true
		if e != nil {
			t.Fatal("target stop did not exit zero")
		}
	case <-time.After(max(0, 5*time.Second-time.Since(start))):
		t.Fatal("target stop join exceeded5s")
	}
	select {
	case e := <-commandDone:
		if e == nil {
			t.Fatal("cancelled managed command fabricated success")
		}
	case <-time.After(max(0, 5*time.Second-time.Since(start))):
		t.Fatal("managed command join exceeded5s")
	}
	for _, pid := range []int{child.PID, h.identity.PID} {
		b, e := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "pid=").Output()
		if e == nil || len(bytes.TrimSpace(b)) != 0 {
			t.Fatal("owned process remained after stop")
		}
	}
	grantCtx, grantCancel := context.WithTimeout(t.Context(), 5*time.Second)
	if probe, e := helperclient.Dial(grantCtx, h.helper); e == nil || !helperclient.FailedAt(e, helperclient.StageTunnel) {
		grantCancel()
		if probe != nil {
			probe.Close()
		}
		t.Fatal("target grant remained after stop")
	}
	grantCancel()
	if h.out.exceeded || h.errout.exceeded {
		t.Fatal("target output bound")
	}
	o.CleanupNS[index] = int64(time.Since(start))
	if o.CleanupNS[index] > int64(5*time.Second) {
		t.Fatal("managed cleanup exceeded5s")
	}
	os.Remove(marker)
}
func TestP08LongSessionRuntime(t *testing.T) {
	selected := false
	if f := flag.Lookup("test.run"); f != nil && f.Value.String() == "^TestP08LongSessionRuntime$" {
		selected = true
	}
	if os.Getenv("SYT_P08_REAL_LONG_RUN") != "1" {
		if selected || os.Getenv("SYT_P08_LONG_RUN_INPUT") != "" {
			t.Fatal("real-run switch absent")
		}
		return
	}
	p08SoakRuntime(t, p08soak.Duration, false)
}

// The diagnostic shares real product startup/fault/cleanup code but emits no
// actual-duration proof and cannot satisfy TestP08LongSessionEvidence.
func TestP08LongSessionRuntimeSmoke(t *testing.T) {
	if os.Getenv("SYT_P08_SOAK_SMOKE") != "1" {
		if f := flag.Lookup("test.run"); f != nil && f.Value.String() == "^TestP08LongSessionRuntimeSmoke$" {
			t.Fatal("explicit diagnostic switch required")
		}
		return
	}
	p08SoakRuntime(t, 2*time.Minute, true)
}
func p08SoakRuntime(t *testing.T, duration time.Duration, smoke bool) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Fatal("this real soak requires the authorized local macOS ARM64 host and native ARM64 Docker daemon")
	}
	root := p07Root(t)
	var in p08soak.Input
	var r candidate.Record
	var inputRaw []byte
	var e error
	if smoke {
		in, r, inputRaw, e = p08soak.LoadDiagnosticInput(t.Context(), os.Getenv("SYT_P08_LONG_RUN_INPUT"), root)
	} else {
		in, r, inputRaw, e = p08soak.LoadInput(t.Context(), os.Getenv("SYT_P08_LONG_RUN_INPUT"), root)
	}
	if e != nil {
		t.Fatal(e)
	}
	output := in.Output
	if smoke {
		output, e = os.MkdirTemp(in.Output, "smoke-")
		if e != nil {
			t.Fatal(e)
		}
	}
	signalCtx, signalStop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
	defer signalStop()
	ctx, cancel := context.WithTimeout(signalCtx, p08soak.Required+2*time.Hour)
	defer cancel()
	local := filepath.Join(output, "private-runtime")
	if controller.PrivateDirectory(local) != nil {
		t.Fatal("private synthetic runtime")
	}
	// Session secrets stay target-local in this private development fixture and are
	// removed before proof sealing. No platform management connection data exists.
	defer os.RemoveAll(local)
	f := &containerFixture{t: t, ctx: ctx, root: root, dir: output, owner: "syt-p08-soak-" + in.RunID[:16], wave: in.RunID, startedAt: time.Now()}
	network := f.owner + "-network"
	networkCreated := false
	networkCleaned := false
	cleanupNetwork := func() {
		if !networkCreated || networkCleaned {
			return
		}
		cleanupCtx, stop := context.WithTimeout(context.Background(), 8*time.Second)
		defer stop()
		cmd := exec.CommandContext(cleanupCtx, "docker", "network", "inspect", "--format", `{{index .Labels "syt.acceptance"}}`, network)
		label, e := cmd.Output()
		if e != nil || strings.TrimSpace(string(label)) != f.owner {
			t.Error("owned network cleanup label missing/mismatched")
			return
		}
		cmd = exec.CommandContext(cleanupCtx, "docker", "network", "rm", network)
		if cmd.Run() != nil {
			t.Error("owned network removal failed")
			return
		}
		networkCleaned = true
	}
	defer func() { f.cleanup(); cleanupNetwork() }()
	runtimeExecutable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	parentBirth, err := exec.Command("/bin/ps", "-p", strconv.Itoa(os.Getppid()), "-o", "lstart=").Output()
	if err != nil || len(bytes.TrimSpace(parentBirth)) == 0 {
		t.Fatal("runtime supervisor parent birth absent")
	}
	runtimeOwner := p08soak.RuntimeOwner{Network: network, ParentPID: os.Getppid(), ParentBirth: strings.TrimSpace(string(parentBirth)), Schema: 1, RunID: in.RunID, InputSHA: candidate.Digest(inputRaw), Process: p08SoakProcess(t, os.Getpid(), runtimeExecutable), Container: f.owner + "-product", Volume: f.owner + "-state", Label: f.owner}
	if p08soak.Write(filepath.Join(output, "runtime-owner.json"), runtimeOwner) != nil {
		t.Fatal("runtime process/resource ownership registration")
	}
	if strings.TrimSpace(string(f.must(nil, "info", "--format", "{{.OSType}}/{{.Architecture}}"))) != "linux/aarch64" {
		t.Fatal("native ARM64 Docker daemon absent")
	}
	version := strings.TrimSpace(string(f.must(nil, "version", "--format", "{{.Server.Version}}/{{.Server.Os}}/{{.Server.Arch}}")))
	archive := filepath.Join(in.CandidateDirectory, "share-your-terminal-server-linux-arm64.oci.tar")
	b, e := candidate.ReadFile(archive, 128<<20)
	if e != nil || candidate.Digest(b) != r.Files["share-your-terminal-server-linux-arm64.oci.tar"].SHA256 {
		t.Fatal("frozen OCI bytes changed")
	}
	ids := regexp.MustCompile(`(?m)^Loaded image ID: (sha256:[0-9a-f]{64})\r?$`).FindAllSubmatch(f.must(nil, "load", "-i", archive), -1)
	if len(ids) != 1 {
		t.Fatal("loaded actual image identity absent")
	}
	image := string(ids[0][1])
	f.must(nil, "network", "create", "--driver", "bridge", "--label", "syt.acceptance="+f.owner, network)
	networkCreated = true
	f.volume = f.owner + "-state"
	f.must(nil, "volume", "create", "--label", "syt.acceptance="+f.owner, f.volume)
	addr, gateway := p08SoakAddress(t), p08SoakAddress(t)
	_, port, _ := net.SplitHostPort(addr)
	_, gatewayPort, _ := net.SplitHostPort(gateway)
	name := f.owner + "-product"
	f.must(nil, "create", "--name", name, "--network", network, "--label", "dev.orbstack.add-ca-certificates=false", "--label", "syt.acceptance="+f.owner, "--user", "65532:65532", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--cpus", "1", "--memory", "512m", "--pids-limit", "64", "--stop-timeout", "5", "--log-driver", "none", "--tmpfs", "/tmp/syt:rw,noexec,nosuid,nodev,size=16777216,mode=0700,uid=65532,gid=65532", "-p", addr+":"+port, "-p", gateway+":2222", "--mount", "type=volume,src="+f.volume+",dst=/var/lib/syt", image)
	f.containers = append(f.containers, name)
	f.layerBaseline = map[string][]byte{name: f.must(nil, "diff", name)}
	d, assets, _, helper := containerProvision(t)
	ca, key, pool := p08SoakTLS(t)
	assets["cert.pem"], assets["ca.pem"], assets["key.pem"] = ca, ca, key
	f.pool = pool
	f.origin = "https://" + addr
	f.endpoint = f.origin
	d.Server.PublicURL = f.origin
	d.Server.HTTPListen = "0.0.0.0:" + port
	d.Server.SSHAdvertiseHost = "127.0.0.1"
	fmt.Sscan(gatewayPort, &d.Server.SSHAdvertisePort)
	assets["config.toml"], e = config.Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	f.document = d
	f.install(name, assets)
	if candidate.Digest(p08DockerBinary(t, f, name)) != r.Build.BinaryFiles["share-your-terminal-server-linux-arm64"].SHA256 {
		t.Fatal("loaded frozen server bytes differ")
	}
	attach := p08AttachServer(t, f, name, output, 0)
	p08FrozenHealth(t, f, name)
	f.inspect(name)
	capath := filepath.Join(local, "ca.pem")
	if os.WriteFile(capath, ca, 0600) != nil {
		t.Fatal("private CA")
	}
	known := p08KnownHosts(t, f)
	client := filepath.Join(in.CandidateDirectory, "share-your-terminal-darwin-arm64")
	hash, e := p08soak.HashFile(client)
	if e != nil || hash != r.Files["share-your-terminal-darwin-arm64"].SHA256 {
		t.Fatal("frozen client bytes differ")
	}
	active := p08SoakStartTarget(t, f, name, client, local, capath, known, helper, "active")
	idle := p08SoakStartTarget(t, f, name, client, local, capath, known, helper, "idle")
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	identity := p08SoakProcess(t, os.Getpid(), executable)
	activeStarted := time.Now()
	idleStarted := time.Now()
	started := time.Now()
	hostIdentity, e := p08soak.HostIdentity(t.Context(), in.Machine)
	if e != nil {
		t.Fatal(e)
	}
	proof := p08soak.Proof{Schema: 1, InputSHA: candidate.Digest(inputRaw), RunID: in.RunID, CandidateID: in.CandidateID, RecordSHA: in.RecordSHA, HarnessSHA: in.HarnessSHA, EnvironmentSHA: in.EnvironmentSHA, Host: hostIdentity, Privilege: "ordinary", Process: identity, Active: active.identity, Idle: idle.identity, Started: started.UTC().Format(time.RFC3339Nano), DockerImage: image, DockerVersion: version, Limitations: []string{"macOS ARM64 client and native Linux ARM64 Docker server only; other hosts and architectures pending", "synthetic automated SSH/SFTP; no desktop manual validation or complete filesystem auditing", "test publisher; production signing/notarization/default OS trust, hosted CI and ordinary Windows account remain pending", "historical P03 recovery cause unknown; test harness quarantined by Defender; default protection acceptance pending"}}
	t.Log(p08soak.RuntimeMarker(proof))
	if os.Geteuid() == 0 {
		proof.Privilege = "elevated"
	}
	checkpoint, e := os.OpenFile(filepath.Join(output, "checkpoints.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer checkpoint.Close()
	previous := ""
	ticker := time.NewTicker(p08soak.Interval)
	defer ticker.Stop()
	for seq := 0; ; seq++ {
		if seq >= p08soak.MaxRecords {
			t.Fatal("checkpoint count bound")
		}
		p08SoakAlive(t, active)
		p08SoakAlive(t, idle)
		p08SoakOperation(t, f, client, capath, active, gateway, local, seq)
		now := time.Now()
		c := p08soak.Checkpoint{Sequence: seq, Nonce: in.RunID, Process: identity, Elapsed: int64(now.Sub(started)), Wall: now.UTC().Format(time.RFC3339Nano), Active: active.identity, Idle: idle.identity, ActiveOps: uint64(seq + 1), PreviousSHA: previous, ActiveElapsed: int64(now.Sub(activeStarted)), IdleElapsed: int64(now.Sub(idleStarted)), ExecSHA: p08soak.ExecDigest(), SFTPSHA: p08soak.TransferDigest(seq)}
		raw, e := p08soak.CheckpointBytes(c)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = checkpoint.Write(append(raw, '\n')); e != nil || checkpoint.Sync() != nil {
			t.Fatal("checkpoint persistence")
		}
		previous = candidate.Digest(raw)
		proof.Count = seq + 1
		// Persist one bounded root event per checkpoint, including monotonic duration.
		t.Logf("SOAK_CHECKPOINT sequence=%d elapsed_ns=%d active_ops=%d nonce=%s", seq, c.Elapsed, c.ActiveOps, in.RunID)
		if seq == 1 {
			p08SoakFault(t, f, name, gateway, local, active, &attach, output, network, &proof.Outcome)
		}
		if time.Since(started) > duration {
			break
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal("actual soak cancelled")
		}
	}
	observedFinish := time.Now()
	proof.Finished = observedFinish.UTC().Format(time.RFC3339Nano)
	proof.Elapsed = int64(observedFinish.Sub(started))
	proof.ActiveObservation = p08soak.Observation{Started: activeStarted.UTC().Format(time.RFC3339Nano), Finished: observedFinish.UTC().Format(time.RFC3339Nano), MonotonicNanoseconds: int64(observedFinish.Sub(activeStarted))}
	proof.IdleObservation = p08soak.Observation{Started: idleStarted.UTC().Format(time.RFC3339Nano), Finished: observedFinish.UTC().Format(time.RFC3339Nano), MonotonicNanoseconds: int64(observedFinish.Sub(idleStarted))}
	checkpoint.Sync()
	checkpoints, e := candidate.ReadPrivateEvidence(filepath.Join(output, "checkpoints.jsonl"), 16<<20)
	if e != nil {
		t.Fatal(e)
	}
	proof.CheckpointsSHA = candidate.Digest(checkpoints)
	// The idle target has received no controller operation since admission. Its
	// first actual SSH channel now proves post-duration authorization survival.
	idleInner := p08SoakRecover(t, idle.helper)
	session, e := idleInner.Inner().NewSession()
	if e != nil {
		t.Fatal(e)
	}
	idleOut, e := session.Output("printf IDLE-SURVIVED")
	session.Close()
	idleInner.Close()
	if e != nil || string(idleOut) != "IDLE-SURVIVED" {
		t.Fatal("idle authorization did not survive real duration")
	}
	proof.Outcome.IdleSurvived = true
	p08SoakAlive(t, active)
	p08SoakAlive(t, idle)
	proof.Outcome.OriginalIdentity = true
	p08SoakStop(t, f, gateway, local, active, 0, &proof.Outcome)
	p08SoakStop(t, f, gateway, local, idle, 1, &proof.Outcome)
	proof.Outcome.GrantsRemoved = true
	proof.Outcome.ManagedChildrenGone = true
	f.stop(name)
	attach.join()
	f.cleanup()
	cleanupNetwork()
	if !f.cleaned || !networkCleaned || t.Failed() {
		t.Fatal("soak container cleanup incomplete")
	}
	proof.Outcome.ContainerCleaned = true
	if candidate.VerifyRecord(t.Context(), in.CandidateDirectory, r, false) != nil {
		t.Fatal("frozen bytes changed after soak")
	}
	proof.Outcome.FrozenUnchanged = true
	after, e := candidate.HarnessDigest(t.Context(), root)
	if e != nil || after != in.HarnessSHA || candidate.EnvironmentDigest() != in.EnvironmentSHA {
		t.Fatal("soak harness/environment changed")
	}
	if smoke {
		if p08soak.Write(filepath.Join(output, "diagnostic-only.json"), proof) != nil {
			t.Fatal("diagnostic evidence write")
		}
		return
	}
	if _, e = p08soak.Validate(proof, in, candidate.Digest(inputRaw), checkpoints); e != nil {
		t.Fatal(e)
	}
	if p08soak.Write(filepath.Join(output, "proof.json"), proof) != nil {
		t.Fatal("real soak proof seal")
	}
}

// p08SoakNetwork retains original Docker inspection bytes, including networks,
// gateway/IP and published HostIP/HostPort mappings. It contains no session data.
func p08SoakNetwork(t *testing.T, f *containerFixture, name, network, parent, file string) string {
	t.Helper()
	raw := f.must(nil, "inspect", "--format", "{{json .NetworkSettings}}", name)
	if p08soak.WriteBytes(filepath.Join(parent, file), raw) != nil {
		t.Fatal("raw Docker network observation")
	}
	var settings struct {
		Networks map[string]struct{ IPAddress string }
	}
	if json.Unmarshal(raw, &settings) != nil {
		t.Fatal("Docker network observation parse")
	}
	ip := settings.Networks[network].IPAddress
	if file != "network-disconnected.json" {
		p := net.ParseIP(ip)
		if p == nil || !p.IsPrivate() {
			t.Fatal("owned private Docker network address absent")
		}
	} else if ip != "" {
		t.Fatal("network disconnect not reflected by Docker")
	}
	return ip
}
