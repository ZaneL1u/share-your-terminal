package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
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
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
)

func compiledBinary(t *testing.T, name string) string {
	t.Helper()
	file := name
	if runtime.GOOS == "windows" {
		file += ".exe"
	}
	if dir := os.Getenv("SYT_NATIVE_BIN_DIR"); dir != "" {
		path := filepath.Join(dir, file)
		if info, e := os.Stat(path); e != nil || !info.Mode().IsRegular() {
			t.Fatal("frozen candidate binary missing")
		}
		return path
	}
	path := filepath.Join(t.TempDir(), file)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-o", path, "./cmd/"+name)
	cmd.Dir = "../.."
	cmd.Env = append(cleanFixtureEnvironment(), "CGO_ENABLED=0", "GOTOOLCHAIN="+toolchain.Name(), "GOFLAGS=-mod=readonly -buildvcs=false", "GOWORK=off")
	if _, e := cmd.CombinedOutput(); e != nil {
		t.Fatal("compiled fixture build failed")
	}
	return path
}

type compiledProcess struct {
	cmd      *exec.Cmd
	out, err bytes.Buffer
	stop     func() error
	done     chan error
	joined   bool
	outputMu sync.Mutex
}

func startCompiled(t *testing.T, path string, args ...string) *compiledProcess {
	return startCompiledEnvironment(t, path, nil, args...)
}

func startCompiledEnvironment(t *testing.T, path string, extraEnvironment []string, args ...string) *compiledProcess {
	t.Helper()
	p := &compiledProcess{cmd: exec.Command(path, args...), done: make(chan error, 1)}
	p.cmd.Stdout = &compiledLockedOutput{mu: &p.outputMu, out: &p.out}
	p.cmd.Stderr = &compiledLockedOutput{mu: &p.outputMu, out: &p.err}
	p.cmd.Env = append(cleanFixtureEnvironment(), extraEnvironment...)
	stop, wait, e := controller.StartOpenSSH(p.cmd)
	if e != nil {
		t.Fatal("compiled fixture start failed")
	}
	p.stop = stop
	go func() { p.done <- wait() }()
	t.Cleanup(func() {
		if !p.joined {
			if e := p.stop(); e != nil {
				t.Error("compiled process cleanup failed")
			}
			<-p.done
			p.joined = true
		}
	})
	return p
}
func (p *compiledProcess) join(t *testing.T) {
	t.Helper()
	if e := p.stop(); e != nil {
		t.Fatal("process group/job cleanup failed")
	}
	select {
	case <-p.done:
		p.joined = true
	case <-time.After(10 * time.Second):
		t.Fatal("compiled process did not join")
	}
}
func cleanFixtureEnvironment() []string {
	out := []string{}
	for _, e := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(e), "SYT_") {
			out = append(out, e)
		}
	}
	return out
}
func freeAddress(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := l.Addr().String()
	l.Close()
	return address
}

// compiledCLI runs the compiled platform and the compiled headless host as a
// user would and authenticates a registered helper key through the printed
// `ssh -J` line (natively and over the platform's WSS gateway transport).
// After an abrupt platform restart the still-consented host recovers under
// the same session ID: the line it printed once keeps working and is never
// reprinted, and the platform persists nothing about the session.
func compiledCLI(t *testing.T) {
	f := newFixture(t)
	url := f.server.URL
	httpAddress := f.server.Listener.Addr().String()
	f.close()
	f.document.Server.PublicURL = url
	f.document.Server.HTTPListen = httpAddress
	f.document.Server.SSHListen = freeAddress(t)
	advertise(t, &f.document, f.document.Server.SSHListen)
	f.document.Limits.MaxLoginAttemptsPerMinutePerSource = 1000
	raw, e := config.Encode(f.document)
	if e != nil {
		t.Fatal(e)
	}
	configPath := filepath.Join(f.dir, "server.toml")
	if e = os.WriteFile(configPath, raw, 0600); e != nil {
		t.Fatal(e)
	}
	serverBin, clientBin := compiledBinary(t, "syt-server"), compiledBinary(t, "syt")
	endpoint := issuerEndpoint(t, f.dir)
	server := startCompiled(t, serverBin, "serve", "--config", configPath, "--issuer", endpoint)
	client, e := controller.TrustedTLSClient(f.document.TLS.CertificateFile)
	if e != nil {
		t.Fatal(e)
	}
	client.Timeout = time.Second
	waitHealth := func() {
		t.Helper()
		deadline := time.After(10 * time.Second)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			resp, e := client.Get(url + "/health")
			if e == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode == 200 {
					return
				}
			}
			select {
			case <-deadline:
				t.Fatal("compiled TLS service unavailable")
			case <-ticker.C:
			}
		}
	}
	waitHealth()
	firstStart, e := controller.ReadPrivate(configPath, privateReadLimit)
	if e != nil {
		t.Fatal("first bootstrap read failed")
	}
	if e = compiledConfigPersistenceBoundary(raw, firstStart, 1); e != nil {
		t.Fatal(e)
	}
	invitation := filepath.Join(f.dir, "cli-invite")
	issue := exec.Command(serverBin, "admin", "invite", "--config", configPath, "--issuer", endpoint, "--output", invitation)
	issue.Env = cleanFixtureEnvironment()
	if b, e := issue.CombinedOutput(); e != nil || len(b) != 0 {
		t.Fatal("compiled issuer failed or emitted content")
	}
	host := startCompiled(t, clientBin, "host", "--yes", "--show-tui=false", "--lang", "en", "--relay", url, "--invitation-file", invitation, "--tls-ca-file", f.document.TLS.CertificateFile)
	line := host.awaitHelperLine(t, 10*time.Second)
	if line.Gateway != f.document.Server.SSHListen {
		t.Fatal("printed gateway is not the platform gateway")
	}
	known := fetchKnownHosts(t, client, url)
	auth := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		c, e := helperclient.Dial(ctx, helperclient.Config{Endpoint: line, Known: known, Signer: f.helper.Signer, Timeout: 5 * time.Second})
		if e != nil {
			return e
		}
		c.Close()
		return nil
	}
	if e = auth(); e != nil {
		t.Fatal("compiled dual SSH handshake failed", e)
	}
	// Kill/restart the real server using the same protected infrastructure. The
	// still-consented host must recover under the same printed line.
	server.join(t)
	endpoint = issuerEndpoint(t, f.dir) // abrupt exit can leave an owned Unix socket; use a fresh local issuer endpoint
	server = startCompiled(t, serverBin, "serve", "--config", configPath, "--issuer", endpoint)
	waitHealth()
	secondStart, e := controller.ReadPrivate(configPath, privateReadLimit)
	if e != nil || compiledConfigPersistenceBoundary(firstStart, secondStart, 1) != nil {
		t.Fatal("restart bootstrap transaction violated persistence boundary")
	}
	deadline := time.After(25 * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if e = auth(); e == nil {
			break
		}
		select {
		case <-deadline:
			t.Fatal("compiled host did not recover", e)
		case <-ticker.C:
		}
	}
	if got := host.stdoutSnapshot(); got != "ssh -J "+line.Jump+" "+line.SessionID+"\n" {
		t.Fatalf("recovery changed or reprinted the helper line: %q", got)
	}
	host.join(t)
	server.join(t)
	if host.out.String() != "ssh -J "+line.Jump+" "+line.SessionID+"\n" || server.out.Len() != 0 || server.err.Len() != 0 {
		t.Fatal("platform/target emitted content")
	}
	if strings.Contains(host.err.String(), line.SessionID) || strings.Contains(server.err.String(), line.SessionID) {
		t.Fatal("session ID leaked into diagnostics")
	}
	persisted, e := controller.ReadPrivate(configPath, privateReadLimit)
	if e != nil || compiledConfigPersistenceBoundary(raw, persisted, 2) != nil || !bytes.Equal(secondStart, persisted) {
		t.Fatal("platform persisted session data")
	}
}

// advertise points the platform's published gateway address (and therefore
// its known_hosts line and every printed `ssh -J`) at address.
func advertise(t testing.TB, d *config.Document, address string) {
	t.Helper()
	host, port, e := net.SplitHostPort(address)
	if e != nil {
		t.Fatal(e)
	}
	n, e := strconv.ParseUint(port, 10, 16)
	if e != nil {
		t.Fatal(e)
	}
	d.Server.SSHAdvertiseHost, d.Server.SSHAdvertisePort = host, uint16(n)
}

// fetchKnownHosts reads the platform's public helper known_hosts lines and
// parses them independently of product code.
func fetchKnownHosts(t testing.TB, client *http.Client, origin string) helperclient.KnownHosts {
	t.Helper()
	resp, e := client.Get(origin + relay.KnownHostsPath)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if e != nil || resp.StatusCode != http.StatusOK {
		t.Fatal("known_hosts unavailable", resp.StatusCode, e)
	}
	known, e := helperclient.ParseKnownHosts(raw)
	if e != nil {
		t.Fatal(e)
	}
	return known
}

// Only synthetic observation consumers read a running process's diagnostics.
// Writes and those bounded snapshots share one lock; ordinary stdout is unchanged.
type compiledLockedOutput struct {
	mu  *sync.Mutex
	out *bytes.Buffer
}

func (w *compiledLockedOutput) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out.Write(p)
}
func (p *compiledProcess) diagnosticSnapshot() string {
	p.outputMu.Lock()
	defer p.outputMu.Unlock()
	return p.err.String()
}

// stdoutSnapshot is the running process's exact stdout so far.
func (p *compiledProcess) stdoutSnapshot() string {
	p.outputMu.Lock()
	defer p.outputMu.Unlock()
	return p.out.String()
}

// awaitHelperLine waits for a headless `syt host` to print its one helper
// command line and parses it independently of product code. The line must be
// the whole stdout so far.
func (p *compiledProcess) awaitHelperLine(t *testing.T, budget time.Duration) helperclient.Endpoint {
	t.Helper()
	deadline := time.After(budget)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		out := p.stdoutSnapshot()
		if line, rest, ok := strings.Cut(out, "\n"); ok {
			endpoint, e := helperclient.ParseCommand(line)
			if e != nil || rest != "" {
				t.Fatalf("headless host stdout is not exactly one helper line: %q", out)
			}
			return endpoint
		}
		select {
		case <-deadline:
			t.Fatal("consented compiled host printed no helper line")
		case <-ticker.C:
		}
	}
}

// compiledConfigPersistenceBoundary permits only the pending account transactions
// performed by the observed serve starts. Closed parsing and exact sole-writer
// encoding also reject data hidden in comments or other non-field TOML bytes.
func compiledConfigPersistenceBoundary(before, after []byte, starts uint64) error {
	refuse := errors.New("compiled configuration persistence boundary violated")
	if starts != 1 && starts != 2 {
		return refuse
	}
	oldSnapshot, err := config.Load(before, config.Overrides{})
	if err != nil {
		return refuse
	}
	newSnapshot, err := config.Load(after, config.Overrides{})
	if err != nil {
		return refuse
	}
	old, current := oldSnapshot.DiskValues(), newSnapshot.DiskValues()
	if current.Revision != old.Revision+starts || current.Admin.AuthEpoch != old.Admin.AuthEpoch+starts {
		return fmt.Errorf("bootstrap progress revision %d to %d epoch %d to %d", old.Revision, current.Revision, old.Admin.AuthEpoch, current.Admin.AuthEpoch)
	}
	if !old.Admin.BootstrapPending || !current.Admin.BootstrapPending || old.Revision > math.MaxInt64-starts || old.Admin.AuthEpoch > math.MaxInt64-starts || current.Revision != old.Revision+starts || current.Admin.AuthEpoch != old.Admin.AuthEpoch+starts {
		return refuse
	}
	if old.Admin.PasswordHash != "" && admin.ValidateHash(old.Admin.PasswordHash) != nil {
		return refuse
	}
	if admin.ValidateHash(current.Admin.PasswordHash) != nil || current.Admin.PasswordHash == old.Admin.PasswordHash {
		return refuse
	}
	if old.Admin.PasswordHash != "" {
		priorParts, nextParts := strings.Split(old.Admin.PasswordHash, "$"), strings.Split(current.Admin.PasswordHash, "$")
		if priorParts[4] == nextParts[4] || priorParts[5] == nextParts[5] {
			return refuse
		}
	}
	canonical, err := config.Encode(current)
	if err != nil || !bytes.Equal(canonical, after) {
		return errors.New("bootstrap encoding differs from sole writer")
	}
	current.Revision = old.Revision
	current.Admin.AuthEpoch = old.Admin.AuthEpoch
	current.Admin.PasswordHash = old.Admin.PasswordHash
	if !reflect.DeepEqual(old, current) {
		return errors.New("bootstrap changed additional typed fields")
	}
	return nil
}

func TestP07CompiledConfigPersistenceBoundary(t *testing.T) {
	// Synthetic bounded encodings suffice: this test validates persisted syntax
	// and transaction boundaries, while account tests exercise actual Argon2 work.
	hash := func(value byte) string {
		salt := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 16))
		digest := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{value + 1}, 32))
		return fmt.Sprintf("$argon2id$v=19$m=8192,t=1,p=1$%s$%s", salt, digest)
	}
	original := config.Defaults()
	original.Revision, original.Admin.AuthEpoch = 7, 11
	original.Admin.PasswordHash = hash(1)
	encode := func(d config.Document) []byte {
		t.Helper()
		raw, err := config.Encode(d)
		if err != nil {
			t.Fatal("synthetic config encoding failed")
		}
		return raw
	}
	before := encode(original)
	transaction := original
	transaction.Revision += 2
	transaction.Admin.AuthEpoch += 2
	transaction.Admin.PasswordHash = hash(3)
	after := encode(transaction)
	for _, starts := range []uint64{1, 2} {
		next := transaction
		next.Revision = original.Revision + starts
		next.Admin.AuthEpoch = original.Admin.AuthEpoch + starts
		if err := compiledConfigPersistenceBoundary(before, encode(next), starts); err != nil {
			t.Fatal("valid pending bootstrap transaction rejected")
		}
	}
	initial := original
	initial.Admin.PasswordHash = ""
	if compiledConfigPersistenceBoundary(encode(initial), after, 2) != nil {
		t.Fatal("initial pending bootstrap transaction rejected")
	}
	cases := map[string][]byte{
		"malformed": []byte("[admin"),
		"unknown":   append(append([]byte{}, after...), []byte("\n[unknown]\nvalue = true\n")...),
		"duplicate": bytes.Replace(after, []byte("auth_epoch = 13"), []byte("auth_epoch = 13\nauth_epoch = 13"), 1),
		"unchanged": before,
	}
	mutate := func(name string, change func(*config.Document)) {
		d := transaction
		change(&d)
		cases[name] = encode(d)
	}
	mutate("extra-setting", func(d *config.Document) { d.Limits.MaxSessions++ })
	mutate("claimed", func(d *config.Document) { d.Admin.BootstrapPending = false })
	mutate("epoch-unchanged", func(d *config.Document) { d.Admin.AuthEpoch = original.Admin.AuthEpoch })
	mutate("epoch-extra", func(d *config.Document) { d.Admin.AuthEpoch++ })
	mutate("revision-unchanged", func(d *config.Document) { d.Revision = original.Revision })
	mutate("revision-extra", func(d *config.Document) { d.Revision++ })
	mutate("hash-unchanged", func(d *config.Document) { d.Admin.PasswordHash = original.Admin.PasswordHash })
	mutate("salt-reused", func(d *config.Document) {
		p := strings.Split(d.Admin.PasswordHash, "$")
		p[4] = strings.Split(hash(1), "$")[4]
		d.Admin.PasswordHash = strings.Join(p, "$")
	})
	mutate("digest-reused", func(d *config.Document) {
		p := strings.Split(d.Admin.PasswordHash, "$")
		p[5] = strings.Split(hash(1), "$")[5]
		d.Admin.PasswordHash = strings.Join(p, "$")
	})
	for name, value := range map[string]string{"hash-empty": "", "hash-malformed": "synthetic-invalid", "hash-unbounded": strings.Replace(hash(3), "m=8192", "m=4294967295", 1), "hash-version": strings.Replace(hash(3), "v=19", "v=18", 1)} {
		cases[name] = bytes.Replace(after, []byte(transaction.Admin.PasswordHash), []byte(value), 1)
	}
	for _, field := range []string{"private_key", "grant", "route_id", "command_output", "file_contents", "access_logs", "session_history"} {
		cases["forbidden-field-"+field] = append(append([]byte{}, after...), []byte("\n[synthetic_session]\n"+field+" = 'synthetic-forbidden-content'\n")...)
	}
	for _, content := range []string{"synthetic-private-key", "synthetic-grant", "synthetic-route", "synthetic-command-output", "synthetic-file-content", "synthetic-access-log", "synthetic-session-history"} {
		mutate("recognized-field-"+content, func(d *config.Document) { d.Launch.ReleaseDirectory = content })
		cases["comment-"+content] = append(append([]byte{}, after...), []byte("\n# "+content+"\n")...)
	}
	cases["privacy-access-logs"] = bytes.Replace(after, []byte("access_logs = false"), []byte("access_logs = true"), 1)
	cases["history-persist"] = bytes.Replace(after, []byte("persist = false"), []byte("persist = true"), 1)
	cases["epoch-overflow"] = bytes.Replace(after, []byte("auth_epoch = 13"), []byte("auth_epoch = 9223372036854775808"), 1)
	cases["revision-overflow"] = bytes.Replace(after, []byte("revision = 9"), []byte("revision = 9223372036854775808"), 1)
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if compiledConfigPersistenceBoundary(before, raw, 2) == nil {
				t.Fatal("forbidden configuration mutation accepted")
			}
		})
	}
	for _, field := range []string{"epoch", "revision"} {
		t.Run("prior-"+field+"-overflow", func(t *testing.T) {
			d := original
			if field == "epoch" {
				d.Admin.AuthEpoch = math.MaxInt64 - 1
			} else {
				d.Revision = math.MaxInt64 - 1
			}
			if compiledConfigPersistenceBoundary(encode(d), after, 2) == nil {
				t.Fatal("overflowing transaction accepted")
			}
		})
	}
	if compiledConfigPersistenceBoundary(before, after, 0) == nil || compiledConfigPersistenceBoundary(before, after, 3) == nil || compiledConfigPersistenceBoundary([]byte("bad"), after, 2) == nil {
		t.Fatal("invalid transaction baseline accepted")
	}
}

// privateReadLimit bounds reads of protected synthetic fixture files.
const privateReadLimit = 64 << 10
