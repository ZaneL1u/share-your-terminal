package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient"
	"github.com/ZaneL1u/share-your-terminal/tests/internal/helperclient/helperfixture"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

type p04Public struct {
	f                 *fixture
	bin               string
	endpoint          helperclient.Endpoint
	tools             *helperfixture.OpenSSH
	host              *compiledProcess
	observe           bool
	collected         bool
	hostInitialLogged bool
}

func p04PublicHost(t *testing.T) *p04Public {
	t.Helper()
	stage := "fixture-setup"
	defer func() {
		t.Logf("P04_DOWNLOAD stage=%s code_source=unknown code_available=false code=0 result_available=false bytes=0 completed=false cleanup_refused=false created=false before_publish=false second_stat=false child_available=false child_code=-1 public_failed=false", stage)
	}()
	f := newFixture(t)
	stage = "public-build"
	bin := compiledBinary(t, "syt")
	stage = "host-start"
	publicCase := strings.HasSuffix(t.Name(), "/compiled-public-0-unicode-space-1GiB")
	mode := os.Getenv("SYT_P04_PUBLIC_OBSERVER_MODE")
	if mode != "" && mode != "off" && mode != "on" {
		t.Fatal("unknown synthetic observation mode")
	}
	observe := publicCase && mode != "off" || (t.Name() == "TestP04CompiledObservationLifecycle" || t.Name() == "TestP04CompiledFailureObservation")
	if publicCase {
		t.Logf("P04_OBSERVATION_MODE enabled=%t", observe)
	}
	var observerEnvironment []string
	if observe {
		observerEnvironment = []string{"SYT_SYNTHETIC_LOCAL_OBSERVER=1"}
	}
	host, endpoint := f.startCompiledHost(t, bin, observerEnvironment)
	stage = "host-ready"
	p := &p04Public{f: f, bin: bin, endpoint: endpoint, tools: f.openSSH(t), host: host, observe: observe}
	if observe {
		p.awaitObservations(t, 1)
		_, host := p04ObservationLines(t, p.host.diagnosticSnapshot(), 1)
		if len(host) != 2 {
			t.Fatal("compiled initial/active cardinality")
		}
		for _, line := range host {
			t.Log("P04_COMPILED " + strings.TrimSuffix(line, "\n"))
		}
		p.hostInitialLogged = true
		t.Cleanup(func() { p.collectObservations(t) })
	}
	return p
}

// download copies the target's source to root/name with the helper's
// standard `scp -J` (SFTP protocol) and returns its exact output.
func (p *p04Public) download(t *testing.T, root, source, name string) ([]byte, []byte, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, e := p.tools.Run(ctx, root, nil, p.tools.SCP, p.tools.CopyArgsTo(p.endpoint, p.endpoint.SessionID+":"+filepath.ToSlash(source), filepath.Join(root, name))...)
	if e != nil {
		t.Fatal("scp did not complete", e)
	}
	t.Logf("P04_DOWNLOAD stage=public-child code_source=unknown code_available=false code=0 result_available=false bytes=0 completed=false cleanup_refused=false created=false before_publish=false second_stat=false child_available=true child_code=%d public_failed=%t", r.Exit, r.Exit != 0)
	return r.Stdout, r.Stderr, r.Exit
}
func p04FileHash(t *testing.T, path string) (int64, []byte) {
	t.Helper()
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.CopyBuffer(h, f, make([]byte, 64<<10))
	if e != nil {
		t.Fatal(e)
	}
	return n, h.Sum(nil)
}

// TestP04DownloadConfinement downloads 0 bytes and 1 GiB from the compiled
// public host with the helper's standard OpenSSH scp into a Unicode/space
// local name and requires exact streaming hashes. Local destination policy
// (overwrite, unsafe names, symlinks) belonged to the removed `syt connect`
// downloader and is now the helper's own OpenSSH behaviour (FR-014/FR-019,
// research R9); the remote-name refusal that remains is TestFR019.
func TestP04DownloadConfinement(t *testing.T) {
	t.Run("compiled-public-0-unicode-space-1GiB", func(t *testing.T) {
		p := p04PublicHost(t)
		root := t.TempDir()
		source := filepath.Join(p.f.dir, "source")
		file, e := os.Create(source)
		if e != nil {
			t.Fatal(e)
		}
		file.Close()
		for _, total := range []int64{0, 1 << 30} {
			file, e = os.OpenFile(source, os.O_WRONLY|os.O_TRUNC, 0600)
			if e != nil {
				t.Fatal(e)
			}
			chunk := make([]byte, 64<<10)
			for j := range chunk {
				chunk[j] = byte(j*31 + j/251)
			}
			for off := int64(0); off < total; off += int64(len(chunk)) {
				if n, e := file.Write(chunk); e != nil || n != len(chunk) {
					t.Fatal("source stream")
				}
			}
			if file.Close() != nil {
				t.Fatal("source close")
			}
			name := "空 文件"
			if total > 0 {
				name = "大 文件"
			}
			started := time.Now()
			out, errout, code := p.download(t, root, source, name)
			if code != 0 || len(out) != 0 || len(errout) != 0 {
				t.Fatal("public download failed", code, string(errout))
			}
			t.Logf("P04_PUBLIC_DOWNLOAD bytes=%d elapsed_ms=%d", total, time.Since(started).Milliseconds())
			n, want := p04FileHash(t, source)
			m, got := p04FileHash(t, filepath.Join(root, name))
			if n != total || m != total || !bytes.Equal(want, got) {
				t.Fatal("exact streaming hash")
			}
		}
		p.join(t)
		if p.host.out.String() != "ssh -J "+p.endpoint.Jump+" "+p.endpoint.SessionID+"\n" || strings.Contains(p.host.err.String(), "source") {
			t.Fatal("host content leak")
		}
	})
}

// Synthetic records are consumed independently of the unchanged public framing.
func p04ObservationLines(t *testing.T, raw string, role uint8) (string, []string) {
	t.Helper()
	var normal strings.Builder
	var records []string
	for _, line := range strings.SplitAfter(raw, "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, checkresult.CompiledObservationPrefix) {
			v, e := checkresult.ParseCompiledObservation(line)
			if e != nil || v.Role != role || len(records) >= 32 {
				t.Fatal("invalid compiled local observation")
			}
			records = append(records, line)
		} else {
			normal.WriteString(line)
		}
	}
	return normal.String(), records
}
func (p *p04Public) join(t *testing.T) {
	t.Helper()
	if p.observe {
		p.collectObservations(t)
	} else {
		p.host.join(t)
	}
}
func (p *p04Public) collectObservations(t *testing.T) {
	t.Helper()
	if p.collected {
		return
	}
	p.collected = true
	// The fixture's owned process stop kills the group/job. Observe the actual
	// joined Registration first, using the existing direct relay close at cleanup.
	// This explicit fixture close is not evidence of a spontaneous transport cause.
	if !p.host.joined {
		p.f.close()
		p.awaitObservations(t, 2)
		p.host.join(t)
	}
	normal, host := p04ObservationLines(t, p.host.err.String(), 1)
	p.host.err.Reset()
	p.host.err.WriteString(normal)
	for _, line := range host {
		v, _ := checkresult.ParseCompiledObservation(line)
		if p.hostInitialLogged && v.Phase < 2 {
			continue
		}
		t.Log("P04_COMPILED " + strings.TrimSuffix(line, "\n"))
	}
	if len(host) != 3 {
		t.Error("incomplete compiled host observations")
		return
	}
	// Helpers now use standard OpenSSH, so no product controller child
	// records exist: the set is exactly the host's initial, active and final
	// observations in order, each with its required target availability.
	for i, line := range host {
		v, e := checkresult.ParseCompiledObservation(line)
		if e != nil || v.Role != 1 || int(v.Phase) != i || v.Phase == 0 && (v.Target.Current.Available || v.Target.Last.Available) || v.Phase == 1 && !v.Target.Current.Available || v.Phase == 2 && !v.Target.Last.Available {
			t.Error("invalid compiled public observation set")
		}
	}
}
func TestP04CompiledObservationLifecycle(t *testing.T) {
	p := p04PublicHost(t)
	root := t.TempDir()
	source := filepath.Join(p.f.dir, "empty")
	if e := os.WriteFile(source, nil, 0600); e != nil {
		t.Fatal(e)
	}
	out, errout, code := p.download(t, root, source, "out")
	if code != 0 || len(out) != 0 || len(errout) != 0 {
		t.Fatal("public framing")
	}
	if b, e := os.ReadFile(filepath.Join(root, "out")); e != nil || len(b) != 0 {
		t.Fatal("empty download", e)
	}
	p.join(t)
}

func (p *p04Public) awaitObservations(t *testing.T, phase uint8) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		snapshot := p.host.diagnosticSnapshot()
		snapshot = snapshot[:strings.LastIndex(snapshot, "\n")+1]
		_, host := p04ObservationLines(t, snapshot, 1)
		for _, line := range host {
			v, _ := checkresult.ParseCompiledObservation(line)
			if v.Phase == phase {
				return
			}
		}
		select {
		case <-deadline.C:
			t.Error("compiled host observation unavailable")
			return
		case <-tick.C:
		}
	}
}

// TestP04CompiledFailureObservation: a helper download of a missing source
// fails at the source with OpenSSH's own refusal, creates nothing locally and
// leaves the host's observation lifecycle complete. The removed controller's
// pre-source diagnostic record has no successor.
func TestP04CompiledFailureObservation(t *testing.T) {
	p := p04PublicHost(t)
	root := t.TempDir()
	out, errout, code := p.download(t, root, filepath.Join(p.f.dir, "missing-synthetic-source"), "out")
	if code == 0 || len(out) != 0 || !bytes.Contains(errout, []byte("No such file")) {
		t.Fatal("public failure framing", code, string(errout))
	}
	if entries, e := os.ReadDir(root); e != nil || len(entries) != 0 {
		t.Fatal("failed download created local effects")
	}
	p.join(t)
}
