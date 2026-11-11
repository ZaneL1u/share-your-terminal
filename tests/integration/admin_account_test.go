package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

// P07 native dispatch is private developer infrastructure, selected explicitly.
// Generic tests validate this dispatch contract without selecting an SSH host.
const p07NativeSwitch = "SYT_P07_NATIVE_ACCEPTANCE"
const p07OutputLimit = 2 << 20

var p07Error = errors.New("P07 native evidence invalid")

type p07Buffer struct {
	mu       sync.Mutex
	b        bytes.Buffer
	overflow bool
}

func (b *p07Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.b.Len()+len(p) > p07OutputLimit {
		b.overflow = true
		return 0, p07Error
	}
	return b.b.Write(p)
}
func p07Command(ctx context.Context, dir string, env []string, input []byte, args ...string) ([]byte, error) {
	out, diagnostic, e := p07CommandParts(ctx, dir, env, input, args...)
	return append(out, diagnostic...), e
}
func p07CommandParts(ctx context.Context, dir string, env []string, input []byte, args ...string) ([]byte, []byte, error) {
	if len(args) == 0 {
		return nil, nil, p07Error
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.WaitDelay = time.Second
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	out, diagnostic := &p07Buffer{}, &p07Buffer{}
	cmd.Stdout = out
	cmd.Stderr = diagnostic
	stop, wait, e := controller.StartOpenSSH(cmd)
	if e != nil {
		return nil, nil, e
	}
	e = wait()
	cleanup := stop()
	if e == nil {
		e = cleanup
	}
	if out.overflow || diagnostic.overflow {
		e = p07Error
	}
	return out.b.Bytes(), diagnostic.b.Bytes(), e
}
func p07Env(extra ...string) []string {
	env := []string{}
	for _, s := range os.Environ() {
		key, _, _ := strings.Cut(s, "=")
		approvedBrowser := key == "SYT_P07_BROWSER_STATE_DIR" || key == "SYT_P07_BROWSER_RESUME" || key == "SYT_P07_BROWSER_SCREENSHOTS"
		if (approvedBrowser || !strings.HasPrefix(strings.ToUpper(s), "SYT_")) && !strings.HasPrefix(s, "GOOS=") && !strings.HasPrefix(s, "GOARCH=") && !strings.HasPrefix(s, "CGO_ENABLED=") {
			env = append(env, s)
		}
	}
	return append(env, extra...)
}
func p07Root(t *testing.T) string {
	t.Helper()
	root, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	return root
}
func p07Private(t *testing.T) string {
	t.Helper()
	base, e := os.MkdirTemp("", "syt-p07-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	dir := filepath.Join(base, "private")
	if e = controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	return dir
}

func TestP07AdminAccount(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := p07Private(t)
	path := filepath.Join(dir, "config.toml")
	s, e := config.Initialize(ctx, path, config.Defaults(), config.Overrides{})
	if e != nil {
		t.Fatal(e)
	}
	a, e := admin.Open(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	endpoint := issuerEndpoint(t, dir)
	if runtime.GOOS != "windows" {
		endpoint = filepath.Join(filepath.Dir(endpoint), "admin.sock")
	}
	local, e := admin.StartEndpoint(ctx, endpoint, a)
	if e != nil {
		t.Fatal(e)
	}
	defer local.Close()
	binary := filepath.Join(dir, "syt-server")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	if out, e := p07Command(ctx, p07Root(t), p07Env(), nil, "go", "build", "-o", binary, "./cmd/syt-server"); e != nil {
		t.Fatalf("compile: %v %s", e, out)
	}
	dest := filepath.Join(dir, "claimed-password")
	out, e := p07Command(ctx, dir, p07Env(), nil, binary, "admin", "claim", "--bootstrap", endpoint, "--output", dest)
	if e != nil || len(out) != 0 {
		t.Fatalf("claim CLI failed/disclosed output: %v", e)
	}
	raw, e := controller.ReadPrivate(dest, 128)
	if e != nil {
		t.Fatal(e)
	}
	password := strings.TrimSpace(string(raw))
	if a.Verify(ctx, password) != nil {
		t.Fatal("claimed password not published")
	}
	out, e = p07Command(ctx, dir, p07Env(), nil, binary, "admin", "claim", "--bootstrap", endpoint, "--output", filepath.Join(dir, "repeated"))
	if e == nil || bytes.Contains(out, raw) {
		t.Fatal("repeated claim")
	}
	local.Close()
	a.Close()
	newPassword, e := admin.RandomPassword()
	if e != nil {
		t.Fatal(e)
	}
	input := filepath.Join(dir, "input-password")
	if e = controller.WritePrivate(input, []byte(newPassword+"\n")); e != nil {
		t.Fatal(e)
	}
	out, e = p07Command(ctx, dir, p07Env(), nil, binary, "admin", "reset", "--config", path, "--password-file", input)
	if e != nil || len(out) != 0 {
		t.Fatal("reset CLI failed/disclosed output", e)
	}
	reopened, e := config.Open(ctx, path, config.Overrides{}, nil)
	if e != nil {
		t.Fatal(e)
	}
	restarted, e := admin.Open(ctx, reopened)
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.Close()
	if restarted.Verify(ctx, password) == nil || restarted.Verify(ctx, newPassword) != nil {
		t.Fatal("reset publication")
	}
	data, e := os.ReadFile(path)
	if e != nil || bytes.Contains(data, []byte(password)) || bytes.Contains(data, []byte(newPassword)) {
		t.Fatal("plaintext persisted")
	}
	initPath := filepath.Join(dir, "first.toml")
	out, e = p07Command(ctx, dir, p07Env(), nil, binary, "admin", "init", "--config", initPath)
	if e != nil || len(out) != 0 {
		t.Fatal("explicit init", e)
	}
	before, _ := os.ReadFile(initPath)
	invalidInput := filepath.Join(dir, "invalid-input")
	if controller.WritePrivate(invalidInput, []byte("short\n")) != nil {
		t.Fatal("invalid input fixture")
	}
	invalidOutput, invalidErr := p07Command(ctx, dir, p07Env(), nil, binary, "admin", "reset", "--config", initPath, "--password-file", invalidInput)
	unchanged, _ := os.ReadFile(initPath)
	if invalidErr == nil || !bytes.Equal(before, unchanged) || bytes.Contains(invalidOutput, []byte("short")) {
		t.Fatal("invalid CLI reset mutated/disclosed pending account")
	}
	out, e = p07Command(ctx, dir, p07Env(), nil, binary, "admin", "init", "--config", initPath)
	after, _ := os.ReadFile(initPath)
	if e == nil || !bytes.Equal(before, after) || bytes.Contains(out, []byte(newPassword)) {
		t.Fatal("init overwrote existing")
	}
}

type p07Profile struct {
	PS7Executable     string `json:"ps7_executable,omitempty"`
	PS7SHA256         string `json:"ps7_sha256,omitempty"`
	SSHHost           string `json:"ssh_host"`
	SSHUser           string `json:"ssh_user"`
	BatchMode         bool   `json:"batch_mode"`
	ExpectedOS        string `json:"expected_os,omitempty"`
	ExpectedArch      string `json:"expected_arch,omitempty"`
	ExpectedPrivilege string `json:"expected_privilege,omitempty"`
	GoExecutable      string `json:"go_executable,omitempty"`
	CCExecutable      string `json:"cc_executable,omitempty"`
	CXXExecutable     string `json:"cxx_executable,omitempty"`
}

func p07ProfileParse(raw []byte) (p07Profile, error) {
	var cfg struct {
		SchemaVersion int                   `json:"schema_version"`
		Hosts         map[string]p07Profile `json:"hosts"`
	}
	if len(raw) > 16384 || checkresult.CheckJSON(raw) != nil {
		return p07Profile{}, p07Error
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil {
		return p07Profile{}, p07Error
	}
	var extra any
	if d.Decode(&extra) != io.EOF || cfg.SchemaVersion != 2 || len(cfg.Hosts) > 2 {
		return p07Profile{}, p07Error
	}
	p, ok := cfg.Hosts["windows-vm"]
	if !ok || !p.BatchMode || p.ExpectedOS != "windows" || p.ExpectedArch != "amd64" || (p.ExpectedPrivilege != "elevated" && p.ExpectedPrivilege != "non-elevated") || !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`).MatchString(p.SSHHost) || !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`).MatchString(p.SSHUser) || !p07Executable(p.GoExecutable) {
		return p07Profile{}, p07Error
	}
	return p, nil
}
func p07Executable(s string) bool {
	return len(s) < 1024 && regexp.MustCompile(`^[A-Za-z]:\\[A-Za-z0-9_.\\-]+\\go\.exe$`).MatchString(s) && !strings.Contains(s, `..`)
}
func p07SSH(p p07Profile, args ...string) []string {
	return append([]string{"ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=15", "-l", p.SSHUser, p.SSHHost}, args...)
}
func p07PS(script string) string {
	script = "$ProgressPreference='SilentlyContinue';" + script
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for n, v := range u {
		b[n*2] = byte(v)
		b[n*2+1] = byte(v >> 8)
	}
	return "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + base64.StdEncoding.EncodeToString(b)
}
func p07Digest(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func p07FileDigest(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, io.LimitReader(f, 128<<20)); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func p07Sources(ctx context.Context, root string) (map[string]string, error) {
	if files, explicit, e := checkresult.FrozenSourceFromEnvironment(root, os.Environ()); explicit {
		if e != nil {
			return nil, p07Error
		}
		out := map[string]string{}
		for _, f := range files {
			out[f.Path] = f.SHA256
		}
		return out, nil
	}

	raw, e := p07Command(ctx, root, p07Env(), nil, "git", "ls-files", "-c", "-o", "--exclude-standard", "-z")
	if e != nil {
		return nil, e
	}
	result := map[string]string{}
	for _, name := range strings.Split(string(raw), "\x00") {
		if name == "" {
			continue
		}
		if strings.Contains(name, "..") || filepath.IsAbs(name) {
			return nil, p07Error
		}
		if strings.HasPrefix(name, ".git/") {
			continue
		}
		info, e := os.Lstat(filepath.Join(root, name))
		if e != nil {
			return nil, e
		}
		if !info.Mode().IsRegular() || info.Size() > 16<<20 {
			return nil, p07Error
		}
		hash, e := p07FileDigest(filepath.Join(root, name))
		if e != nil {
			return nil, e
		}
		result[name] = hash
	}
	return result, nil
}
func p07MapDigest(m map[string]string) string {
	names := []string{}
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + "\x00" + m[n] + "\n")
	}
	return p07Digest([]byte(b.String()))
}
func p07Freeze(root, dest string, source map[string]string) error {
	if e := os.Mkdir(dest, 0700); e != nil {
		return e
	}
	for name, hash := range source {
		raw, e := os.ReadFile(filepath.Join(root, name))
		if e != nil || p07Digest(raw) != hash {
			return p07Error
		}
		path := filepath.Join(dest, name)
		if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			return e
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			return e
		}
	}
	return nil
}

type p07NativeEvents = checkresult.P07NativeEvents

func p07Events(raw []byte, top, osName, arch string) (p07NativeEvents, error) {
	r := p07NativeEvents{}
	if _, err := checkresult.ValidateEvents(bytes.NewReader(raw), map[string][]string{checkresult.AdminPackage: {top}}); err != nil {
		return r, p07Error
	}
	required := []string{top, top + "/claim-once", top + "/stale-spoof-permissions", top + "/partial-read", top + "/cancel-cleanup"}
	if osName == "windows" {
		required[2] = top + "/spoof-acl"
		required = append(required, top+"/pending-io-join", top+"/pending-io-join/connect", top+"/pending-io-join/read", top+"/pending-io-join/write")
	}
	counts := map[string]int{}
	started := map[string]int{}
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) > 0 && checkresult.CheckJSON(bytes.TrimSpace(line)) != nil {
			return r, p07Error
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for decoder.More() {
		var event struct {
			Time    string
			Action  string
			Package string
			Test    string
			Elapsed float64
			Output  string
		}
		if decoder.Decode(&event) != nil {
			return r, p07Error
		}
		switch event.Action {
		case "skip", "fail":
			return r, p07Error
		case "run":
			started[event.Test]++
		case "pass":
			if event.Test != "" {
				counts[event.Test]++
			}
		}
		if strings.Contains(event.Output, "P07_NATIVE_ENV ") {
			var elevated string
			n, e := fmt.Sscanf(strings.TrimSpace(strings.SplitN(event.Output, "P07_NATIVE_ENV ", 2)[1]), "os=%s arch=%s go=%s elevated=%s", &r.OS, &r.Arch, &r.Go, &elevated)
			if e != nil || n != 4 || (elevated != "true" && elevated != "false") {
				return r, p07Error
			}
			r.Elevated = elevated == "true"
		}
	}
	for _, name := range required {
		if counts[name] != 1 || started[name] != 1 {
			return r, p07Error
		}
	}
	if r.OS != osName || r.Arch != arch || r.Go != "go1.26.10" {
		return r, p07Error
	}
	r.Cases = required
	return r, nil
}
func p07Contract(t *testing.T) {
	t.Helper()
	for key, value := range map[string]string{"SYT_P07_BROWSER_STATE_DIR": "approved-state", "SYT_P07_BROWSER_RESUME": "1", "SYT_P07_BROWSER_SCREENSHOTS": "0", "SYT_CONFIG": "synthetic-config", "SYT_ADMIN_PASSWORD_FILE": "synthetic-password-file", "SYT_P07_NATIVE_ACCEPTANCE": "caller-choice", "SYT_P07_BROWSER_ACCEPTANCE": "caller-choice"} {
		t.Setenv(key, value)
	}
	env := map[string]string{}
	for _, entry := range p07Env() {
		key, value, _ := strings.Cut(entry, "=")
		env[key] = value
	}
	for key, value := range map[string]string{"SYT_P07_BROWSER_STATE_DIR": "approved-state", "SYT_P07_BROWSER_RESUME": "1", "SYT_P07_BROWSER_SCREENSHOTS": "0"} {
		if env[key] != value {
			t.Fatal("approved browser state lost", key)
		}
	}
	for _, key := range []string{"SYT_CONFIG", "SYT_ADMIN_PASSWORD_FILE", "SYT_P07_NATIVE_ACCEPTANCE", "SYT_P07_BROWSER_ACCEPTANCE"} {
		if _, ok := env[key]; ok {
			t.Fatal("product or caller selection leaked into native child", key)
		}
	}

	t.Helper()
	if _, e := p07ProfileParse([]byte(`{"schema_version":2,"hosts":{}}`)); e == nil {
		t.Fatal("missing selected host accepted")
	}
	if _, e := p07Events([]byte(`{"Action":"pass","Test":"TestP07BootstrapPipe"}`), "TestP07BootstrapPipe", "windows", "amd64"); e == nil {
		t.Fatal("top-only native accepted")
	}
	if _, e := p07Events([]byte(`{"Action":"skip"}`), "TestP07BootstrapPipe", "windows", "amd64"); e == nil {
		t.Fatal("native skip accepted")
	}
}

type p07NativeReport = checkresult.P07NativeProof

func p07Evidence(t *testing.T, root string) (string, string) {
	t.Helper()
	var id [12]byte
	if _, e := rand.Read(id[:]); e != nil {
		t.Fatal(e)
	}
	wave := os.Getenv("SA_VERIFY_WAVE_ID")
	if wave == "" {
		wave = "standalone"
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_.-]{1,120}$`).MatchString(wave) {
		t.Fatal("invalid current wave")
	}
	parent := os.Getenv("SA_VERIFY_OUTPUT_DIR")
	if parent == "" {
		parent = filepath.Join(root, "dist", "p07-native")
	}
	if !filepath.IsAbs(parent) {
		t.Fatal("native evidence directory must be absolute")
	}
	if e := os.MkdirAll(parent, 0700); e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(parent, "p07-account-"+wave+"-"+hex.EncodeToString(id[:]))
	if e := controller.PrivateDirectory(dir); e != nil {
		t.Fatal(e)
	}
	return dir, wave
}
func TestP07AdminBootstrapNative(t *testing.T) {
	t.Run("dispatcher-contract", p07Contract)
	if os.Getenv(p07NativeSwitch) != "1" {
		t.Log("native acceptance unselected: deterministic dispatcher contract only; no Windows native claim")
		return
	}
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || runtime.Version() != "go1.26.10" {
		t.Fatal("mandatory native acceptance requires current darwin/arm64 Go 1.26.10 host")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	root := p07Root(t)
	dir, wave := p07Evidence(t, root)
	report := p07NativeReport{SchemaVersion: 2, Wave: wave, Suites: map[string]checkresult.P07NativeSuite{}, Limitations: []string{"Windows VM SSH harness is elevated; ordinary-user and desktop-console validation deferred", "other architectures and Linux native acceptance deferred", "same-user processes share local trust; delivery loss requires explicit reset", "Windows write-through has no unprivileged directory-fsync equivalence"}}
	defer func() {
		raw, e := json.MarshalIndent(report, "", "  ")
		if e != nil || controller.WritePrivate(filepath.Join(dir, "report.json"), raw) != nil {
			t.Error("exclusive durable native report unavailable")
		}
		t.Log("private current-wave P07 native evidence:", dir)
	}()
	before, e := p07Sources(ctx, root)
	if e != nil {
		t.Fatal("freeze source", e)
	}
	report.SourceBefore = p07MapDigest(before)
	source := filepath.Join(dir, "source")
	if e = p07Freeze(root, source, before); e != nil {
		t.Fatal("source snapshot", e)
	}
	common, e := p07Command(ctx, root, p07Env(), nil, "git", "rev-parse", "--git-common-dir")
	if e != nil {
		t.Fatal("git common directory unavailable")
	}
	commonPath := strings.TrimSpace(string(common))
	if !filepath.IsAbs(commonPath) {
		commonPath = filepath.Join(root, commonPath)
	}
	profilePath := filepath.Join(commonPath, "native-validation", "hosts.json")
	profileInfo, e := os.Lstat(profilePath)
	if e != nil || !profileInfo.Mode().IsRegular() || profileInfo.Size() > 16384 {
		t.Fatal("mandatory protected hosts.json unavailable")
	}
	profileRaw, _, e := (config.OSStore{}).Read(profilePath)
	if e != nil {
		t.Fatal("mandatory protected hosts.json unavailable")
	}
	profile, e := p07ProfileParse(profileRaw)
	if e != nil {
		t.Fatal("mandatory Windows VM profile invalid")
	}
	report.ProfileSHA256 = p07Digest(profileRaw)
	localBinary, windowsBinary := filepath.Join(dir, "admin-local.test"), filepath.Join(dir, "admin-windows.test.exe")
	for _, build := range []struct{ path, os, arch string }{{localBinary, "darwin", "arm64"}, {windowsBinary, "windows", "amd64"}} {
		out, e := p07Command(ctx, source, p07Env("GOOS="+build.os, "GOARCH="+build.arch, "CGO_ENABLED=0"), nil, "go", "test", "-c", "-o", build.path, "./internal/admin")
		if e != nil {
			_ = os.WriteFile(filepath.Join(dir, "compile-failure.txt"), out, 0600)
			t.Fatal("frozen native test build", e)
		}
	}
	report.LocalBinarySHA256, e = p07FileDigest(localBinary)
	if e != nil {
		t.Fatal(e)
	}
	report.WindowsBinarySHA256, e = p07FileDigest(windowsBinary)
	if e != nil {
		t.Fatal(e)
	}
	localRaw, e := p07Command(ctx, source, p07Env(), nil, "go", "tool", "test2json", "-t", "-p", "github.com/ZaneL1u/share-your-terminal/internal/admin", localBinary, "-test.v=test2json", "-test.run=^TestP07BootstrapSocket$", "-test.timeout=90s")
	_ = os.WriteFile(filepath.Join(dir, "local-events.jsonl"), localRaw, 0600)
	if e != nil {
		t.Fatal("native local socket", e)
	}
	report.Local, e = p07Events(localRaw, "TestP07BootstrapSocket", "darwin", "arm64")
	if e != nil {
		t.Fatal("closed local native proof", e)
	}
	osVersion, e := p07Command(ctx, root, p07Env(), nil, "sw_vers", "-productVersion")
	if e != nil {
		t.Fatal(e)
	}
	report.LocalOSVersion = strings.TrimSpace(string(osVersion))
	remoteID := strings.TrimPrefix(filepath.Base(dir), "p07-account-")
	setup := `$ErrorActionPreference='Stop';$d=Join-Path $env:TEMP 'syt-p07-` + remoteID + `';if(Test-Path -LiteralPath $d){throw 'occupied'};$null=New-Item -ItemType Directory -Path $d;$sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User;$acl=New-Object System.Security.AccessControl.DirectorySecurity;$acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false);$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')));Set-Acl -LiteralPath $d -AclObject $acl;[Console]::WriteLine($d)`
	cleanup := `$ErrorActionPreference='Stop';$d=Join-Path $env:TEMP 'syt-p07-` + remoteID + `';if(Test-Path -LiteralPath $d){Remove-Item -LiteralPath $d -Recurse -Force};if(Test-Path -LiteralPath $d){throw 'owned-stage cleanup failed'}`
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if out, e := p07Command(cleanupCtx, root, p07Env(), nil, p07SSH(profile, p07PS(cleanup))...); e != nil {
			_ = os.WriteFile(filepath.Join(dir, "cleanup-failure.txt"), out, 0600)
			report.Passed = false
			t.Error("remote owned evidence cleanup", e)
		}
	}()
	remotePathRaw, setupDiagnostic, e := p07CommandParts(ctx, root, p07Env(), nil, p07SSH(profile, p07PS(setup))...)
	if controller.WritePrivate(filepath.Join(dir, "setup-stderr.txt"), setupDiagnostic) != nil {
		t.Fatal("setup diagnostics persistence failed")
	}
	if e != nil {
		_ = os.WriteFile(filepath.Join(dir, "setup-failure.txt"), remotePathRaw, 0600)
		t.Fatal("mandatory Windows VM SSH setup", e)
	}
	if e = controller.WritePrivate(filepath.Join(dir, "setup-output.txt"), remotePathRaw); e != nil {
		t.Fatal(e)
	}
	remotePath := strings.TrimSpace(string(remotePathRaw))
	if len(remotePath) > 1024 || !regexp.MustCompile(`^[A-Za-z]:\\[^\r\n\x00"'`+"`"+`;|&<>]+$`).MatchString(remotePath) {
		t.Fatal("remote private path invalid")
	}
	target := profile.SSHUser + "@" + profile.SSHHost + ":" + strings.ReplaceAll(remotePath, `\`, `/`) + "/admin-windows.test.exe"
	out, e := p07Command(ctx, root, p07Env(), nil, "scp", "-q", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=15", windowsBinary, target)
	if e != nil {
		_ = os.WriteFile(filepath.Join(dir, "transfer-failure.txt"), out, 0600)
		t.Fatal("mandatory frozen native transfer", e)
	}
	script := `$ErrorActionPreference='Stop';$d=Join-Path $env:TEMP 'syt-p07-` + remoteID + `';$go='` + profile.GoExecutable + `';$exe=Join-Path $d 'admin-windows.test.exe';$want='` + report.WindowsBinarySHA256 + `';if((Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLower() -ne $want){throw 'binary hash mismatch'};if((& $go version) -ne 'go version go1.26.10 windows/amd64'){throw 'toolchain mismatch'};$version=(Get-CimInstance Win32_OperatingSystem).Version;$gh=(Get-FileHash -Algorithm SHA256 -LiteralPath $go).Hash.ToLower();$meta=@{os_version=$version;go_sha256=$gh;binary_sha256=$want}|ConvertTo-Json -Compress;[Console]::WriteLine('P07_REMOTE_META='+$meta);$stdout=Join-Path $d 'events.jsonl';$stderr=Join-Path $d 'stderr.txt';$p=$null;try{$p=Start-Process -FilePath $go -ArgumentList @('tool','test2json','-t','-p','github.com/ZaneL1u/share-your-terminal/internal/admin',('"'+$exe+'"'),'-test.v=test2json','-test.run=^TestP07BootstrapPipe$','-test.timeout=90s') -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr;if(-not $p.WaitForExit(120000)){throw 'native child deadline'};$p.WaitForExit();$result=$p.ExitCode;if((Get-Item -LiteralPath $stdout).Length -gt 2097152 -or (Get-Item -LiteralPath $stderr).Length -gt 65536){throw 'native output limit'};[Console]::Write([IO.File]::ReadAllText($stdout));if((Get-Item -LiteralPath $stderr).Length -gt 0){throw 'unexpected native stderr'}}finally{if($null -ne $p){if(-not $p.HasExited){& taskkill.exe /PID $p.Id /T /F | Out-Null;$p.WaitForExit(5000)|Out-Null};if(-not $p.HasExited){throw 'native child not joined'};$p.Dispose()}};if((Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLower() -ne $want){throw 'binary changed'};if($result -ne 0){exit $result}`
	executedScript := "$ProgressPreference='SilentlyContinue';" + script
	report.ScriptSHA256 = p07Digest([]byte(executedScript))
	if e = os.WriteFile(filepath.Join(dir, "remote.ps1"), []byte(executedScript), 0600); e != nil {
		t.Fatal(e)
	}
	remoteRaw, remoteDiagnostic, e := p07CommandParts(ctx, root, p07Env(), nil, p07SSH(profile, p07PS(script))...)
	if controller.WritePrivate(filepath.Join(dir, "windows-stderr.txt"), remoteDiagnostic) != nil {
		t.Fatal("native diagnostics persistence failed")
	}
	_ = os.WriteFile(filepath.Join(dir, "windows-output.jsonl"), remoteRaw, 0600)
	if e != nil {
		t.Fatal("mandatory native Windows pipe", e)
	}
	lines := bytes.SplitN(remoteRaw, []byte("\n"), 2)
	if len(lines) != 2 || !bytes.HasPrefix(lines[0], []byte("P07_REMOTE_META=")) {
		t.Fatal("remote native metadata missing")
	}
	var meta struct {
		OSVersion    string `json:"os_version"`
		GoSHA256     string `json:"go_sha256"`
		BinarySHA256 string `json:"binary_sha256"`
	}
	if json.Unmarshal(bytes.TrimSpace(bytes.TrimPrefix(lines[0], []byte("P07_REMOTE_META="))), &meta) != nil || len(meta.OSVersion) == 0 || len(meta.GoSHA256) != 64 || meta.BinarySHA256 != report.WindowsBinarySHA256 {
		t.Fatal("remote toolchain/binary binding invalid")
	}
	report.WindowsOSVersion, report.WindowsGoSHA256 = meta.OSVersion, meta.GoSHA256
	report.Windows, e = p07Events(lines[1], "TestP07BootstrapPipe", "windows", "amd64")
	if e != nil || report.Windows.Elevated != (profile.ExpectedPrivilege == "elevated") {
		t.Fatal("closed Windows native/actual privilege proof", e)
	}

	// Reuse the endpoint's selected host, protected stage and cleanup owner.
	goExecutable, e := exec.LookPath("go")
	if e != nil {
		t.Fatal(e)
	}
	goExecutable, e = filepath.Abs(goExecutable)
	if e != nil {
		t.Fatal(e)
	}
	for _, label := range []string{"darwin-account", "darwin-config", "windows-account", "windows-config"} {
		osName, _, _ := strings.Cut(label, "-")
		arch := "arm64"
		pkg := checkresult.AdminPackage
		if strings.HasSuffix(label, "config") {
			pkg = checkresult.ConfigPackage
		}
		binary := localBinary
		if osName == "windows" {
			arch = "amd64"
			binary = windowsBinary
		}
		if strings.HasSuffix(label, "config") {
			binary = filepath.Join(dir, label+".test")
			if osName == "windows" {
				binary += ".exe"
			}
			if out, err := p07Command(ctx, source, p07Env("GOOS="+osName, "GOARCH="+arch, "CGO_ENABLED=0"), nil, goExecutable, "test", "-c", "-o", binary, pkg); err != nil {
				_ = os.WriteFile(filepath.Join(dir, label+"-compile-failure.txt"), out, 0600)
				t.Fatal("native suite compile", label, err)
			}
		}
		hash, err := p07FileDigest(binary)
		if err != nil {
			t.Fatal(err)
		}
		suite := checkresult.P07NativeSuite{Package: pkg, BinaryFile: filepath.Base(binary), BinarySHA256: hash, EventsFile: label + "-events.jsonl", OS: osName, Arch: arch, Go: runtime.Version(), Elevated: report.Local.Elevated}
		actualBinary, actualGo := binary, goExecutable
		var raw []byte
		if osName == "windows" {
			suite.Elevated = report.Windows.Elevated
			actualBinary = remotePath + `\` + filepath.Base(binary)
			actualGo = profile.GoExecutable
			target := profile.SSHUser + "@" + profile.SSHHost + ":" + strings.ReplaceAll(remotePath, `\`, "/") + "/" + filepath.Base(binary)
			if strings.HasSuffix(label, "config") {
				if out, err := p07Command(ctx, root, p07Env(), nil, "scp", "-q", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=15", binary, target); err != nil {
					_ = os.WriteFile(filepath.Join(dir, label+"-transfer-failure.txt"), out, 0600)
					t.Fatal("native suite transfer", label, err)
				}
			}
			suffix := checkresult.P07NativeArguments(label, actualBinary)
			psArgs := []string{}
			for _, arg := range suffix {
				psArgs = append(psArgs, "'"+strings.ReplaceAll(arg, "'", "''")+"'")
			}
			// PowerShell invokes the real Go executable directly; argument arrays retain
			// exact paths without Start-Process's lossy string argument reconstruction.
			suiteScript := `$ErrorActionPreference='Stop';$go='` + actualGo + `';$exe='` + actualBinary + `';$want='` + hash + `';if((Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLower() -ne $want){throw 'suite binary hash mismatch'};if((Get-FileHash -Algorithm SHA256 -LiteralPath $go).Hash.ToLower() -ne '` + report.WindowsGoSHA256 + `'){throw 'suite toolchain changed'};& $go @(` + strings.Join(psArgs, ",") + `);$result=$LASTEXITCODE;if((Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLower() -ne $want){throw 'suite binary changed'};exit $result`
			executedScript += "\n" + "$ProgressPreference='SilentlyContinue';" + suiteScript
			var diagnostic []byte
			raw, diagnostic, err = p07CommandParts(ctx, root, p07Env(), nil, p07SSH(profile, p07PS(suiteScript))...)
			if len(diagnostic) > 0 {
				_ = os.WriteFile(filepath.Join(dir, label+"-stderr.txt"), diagnostic, 0600)
				t.Fatal("native suite stderr", label)
			}
		} else {
			raw, err = p07Command(ctx, source, p07Env(), nil, append([]string{actualGo}, checkresult.P07NativeArguments(label, actualBinary)...)...)
		}
		if e := controller.WritePrivate(filepath.Join(dir, suite.EventsFile), raw); e != nil {
			t.Fatal(e)
		}
		if err != nil {
			t.Fatal("actual native suite", label, err)
		}
		cases, err := checkresult.ValidateEvents(bytes.NewReader(raw), checkresult.P07NativeSuiteRegistry(label))
		if err != nil {
			t.Fatal("closed native suite", label, err)
		}
		suite.Argv = append([]string{actualGo}, checkresult.P07NativeArguments(label, actualBinary)...)
		suite.Cases = cases[pkg]
		sort.Strings(suite.Cases)
		suite.EventsSHA256 = p07Digest(raw)
		if afterHash, _ := p07FileDigest(binary); afterHash != hash {
			t.Fatal("native suite binary changed")
		}
		report.Suites[label] = suite
	}
	report.ScriptSHA256 = p07Digest([]byte(executedScript))
	if e := os.WriteFile(filepath.Join(dir, "remote.ps1"), []byte(executedScript), 0600); e != nil {
		t.Fatal(e)
	}
	after, e := p07Sources(ctx, root)
	if e != nil {
		t.Fatal(e)
	}
	report.SourceAfter = p07MapDigest(after)
	localAfter, _ := p07FileDigest(localBinary)
	windowsAfter, _ := p07FileDigest(windowsBinary)
	if report.SourceBefore != report.SourceAfter || localAfter != report.LocalBinarySHA256 || windowsAfter != report.WindowsBinarySHA256 {
		t.Fatal("source/artifacts changed during native acceptance")
	}
	report.Passed = true
	if err := checkresult.ValidateP07NativeProof(report, wave, report.SourceBefore); err != nil {
		report.Passed = false
		t.Fatal(err)
	}
}
