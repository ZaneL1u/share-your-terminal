package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	result "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

type p07SourceFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
}

func p07Source(root string) ([]p07SourceFile, string, string, error) {
	if inventory, explicit, e := result.FrozenSourceFromEnvironment(root, os.Environ()); explicit {
		if e != nil {
			return nil, "", "", result.ErrFrozenContext
		}
		files := []p07SourceFile{}
		var native strings.Builder
		for _, f := range inventory {
			files = append(files, p07SourceFile{f.Path, f.SHA256, f.Mode})
			native.WriteString(f.Path + "\x00" + f.SHA256 + "\n")
		}
		raw, e := json.Marshal(files)
		return files, result.PS7Digest(raw), result.PS7Digest([]byte(native.String())), e
	}

	raw, e := exec.Command("git", "-C", root, "ls-files", "-c", "-o", "--exclude-standard", "-z").Output()
	if e != nil {
		return nil, "", "", e
	}
	paths := map[string]bool{}
	for _, path := range strings.Split(string(raw), "\x00") {
		if path != "" && !strings.HasPrefix(path, ".git/") {
			paths[path] = true
		}
	}
	names := []string{}
	for path := range paths {
		names = append(names, path)
	}
	sort.Strings(names)
	files := []p07SourceFile{}
	var native strings.Builder
	for _, path := range names {
		if filepath.IsAbs(path) || strings.Contains(path, "..") {
			return nil, "", "", errors.New("P07 invalid source path")
		}
		info, e := os.Lstat(filepath.Join(root, path))
		if e != nil || !info.Mode().IsRegular() || info.Size() > 16<<20 {
			return nil, "", "", errors.New("P07 source unavailable")
		}
		b, e := os.ReadFile(filepath.Join(root, path))
		if e != nil {
			return nil, "", "", e
		}
		hash := result.PS7Digest(b)
		files = append(files, p07SourceFile{path, hash, uint32(info.Mode().Perm())})
		native.WriteString(path + "\x00" + hash + "\n")
	}
	raw, e = json.Marshal(files)
	return files, result.PS7Digest(raw), result.PS7Digest([]byte(native.String())), e
}
func p07ChildEnv(output, wave string) ([]string, error) {
	contract, _, e := result.FrozenSettings(os.Environ())
	if e != nil {
		return nil, e
	}
	fixed := map[string]string{"SA_VERIFY_OUTPUT_DIR": output, "SA_VERIFY_WAVE_ID": wave, "WAVE_ID": wave, "SYT_P07_NATIVE_ACCEPTANCE": "1", "SYT_P07_BROWSER_ACCEPTANCE": "1"}
	env := []string{}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if _, ok := fixed[key]; !ok && !strings.HasPrefix(strings.ToUpper(key), "SA_FROZEN_") {
			env = append(env, entry)
		}
	}
	for key, value := range fixed {
		env = append(env, key+"="+value)
	}
	return append(env, contract...), nil
}
func p07PrivateRead(path string) ([]byte, error) {
	return controller.ReadPrivateEvidence(path)
}
func p07One(pattern string) (string, error) {
	paths, e := filepath.Glob(pattern)
	if e != nil || len(paths) != 1 {
		return "", errors.New("P07 current invocation proof absent or duplicate")
	}
	return paths[0], nil
}

// p07Write writes bounded evidence rather than a small protected credential.
// A full source manifest is larger than the 64 KiB protected-file limit.
func p07Write(path string, b []byte) error {
	return controller.WritePrivateEvidence(path, b)
}
func executeP07Registry(ctx context.Context) (map[string][]string, error) {
	root, e := os.Getwd()
	if e != nil {
		return nil, e
	}
	parent, wave := os.Getenv("SA_VERIFY_OUTPUT_DIR"), os.Getenv("SA_VERIFY_WAVE_ID")
	if !filepath.IsAbs(parent) || !regexp.MustCompile(`^[A-Za-z0-9_.-]{1,80}$`).MatchString(wave) {
		return nil, errors.New("P07 requires official current-wave output and identity")
	}
	if e = controller.CheckDirectory(parent); e != nil { // SDK parents may be 0755; only fresh owned children must be private.
		info, statErr := os.Lstat(parent)
		if statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("P07 output parent unavailable")
		}
	}
	dir, e := os.MkdirTemp(parent, "p07-checker-")
	if e != nil {
		return nil, e
	}
	if e = controller.CheckDirectory(dir); e != nil {
		return nil, e
	}
	var nonce [12]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	wave = wave + "-" + hex.EncodeToString(nonce[:])
	files, before, nativeSource, e := p07Source(root)
	if e != nil {
		return nil, e
	}
	manifest, _ := json.Marshal(files)
	if e = p07Write(filepath.Join(dir, "source.json"), manifest); e != nil {
		return nil, e
	}
	out := map[string][]string{}
	registry := result.P07Registry()
	for index, pkg := range []string{result.IntegrationPackage, result.AdminE2EPackage} {
		child := filepath.Join(dir, fmt.Sprintf("child-%d", index))
		if e = os.Mkdir(child, 0700); e != nil {
			return nil, e
		}
		childWave := fmt.Sprintf("%s-%d", wave, index)
		binary := filepath.Join(dir, fmt.Sprintf("package-%d.test", index))
		build := exec.CommandContext(ctx, "go", "test", "-c", "-race", "-o", binary, pkg)
		build.Stderr = os.Stderr
		if e = build.Run(); e != nil {
			return nil, errors.New("P07 current-source test build failed")
		}
		contents, e := os.ReadFile(binary)
		if e != nil {
			return nil, e
		}
		binaryHash := result.PS7Digest(contents)
		names := append([]string(nil), registry[pkg]...)
		sort.Strings(names)
		args := []string{"tool", "test2json", "-t", "-p", pkg, binary, "-test.v=test2json", "-test.count=1", "-test.timeout=10m", "-test.run=^(" + strings.Join(names, "|") + ")$"}
		command := exec.CommandContext(ctx, "go", args...)
		// Compiled testing binaries need the package cwd supplied by go test.
		// Keep this closed over the two registry packages; helpers resolve repo
		// paths and embedded driver fixtures relative to their package directory.
		switch pkg {
		case result.IntegrationPackage:
			command.Dir = filepath.Join(root, "tests", "integration")
		case result.AdminE2EPackage:
			command.Dir = filepath.Join(root, "tests", "e2e", "admin")
		default:
			return nil, errors.New("P07 unsupported execution package")
		}
		command.Env, e = p07ChildEnv(child, childWave)
		if e != nil {
			return nil, e
		}
		command.Stderr = os.Stderr
		pipe, e := command.StdoutPipe()
		if e != nil {
			return nil, e
		}
		events, e := os.OpenFile(filepath.Join(child, "events.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return nil, e
		}
		if e = command.Start(); e != nil {
			events.Close()
			return nil, e
		}
		cases, validation := result.ValidateEvents(io.TeeReader(io.LimitReader(pipe, 64<<20), events), map[string][]string{pkg: registry[pkg]})
		_, drain := io.Copy(io.Discard, pipe)
		wait := command.Wait()
		closed := events.Close()
		if e = errors.Join(validation, drain, wait, closed); e != nil {
			return nil, e
		}
		afterBinary, e := os.ReadFile(binary)
		if e != nil || result.PS7Digest(afterBinary) != binaryHash {
			return nil, errors.New("P07 candidate test binary changed")
		}
		proof := struct {
			Argv         []string `json:"argv"`
			Wave         string   `json:"wave"`
			SourceSHA256 string   `json:"source_sha256"`
			BinarySHA256 string   `json:"binary_sha256"`
		}{append([]string{"go"}, args...), childWave, before, binaryHash}
		raw, _ := json.Marshal(proof)
		if e = p07Write(filepath.Join(child, "invocation.json"), raw); e != nil {
			return nil, e
		}
		if pkg == result.IntegrationPackage {
			e = validateP07NativeFiles(root, child, childWave, nativeSource)
			if e == nil {
				e = validateP07ContainerFile(child, childWave, nativeSource)
			}
		} else {
			e = validateP07BrowserFiles(root, child, childWave)
		}
		if e != nil {
			return nil, e
		}
		out[pkg] = cases[pkg]
	}
	_, after, _, e := p07Source(root)
	if e != nil || before != after {
		return nil, errors.New("P07 authored source/modes changed")
	}
	return out, result.Validate(result.Result{SchemaVersion: 1, Phase: "P07", Passed: true, Cases: out}, "P07")
}
func validateP07NativeFiles(root, child, wave, source string) error {
	path, e := p07One(filepath.Join(child, "p07-account-*", "report.json"))
	if e != nil {
		return e
	}
	raw, e := p07PrivateRead(path)
	if e != nil {
		return e
	}
	p, e := result.DecodeP07NativeProof(raw)
	if e != nil {
		return e
	}
	if e = result.ValidateP07NativeProof(p, wave, source); e != nil {
		return e
	}
	common, e := exec.Command("git", "rev-parse", "--path-format=absolute", "--git-common-dir").Output()
	if e != nil {
		return e
	}
	profile, _, e := (config.OSStore{}).Read(filepath.Join(strings.TrimSpace(string(common)), "native-validation", "hosts.json"))
	if e != nil || result.PS7Digest(profile) != p.ProfileSHA256 {
		return errors.New("P07 current protected native host binding missing")
	}
	dir := filepath.Dir(path)
	for _, spec := range []struct{ file, osName string }{{"local-events.jsonl", "darwin"}, {"windows-output.jsonl", "windows"}} {
		events, e := p07PrivateRead(filepath.Join(dir, spec.file))
		if e != nil {
			return e
		}
		if spec.osName == "windows" {
			lines := bytes.SplitN(events, []byte("\n"), 2)
			if len(lines) != 2 || !bytes.HasPrefix(lines[0], []byte("P07_REMOTE_META=")) {
				return errors.New("P07 Windows native metadata missing")
			}
			var meta struct {
				OSVersion    string `json:"os_version"`
				GoSHA256     string `json:"go_sha256"`
				BinarySHA256 string `json:"binary_sha256"`
			}
			if p07ClosedDecode(bytes.TrimSpace(bytes.TrimPrefix(lines[0], []byte("P07_REMOTE_META="))), &meta) != nil || meta.OSVersion != p.WindowsOSVersion || meta.GoSHA256 != p.WindowsGoSHA256 || meta.BinarySHA256 != p.WindowsBinarySHA256 {
				return errors.New("P07 Windows toolchain binding mismatch")
			}
			events = lines[1]
		}
		required := result.P07EndpointCases(spec.osName)
		rootName, _, _ := strings.Cut(required[0], "/")
		cases, e := result.ValidateEvents(bytes.NewReader(events), map[string][]string{result.AdminPackage: {rootName}})
		if e != nil || !reflect.DeepEqual(cases[result.AdminPackage], required) {
			return errors.New("P07 endpoint native events incomplete")
		}
	}
	for _, spec := range []struct{ file, hash string }{{"admin-local.test", p.LocalBinarySHA256}, {"admin-windows.test.exe", p.WindowsBinarySHA256}, {"remote.ps1", p.ScriptSHA256}} {
		raw, e := os.ReadFile(filepath.Join(dir, spec.file))
		if e != nil || result.PS7Digest(raw) != spec.hash {
			return errors.New("P07 native candidate binding mismatch")
		}
	}
	for label, suite := range p.Suites {
		events, e := p07PrivateRead(filepath.Join(dir, suite.EventsFile))
		if e != nil || result.PS7Digest(events) != suite.EventsSHA256 {
			return errors.New("P07 native suite events missing or changed")
		}
		cases, e := result.ValidateEvents(bytes.NewReader(events), result.P07NativeSuiteRegistry(label))
		if e != nil || !reflect.DeepEqual(cases[suite.Package], suite.Cases) {
			return errors.New("P07 native suite events not closed")
		}
		binary, e := os.ReadFile(filepath.Join(dir, suite.BinaryFile))
		if e != nil || result.PS7Digest(binary) != suite.BinarySHA256 {
			return errors.New("P07 native suite binary changed")
		}
	}
	return nil
}

type p07ContainerProof struct {
	Wave            string   `json:"wave"`
	Owner           string   `json:"owner"`
	Source          string   `json:"source_sha256"`
	ImageID         string   `json:"image_id"`
	ImageBytes      int64    `json:"image_bytes"`
	UpgradeImageID  string   `json:"upgrade_image_id"`
	DaemonVersion   string   `json:"daemon_version"`
	DaemonOS        string   `json:"daemon_os"`
	DaemonArch      string   `json:"daemon_arch"`
	Passed          bool     `json:"passed"`
	Limitations     []string `json:"limitations"`
	BinaryBytes     int64    `json:"binary_bytes"`
	RootFSGzipBytes int64    `json:"rootfs_gzip_bytes"`
	BudgetPassed    bool     `json:"compressed_40mib_budget_passed"`
}

func p07ClosedDecode(raw []byte, v any) error { return result.DecodeP07Evidence(raw, v) }

func validateP07ContainerProof(raw []byte, wave, source string) error {
	var p p07ContainerProof
	if e := p07ClosedDecode(raw, &p); e != nil {
		return e
	}
	if p.Wave != wave || wave == "" || p.Source != source || !p.Passed || !strings.HasPrefix(p.Owner, "syt-p07-") || p.DaemonOS != "linux" || (p.DaemonArch != "arm64" && p.DaemonArch != "amd64") || p.DaemonVersion == "" || !p07ImageID(p.ImageID) || !p07ImageID(p.UpgradeImageID) || p.ImageID == p.UpgradeImageID || p.ImageBytes <= 0 || p.BinaryBytes <= 0 || p.RootFSGzipBytes <= 0 || p.BudgetPassed != (p.RootFSGzipBytes <= 40<<20) || len(p.Limitations) == 0 {
		return errors.New("P07 fresh complete Linux container proof missing")
	}
	return nil
}
func p07ImageID(s string) bool {
	return len(s) == 71 && strings.HasPrefix(s, "sha256:") && p07Hex(s[7:])
}
func p07Hex(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && strings.ToLower(s) == s
}
func validateP07ContainerFile(child, wave, source string) error {
	path, e := p07One(filepath.Join(child, "p07-container-*", "report.json"))
	if e != nil {
		return e
	}
	raw, e := p07PrivateRead(path)
	if e != nil {
		return e
	}
	return validateP07ContainerProof(raw, wave, source)
}

type p07BrowserHandle struct {
	Origin        string `json:"origin"`
	PID           int    `json:"pid"`
	Nonce         string `json:"nonce"`
	Source        string `json:"source_hash"`
	Binary        string `json:"binary_hash"`
	ControlSocket string `json:"control_socket"`
	Wave          string `json:"wave_id"`
}
type p07BrowserProof struct {
	Schema  int               `json:"schema_version"`
	Mode    string            `json:"mode"`
	Passed  bool              `json:"passed"`
	Nonce   string            `json:"nonce"`
	Source  string            `json:"source_hash"`
	Binary  string            `json:"binary_hash"`
	PID     int               `json:"pid"`
	Wave    string            `json:"wave_id"`
	SpaceID int               `json:"space_id"`
	Cases   map[string]bool   `json:"cases"`
	Assets  map[string]string `json:"asset_hashes"`
	Reason  string            `json:"reason,omitempty"`
}

var p07BrowserCases = []string{"tls", "login", "unauthenticated", "csrf", "cross_origin", "empty", "dynamic", "traffic", "stale", "reconnect", "privacy", "storage", "selection_copy", "keyboard", "config", "password", "poll_stop", "responsive", "mobile_scroll", "timeout_stale"}

// p07AdminAssetRoutes lists the admin routes a browser proof must hash: "/"
// plus /assets/<name> for every regular file of the checkout's committed
// build in internal/admin/assets/dist/assets. Names are content hashed, so
// the set is read from the tree instead of being fixed here.
func p07AdminAssetRoutes(root string) ([]string, error) {
	dist := filepath.Join(root, "internal", "admin", "assets", "dist")
	if info, e := os.Stat(filepath.Join(dist, "index.html")); e != nil || !info.Mode().IsRegular() {
		return nil, errors.New("P07 browser admin build missing")
	}
	entries, e := os.ReadDir(filepath.Join(dist, "assets"))
	if e != nil {
		return nil, errors.New("P07 browser admin build missing")
	}
	routes := []string{"/"}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			return nil, errors.New("P07 browser admin build invalid")
		}
		routes = append(routes, "/assets/"+entry.Name())
	}
	if len(routes) < 3 {
		return nil, errors.New("P07 browser admin build missing")
	}
	return routes, nil
}

func validateP07BrowserProof(raw, handle []byte, wave string, routes []string) error {
	var p p07BrowserProof
	var h p07BrowserHandle
	if e := p07ClosedDecode(raw, &p); e != nil {
		return e
	}
	if e := p07ClosedDecode(handle, &h); e != nil {
		return e
	}
	if p.Schema != 1 || p.Mode != "live" || !p.Passed || p.Reason != "" || h.Wave != wave || p.Wave != wave || wave == "" || p.Nonce != h.Nonce || len(p.Nonce) < 16 || p.PID != h.PID || p.PID <= 0 || p.Source != h.Source || !p07Hex(p.Source) || p.Binary != h.Binary || !p07Hex(p.Binary) || p.SpaceID <= 0 || !strings.HasPrefix(h.Origin, "https://127.0.0.1:") || !filepath.IsAbs(h.ControlSocket) || len(p.Cases) != len(p07BrowserCases) || len(routes) == 0 || len(p.Assets) != len(routes) {
		return errors.New("P07 fresh live browser proof missing")
	}
	for _, name := range p07BrowserCases {
		if !p.Cases[name] {
			return errors.New("P07 browser required case missing")
		}
	}
	for _, name := range routes {
		if !p07Hex(p.Assets[name]) {
			return errors.New("P07 browser served asset proof missing")
		}
	}
	return nil
}
func validateP07BrowserFiles(root, child, wave string) error {
	dir := filepath.Join(child, "p07-admin-browser")
	raw, e := p07PrivateRead(filepath.Join(dir, "browser-result.json"))
	if e != nil {
		return e
	}
	handle, e := p07PrivateRead(filepath.Join(dir, "fixture-handle.json"))
	if e != nil {
		return e
	}
	routes, e := p07AdminAssetRoutes(root)
	if e != nil {
		return e
	}
	if e := validateP07BrowserProof(raw, handle, wave, routes); e != nil {
		return e
	}
	var proof p07BrowserProof
	if e := json.Unmarshal(raw, &proof); e != nil {
		return e
	}
	source, e := p07BrowserSource(root)
	if e != nil || proof.Source != source {
		return errors.New("P07 browser stale source")
	}
	return nil
}

// Match the production fixture's complete authored server/UI source boundary.
func p07BrowserSource(root string) (string, error) {
	names := []string{}
	for _, dir := range []string{"cmd/syt-server", "internal", "tests/e2e/admin"} {
		if e := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if !d.IsDir() {
				for _, ext := range []string{".go", ".js", ".mjs", ".css", ".html"} {
					if strings.HasSuffix(path, ext) {
						names = append(names, path)
						break
					}
				}
			}
			return nil
		}); e != nil {
			return "", e
		}
	}
	for _, name := range []string{"go.mod", "go.sum", "package.json", "package-lock.json"} {
		names = append(names, filepath.Join(root, name))
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, name := range names {
		raw, e := os.ReadFile(name)
		if e != nil {
			return "", e
		}
		relative, e := filepath.Rel(root, name)
		if e != nil {
			return "", e
		}
		fmt.Fprintln(&b, relative)
		b.Write(raw)
	}
	return result.PS7Digest(b.Bytes()), nil
}
