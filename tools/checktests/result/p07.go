package result

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const AdminE2EPackage = "github.com/ZaneL1u/share-your-terminal/tests/e2e/admin"
const AdminPackage = "github.com/ZaneL1u/share-your-terminal/internal/admin"
const ConfigPackage = "github.com/ZaneL1u/share-your-terminal/internal/config"

func P07Registry() map[string][]string {
	return map[string][]string{IntegrationPackage: {"TestP07FrozenSourceInventory", "TestP07AdminAccount", "TestP07AdminBootstrapNative", "TestP07AdminAuth", "TestP07AdminLoginAdmission", "TestP07AdminPasswordEpoch", "TestP07PasswordTransaction", "TestP07ProxyTrust", "TestP07FutureLaunchConsent", "TestP07ContainerLifecycle", "TestP07ShutdownObservation", "TestP07SessionIndependence", "TestP07HealthTransport"}, AdminE2EPackage: {"TestP07AdminDOMPrivacy"}}
}

// P07RequiredChildren prevents a root-only PASS from substituting for mandatory
// nested assertions. Resource acceptance additionally requires fresh envelopes.
func P07RequiredChildren() map[string][]string {
	return map[string][]string{
		"TestP07FrozenSourceInventory": {"archive-without-git", "git-default", "invalid-explicit-no-fallback", "closed-envelope", "source-and-paths", "immutable-source", "private-handoff", "output-and-cleanup"},
		"TestP07AdminBootstrapNative":  {"dispatcher-contract"},
		"TestP07AdminAuth":             {"closed-json-and-routes", "origin-transport-and-forwarding", "credentials-and-csrf"},
		"TestP07AdminLoginAdmission":   {"burst-success-failure-and-refill", "bounded-login-memory-and-release", "bounded-source-state-and-recovery"},
		"TestP07AdminPasswordEpoch":    {"external-reset-explicit-reload", "durable-change-and-local-reset", "write-failure-uncertain-false", "write-failure-uncertain-true"},
		"TestP07ProxyTrust":            {"untrusted-immediate-peer"},
		"TestP07FutureLaunchConsent":   {"prompt", "skip"},
		"TestP07SessionIndependence":   {"management-data-is-not-session-authority", "password-epoch-consent-and-rate-do-not-revoke", "recovery-retains-grant-and-fresh-process-drops-management-memory"},
		"TestP07ShutdownObservation":   {"observer-before-control-return", "forwarder-tcp-not-acceptance", "direct-refused-rejection", "budget-not-reset", "timeout-not-rejection", "cancel-not-rejection", "bad-tls-not-baseline", "wrong-protocol-not-rejection", "pre-unavailable-no-control", "control-failure-single-attempt", "control-start-failure"},
	}
}
func ValidateP07Subcases(cases map[string][]string, registry map[string][]string) error {
	for pkg, roots := range registry {
		for _, root := range roots {
			for _, child := range P07RequiredChildren()[root] {
				found := false
				for _, name := range cases[pkg] {
					if name == root+"/"+child {
						found = true
					}
				}
				if !found {
					return errors.New("P07 mandatory subcase missing")
				}
			}
		}
	}
	return nil
}

// P07NativeSuite is emitted only after a current frozen binary actually runs.
// EventsFile and BinaryFile are local private basenames, never remote addresses.
type P07NativeSuite struct {
	Package      string   `json:"package"`
	Argv         []string `json:"argv"`
	BinaryFile   string   `json:"binary_file"`
	BinarySHA256 string   `json:"binary_sha256"`
	EventsFile   string   `json:"events_file"`
	EventsSHA256 string   `json:"events_sha256"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	Go           string   `json:"go"`
	Elevated     bool     `json:"elevated"`
	Cases        []string `json:"cases"`
}
type P07NativeEvents struct {
	OS, Arch, Go string
	Elevated     bool
	Cases        []string
}

// P07NativeProof v2 retains the original endpoint observations and adds actual
// account/config suites. V1 is deliberately insufficient for P07 acceptance.
type P07NativeProof struct {
	SchemaVersion       int                       `json:"schema_version"`
	Wave                string                    `json:"wave"`
	SourceBefore        string                    `json:"source_before_sha256"`
	SourceAfter         string                    `json:"source_after_sha256"`
	ProfileSHA256       string                    `json:"profile_sha256"`
	ScriptSHA256        string                    `json:"script_sha256"`
	LocalBinarySHA256   string                    `json:"local_binary_sha256"`
	WindowsBinarySHA256 string                    `json:"windows_binary_sha256"`
	Local               P07NativeEvents           `json:"local"`
	Windows             P07NativeEvents           `json:"windows"`
	LocalOSVersion      string                    `json:"local_os_version"`
	WindowsOSVersion    string                    `json:"windows_os_version"`
	WindowsGoSHA256     string                    `json:"windows_go_sha256"`
	Limitations         []string                  `json:"limitations"`
	Passed              bool                      `json:"passed"`
	Suites              map[string]P07NativeSuite `json:"suites"`
}

func P07NativeSuiteRegistry(label string) map[string][]string {
	switch label {
	case "darwin-account", "windows-account":
		return map[string][]string{AdminPackage: {"TestAccountClaimRaceRestartReset"}}
	case "darwin-config":
		return map[string][]string{ConfigPackage: {"TestConcurrentCAS", "TestInterprocessLock", "TestRevisionOverflowAndPermissions"}}
	case "windows-config":
		return map[string][]string{ConfigPackage: {"TestWindowsPrivateFixtureInheritance", "TestWindowsUnsafePermissions", "TestP07OccupiedAtomicWrite"}}
	}
	return nil
}
func P07EndpointCases(osName string) []string {
	top := "TestP07BootstrapSocket"
	middle := "stale-spoof-permissions"
	if osName == "windows" {
		top = "TestP07BootstrapPipe"
		middle = "spoof-acl"
	}
	cases := []string{top, top + "/claim-once", top + "/" + middle, top + "/partial-read", top + "/cancel-cleanup"}
	if osName == "windows" {
		for _, sub := range []string{"pending-io-join", "pending-io-join/connect", "pending-io-join/read", "pending-io-join/write"} {
			cases = append(cases, top+"/"+sub)
		}
	}
	sort.Strings(cases)
	return cases
}
func DecodeP07NativeProof(raw []byte) (P07NativeProof, error) {
	var out P07NativeProof
	err := DecodeP07Evidence(raw, &out)
	return out, err
}
func DecodeP07Evidence(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > 128<<10 || CheckJSON(raw) != nil {
		return errors.New("P07 bounded closed proof missing")
	}
	if !p07Shape(raw, reflect.TypeOf(out).Elem()) {
		return errors.New("P07 required proof field absent")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(out) != nil || d.Decode(&extra) != io.EOF {
		return errors.New("P07 closed proof invalid")
	}
	return nil
}
func p07Hash(s string) bool { return regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(s) }
func ValidateP07NativeProof(p P07NativeProof, wave, source string) error {
	bad := errors.New("P07 fresh complete native proof missing")
	if p.SchemaVersion != 2 || !p.Passed || wave == "" || p.Wave != wave || !p07Hash(source) || p.SourceBefore != source || p.SourceAfter != source || p.LocalOSVersion == "" || p.WindowsOSVersion == "" || len(p.Limitations) == 0 || len(p.Suites) != 4 {
		return bad
	}
	for _, h := range []string{p.ProfileSHA256, p.ScriptSHA256, p.LocalBinarySHA256, p.WindowsBinarySHA256, p.WindowsGoSHA256} {
		if !p07Hash(h) {
			return bad
		}
	}
	for _, v := range []struct {
		event    P07NativeEvents
		os, arch string
	}{{p.Local, "darwin", "arm64"}, {p.Windows, "windows", "amd64"}} {
		actual := append([]string(nil), v.event.Cases...)
		sort.Strings(actual)
		if v.event.OS != v.os || v.event.Arch != v.arch || v.event.Go != "go1.26.10" || !reflect.DeepEqual(actual, P07EndpointCases(v.os)) {
			return bad
		}
	}
	for _, label := range []string{"darwin-account", "windows-account", "darwin-config", "windows-config"} {
		suite, ok := p.Suites[label]
		registry := P07NativeSuiteRegistry(label)
		osName, _, _ := strings.Cut(label, "-")
		arch := "arm64"
		if osName == "windows" {
			arch = "amd64"
		}
		if !ok || len(registry[suite.Package]) == 0 || suite.OS != osName || suite.Arch != arch || suite.Go != "go1.26.10" || suite.Elevated != map[string]bool{"windows": p.Windows.Elevated, "darwin": p.Local.Elevated}[osName] || !p07Hash(suite.BinarySHA256) || !p07Hash(suite.EventsSHA256) || !P07NativeArgvValid(label, suite) || !p07Basename(suite.BinaryFile) || !p07Basename(suite.EventsFile) {
			return bad
		}
		if ValidateCaseNames(map[string][]string{suite.Package: suite.Cases}, registry) != nil {
			return bad
		}
		for _, required := range P07NativeRequiredSubcases(label) {
			found := false
			for _, name := range suite.Cases {
				if name == required {
					found = true
				}
			}
			if !found {
				return bad
			}
		}
	}
	return nil
}
func p07Basename(s string) bool {
	return regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}$`).MatchString(s) && !strings.Contains(s, "..")
}
func P07NativeRequiredSubcases(label string) []string {
	if label != "windows-config" {
		return nil
	}
	out := []string{"TestWindowsPrivateFixtureInheritance/config", "TestWindowsPrivateFixtureInheritance/lock", "TestWindowsPrivateFixtureInheritance/temporary"}
	for _, kind := range []string{"directory", "file"} {
		for _, name := range []string{"broad-allow", "inherited-non-whitelisted-allow"} {
			out = append(out, "TestWindowsUnsafePermissions/"+kind+"/"+name)
		}
	}
	return out
}

// Every scalar, including false privilege flags, must have actually been emitted.
func p07Shape(raw []byte, typ reflect.Type) bool {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false
	}
	switch typ.Kind() {
	case reflect.Struct:
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return false
		}
		allowed := map[string]bool{}
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			tag := field.Tag.Get("json")
			name, options, _ := strings.Cut(tag, ",")
			if name == "" {
				name = field.Name
			}
			allowed[name] = true
			value, ok := fields[name]
			if !ok {
				if options == "omitempty" {
					continue
				}
				return false
			}
			if !p07Shape(value, field.Type) {
				return false
			}
		}
		for name := range fields {
			if !allowed[name] {
				return false
			}
		}
	case reflect.Map:
		var values map[string]json.RawMessage
		if json.Unmarshal(raw, &values) != nil {
			return false
		}
		for _, value := range values {
			if !p07Shape(value, typ.Elem()) {
				return false
			}
		}
	case reflect.Slice:
		var values []json.RawMessage
		if json.Unmarshal(raw, &values) != nil {
			return false
		}
		for _, value := range values {
			if !p07Shape(value, typ.Elem()) {
				return false
			}
		}
	}
	return true
}

// P07NativeArguments is the exact test2json suffix, shared with the producer.
func P07NativeArguments(label, binary string) []string {
	registry := P07NativeSuiteRegistry(label)
	pkg := ""
	roots := []string{}
	for name, cases := range registry {
		pkg = name
		roots = append(roots, cases...)
	}
	sort.Strings(roots)
	return []string{"tool", "test2json", "-t", "-p", pkg, binary, "-test.v=test2json", "-test.count=1", "-test.timeout=90s", "-test.run=^(" + strings.Join(roots, "|") + ")$"}
}
func P07NativeArgvValid(label string, suite P07NativeSuite) bool {
	if len(suite.Argv) != 11 {
		return false
	}
	binary := strings.ReplaceAll(suite.Argv[6], "\\", "/")
	at := strings.LastIndex(binary, "/")
	if binary[at+1:] != suite.BinaryFile {
		return false
	}
	exe := strings.ReplaceAll(suite.Argv[0], "\\", "/")
	at = strings.LastIndex(exe, "/")
	exe = exe[at+1:]
	if exe != "go" && exe != "go.exe" {
		return false
	}
	return reflect.DeepEqual(suite.Argv[1:], P07NativeArguments(label, suite.Argv[6]))
}

// FrozenContext is a development-only, bounded handoff. Short field names keep
// the complete explicit inventory inside the existing private-evidence cap.
// It is never a platform API or a source of invented Git history.
type FrozenFile struct {
	Path   string `json:"p"`
	SHA256 string `json:"h"`
	Size   int64  `json:"s"`
	Mode   uint32 `json:"m"`
}
type FrozenContext struct {
	Version   int          `json:"v"`
	Phase     string       `json:"phase"`
	Commit    string       `json:"commit"`
	Dirty     bool         `json:"dirty"`
	Source    string       `json:"source"`
	Root      string       `json:"root"`
	Inventory string       `json:"inventory"`
	Files     []FrozenFile `json:"files"`
}

var FrozenEnvironmentKeys = []string{"SA_FROZEN_FILE", "SA_FROZEN_SHA256", "SA_FROZEN_PHASE", "SA_FROZEN_COMMIT", "SA_FROZEN_DIRTY", "SA_FROZEN_SOURCE", "SA_FROZEN_ROOT", "SA_FROZEN_INVENTORY"}
var ErrFrozenContext = errors.New("frozen source context invalid")

func FrozenInventoryDigest(files []FrozenFile) string {
	b, _ := json.Marshal(files)
	return PS7Digest(b)
}
func EncodeFrozenContext(c FrozenContext) ([]byte, error) {
	raw, e := json.Marshal(c)
	if e != nil || len(raw) == 0 || len(raw) > 128<<10 {
		return nil, ErrFrozenContext
	}
	return raw, nil
}
func FrozenEnvironment(file string, raw []byte, c FrozenContext) []string {
	values := []string{file, PS7Digest(raw), c.Phase, c.Commit, fmt.Sprint(c.Dirty), c.Source, c.Root, c.Inventory}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = FrozenEnvironmentKeys[i] + "=" + v
	}
	return out
}

// FrozenSettings rejects any partial, duplicate, case-ambiguous or empty
// explicit setting. Only total absence requests the ordinary Git path.
func FrozenSettings(env []string) ([]string, bool, error) {
	values := map[string]string{}
	present := false
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		upper := strings.ToUpper(k)
		if !strings.HasPrefix(upper, "SA_FROZEN_") {
			continue
		}
		present = true
		valid := false
		for _, key := range FrozenEnvironmentKeys {
			if k == key {
				valid = true
			}
		}
		if !ok || !valid || v == "" || len(v) > 8192 || strings.ContainsAny(v, "\x00\r\n") {
			return nil, true, ErrFrozenContext
		}
		if _, exists := values[k]; exists {
			return nil, true, ErrFrozenContext
		}
		values[k] = v
	}
	if !present {
		return nil, false, nil
	}
	if len(values) != len(FrozenEnvironmentKeys) {
		return nil, true, ErrFrozenContext
	}
	out := make([]string, len(FrozenEnvironmentKeys))
	for i, k := range FrozenEnvironmentKeys {
		out[i] = k + "=" + values[k]
	}
	return out, true, nil
}
func FrozenPath(name string) bool {
	if name == "" || name == "." || path.Clean(name) != name || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\:\x00\r\n") || name == ".." || strings.HasPrefix(name, "../") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if strings.EqualFold(part, ".git") {
			return false
		}
	}
	return len(name) <= 4096
}

// Reparse information is exposed by Windows FileInfo.Sys. POSIX Sys has no
// FileAttributes field. os.SameFile below uses native file IDs on Windows.
func frozenOrdinary(info os.FileInfo) bool {
	if info == nil || info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeIrregular != 0 {
		return false
	}
	v := reflect.ValueOf(info.Sys())
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if v.IsValid() && v.Kind() == reflect.Struct {
		a := v.FieldByName("FileAttributes")
		if a.IsValid() && a.Kind() == reflect.Uint32 && a.Uint()&0x400 != 0 {
			return false
		}
	}
	return true
}

type frozenIdentity struct {
	root, handoff, parent os.FileInfo
	objects               map[string]os.FileInfo
}

var frozenIdentities = struct {
	sync.Mutex
	entries map[string]frozenIdentity
}{entries: map[string]frozenIdentity{}}

func frozenSame(a, b os.FileInfo) bool {
	if !frozenOrdinary(a) || !frozenOrdinary(b) || !os.SameFile(a, b) || a.Mode() != b.Mode() {
		return false
	}
	if a.IsDir() && b.IsDir() {
		return true
	}
	return a.Size() == b.Size() && a.ModTime() == b.ModTime()
}

func frozenSource(root string, c FrozenContext, hook func(string)) (frozenIdentity, error) {
	bad := ErrFrozenContext
	id := frozenIdentity{objects: map[string]os.FileInfo{}}
	before, e := os.Lstat(root)
	if e != nil || !before.IsDir() || !frozenOrdinary(before) {
		return id, bad
	}
	id.root = before
	pin, e := os.OpenRoot(root)
	if e != nil {
		return id, bad
	}
	defer pin.Close()
	pinned, e := pin.Stat(".")
	if e != nil || !os.SameFile(before, pinned) {
		return id, bad
	}
	before = pinned
	id.root = pinned
	allowed := map[string]bool{}
	folded := map[string]bool{}
	directories := map[string]bool{".": true}
	previous := ""
	total := int64(0)
	if len(c.Files) == 0 || len(c.Files) > 4096 {
		return id, bad
	}
	for _, file := range c.Files {
		if !FrozenPath(file.Path) || file.Path <= previous || !p07Hash(file.SHA256) || file.Size < 0 || file.Size > 16<<20 || file.Mode > 0777 {
			return id, bad
		}
		if total > 64<<20-file.Size {
			return id, bad
		}
		if folded[strings.ToLower(file.Path)] {
			return id, bad
		}
		folded[strings.ToLower(file.Path)] = true
		total += file.Size
		previous = file.Path
		allowed[file.Path] = true
		for dir := path.Dir(file.Path); dir != "."; dir = path.Dir(dir) {
			directories[dir] = true
		}
	}
	// Name-only walk checks completeness against the declared allowlist. It never
	// invents inventory entries and never reads extra or untracked file bytes.

	count, nameBytes := 0, 0
	var walk func(string) error
	walk = func(dir string) error {
		i, e := pin.Lstat(dir)
		if e != nil || !i.IsDir() || !frozenOrdinary(i) {
			return bad
		}
		f, e := pin.Open(dir)
		if e != nil {
			return bad
		}
		defer f.Close()
		fi, e := f.Stat()
		if e != nil || !os.SameFile(i, fi) {
			return bad
		}
		if prior, exists := id.objects[dir]; exists && !frozenSame(prior, fi) {
			return bad
		}
		id.objects[dir] = fi
		for {
			names, readErr := f.Readdirnames(128)
			if readErr != nil && readErr != io.EOF {
				return bad
			}
			for _, name := range names {
				count++
				nameBytes += len(name)
				if count > 8192 || nameBytes > 1<<20 {
					return bad
				}
				child := path.Join(dir, name)
				if directories[child] {
					if walk(child) != nil {
						return bad
					}
					continue
				}
				if !allowed[child] {
					if !frozenExcluded(child, c.Phase) {
						return bad
					}
					info, e := pin.Lstat(child)
					if e != nil || !info.Mode().IsRegular() || !frozenOrdinary(info) {
						return bad
					}
					id.objects[child] = info
				}
			}
			if readErr == io.EOF {
				break
			}
		}
		current, e := pin.Lstat(dir)
		if e != nil || !frozenSame(fi, current) {
			return bad
		}
		return nil
	}

	if walk(".") != nil {
		return id, bad
	}
	for _, entry := range c.Files {
		before, e := pin.Lstat(entry.Path)
		if e != nil || !before.Mode().IsRegular() || !frozenOrdinary(before) || before.Size() != entry.Size || uint32(before.Mode().Perm()) != entry.Mode {
			return id, bad
		}
		file, e := pin.Open(entry.Path)
		if e != nil {
			return id, bad
		}
		actual, e := file.Stat()
		if e != nil || !frozenSame(before, actual) {
			file.Close()
			return id, bad
		}
		before = actual
		if hook != nil {
			hook("read-before")
		}
		raw, e := io.ReadAll(io.LimitReader(file, entry.Size+1))
		after, se := file.Stat()
		closeErr := file.Close()
		current, pe := pin.Lstat(entry.Path)
		if hook != nil {
			hook("read-after")
		}
		if e != nil || se != nil || pe != nil || closeErr != nil || int64(len(raw)) != entry.Size || PS7Digest(raw) != entry.SHA256 || !frozenSame(before, after) || !frozenSame(before, current) {
			return id, bad
		}
		id.objects[entry.Path] = before
	}
	// Independently reread only authorized bytes after the consumption boundary.
	// Metadata restoration alone cannot hide an in-place content mutation.
	for _, entry := range c.Files {
		f, e := pin.Open(entry.Path)
		if e != nil {
			return id, bad
		}
		before, e := f.Stat()
		if e != nil || !frozenSame(id.objects[entry.Path], before) {
			f.Close()
			return id, bad
		}
		raw, e := io.ReadAll(io.LimitReader(f, entry.Size+1))
		after, se := f.Stat()
		ce := f.Close()
		current, pe := pin.Lstat(entry.Path)
		if e != nil || se != nil || ce != nil || pe != nil || int64(len(raw)) != entry.Size || PS7Digest(raw) != entry.SHA256 || !frozenSame(before, after) || !frozenSame(before, current) {
			return id, bad
		}
	}
	// Recheck every directory and file after the last authorized read, including
	// absolute root identity so renaming a pinned parent cannot redirect use.
	for name, info := range id.objects {
		current, e := pin.Lstat(name)
		if e != nil || !frozenSame(info, current) {
			return id, bad
		}
	}
	after, e := os.Lstat(root)
	if e != nil || !frozenSame(before, after) {
		return id, bad
	}
	count, nameBytes = 0, 0
	if walk(".") != nil {
		return id, bad
	}
	return id, nil
}

// FrozenSourceFromEnvironment validates the envelope and actual immutable
// source. Explicit failures never fall through to Git. Returned files are a
// fresh slice; the process retains identities to detect later replacement.
func FrozenSourceFromEnvironment(root string, env []string) ([]FrozenFile, bool, error) {
	settings, present, e := FrozenSettings(env)
	if e != nil || !present {
		return nil, present, e
	}
	v := map[string]string{}
	for _, s := range settings {
		k, value, _ := strings.Cut(s, "=")
		v[k] = value
	}
	file := v["SA_FROZEN_FILE"]
	canonical, e := filepath.Abs(root)
	if e != nil || canonical != root || filepath.Clean(root) != root || v["SA_FROZEN_ROOT"] != root || !filepath.IsAbs(file) || filepath.Clean(file) != file {
		return nil, true, ErrFrozenContext
	}
	if !frozenOutside(root, file) {
		return nil, true, ErrFrozenContext
	}
	parentPin, e := os.OpenRoot(filepath.Dir(file))
	if e != nil {
		return nil, true, ErrFrozenContext
	}
	defer parentPin.Close()
	parentIdentity, e := parentPin.Stat(".")
	if e != nil {
		return nil, true, ErrFrozenContext
	}
	handoffPin, e := controller.OpenPrivateInput(file)
	if e != nil {
		return nil, true, ErrFrozenContext
	}
	defer handoffPin.Close()
	handoff, e := handoffPin.Stat()
	if e != nil {
		return nil, true, ErrFrozenContext
	}
	raw, e := controller.ReadPrivateEvidence(file)
	if e != nil || PS7Digest(raw) != v["SA_FROZEN_SHA256"] {
		return nil, true, ErrFrozenContext
	}
	var c FrozenContext
	if DecodeP07Evidence(raw, &c) != nil || c.Version != 1 || !regexp.MustCompile(`^P0[2-6]$`).MatchString(c.Phase) || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(c.Commit) || !p07Hash(c.Source) || !p07Hash(c.Inventory) || c.Inventory != FrozenInventoryDigest(c.Files) || c.Root != root || c.Phase != v["SA_FROZEN_PHASE"] || c.Commit != v["SA_FROZEN_COMMIT"] || fmt.Sprint(c.Dirty) != v["SA_FROZEN_DIRTY"] || c.Source != v["SA_FROZEN_SOURCE"] || c.Inventory != v["SA_FROZEN_INVENTORY"] {
		return nil, true, ErrFrozenContext
	}
	id, e := frozenSource(root, c, nil)
	if e != nil {
		return nil, true, ErrFrozenContext
	}
	id.handoff = handoff
	id.parent = parentIdentity
	parentAfter, e := os.Lstat(filepath.Dir(file))
	if e != nil || !frozenSame(parentIdentity, parentAfter) || controller.CheckDirectory(filepath.Dir(file)) != nil {
		return nil, true, ErrFrozenContext
	}
	again, e := controller.ReadPrivateEvidence(file)
	current, se := os.Lstat(file)
	if e != nil || se != nil || !bytes.Equal(raw, again) || !frozenSame(handoff, current) {
		return nil, true, ErrFrozenContext
	}
	key := file + "\x00" + v["SA_FROZEN_SHA256"]
	frozenIdentities.Lock()
	defer frozenIdentities.Unlock()
	if prior, exists := frozenIdentities.entries[key]; exists {
		if !frozenSame(prior.root, id.root) || !frozenSame(prior.handoff, id.handoff) || !frozenSame(prior.parent, id.parent) || len(prior.objects) != len(id.objects) {
			return nil, true, ErrFrozenContext
		}
		for name, info := range prior.objects {
			if !frozenSame(info, id.objects[name]) {
				return nil, true, ErrFrozenContext
			}
		}
	} else {
		if len(frozenIdentities.entries) >= 128 {
			return nil, true, ErrFrozenContext
		}
		frozenIdentities.entries[key] = id
	}
	return append([]FrozenFile(nil), c.Files...), true, nil
}

func frozenExcluded(name, phase string) bool {
	switch phase {
	case "P02":
		return name == "docs/testing/p02-identity-relay.md" || name == "docs/testing/p02-native-macos.json" || name == "docs/testing/p02-native-windows.json"
	case "P03":
		return name == "docs/testing/p03-execution.md" || name == "docs/testing/p03-native-macos.json" || name == "docs/testing/p03-native-windows.json" || name == "docs/testing/p03-native-linux.json"
	}
	return false
}

func frozenOutside(root, file string) bool {
	if !strings.EqualFold(filepath.VolumeName(root), filepath.VolumeName(file)) {
		return filepath.IsAbs(root) && filepath.IsAbs(file)
	}
	rel, e := filepath.Rel(root, file)
	return e == nil && strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
