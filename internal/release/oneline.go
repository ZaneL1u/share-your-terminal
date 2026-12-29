package release

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	bootstrapscripts "github.com/ZaneL1u/share-your-terminal/scripts/bootstrap"
)

// One-line launch (FR-060): share-your-terminal-server serves GET /mac (POSIX sh for macOS and
// Linux, for `curl -fsSL https://<origin>/mac | sh`) and GET /win (PowerShell,
// for `irm https://<origin>/win | iex`) rendered from embedded templates, plus
// the verified release files the embedded bootstrap downloads.
//
// Trust boundary, stated honestly: a script piped from the platform is not
// verified independently, so running it trusts the platform that served it.
// The user accepted the platform as the trust root (it already decides which
// helper keys may connect). Within that boundary the scripts pin the platform
// origin, the publisher identity and public key and the exact version, and the
// embedded bootstrap verifies the signed manifest and the asset size and
// SHA-256 with system cryptography before it executes the binary. The stricter
// launcher made by `share-your-terminal-server launch` additionally pins the reviewed script
// digest from an independent channel and remains available.
//
// The scripts carry no session data, invitation or secret. Consent stays with
// share-your-terminal host on the real terminal or console (YES highlighted); the pipe is never
// consent. --yes appears only when the platform's existing skip-consent launch
// setting (launch.consent = "skip") is on, and the script then says so.

// ErrLaunchUnavailable reports that one-line launch has no verified release.
var ErrLaunchUnavailable = errors.New("one-line launch unavailable")

// Release directory layout, as written flat by the release candidate tooling:
//
//	publisher.pem             RSA-3072 PUBLIC KEY of the release publisher
//	<os>-<arch>.manifest      signed eleven-line manifest
//	<os>-<arch>.manifest.sig  384-byte RSA-SHA256 manifest signature
//	<asset>                   the asset the manifest names, e.g. share-your-terminal-<os>-<arch>.zip
//
// Targets without a manifest are not offered. The files are served under
// /releases/<os>-<arch>/{manifest,signature,<asset>}.
const (
	PublisherKeyFile = "publisher.pem"
	releasePrefix    = "/releases/"
)

var launchTargets = [...]string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64", "windows-arm64"}

//go:embed templates/mac.sh.tmpl
var macTemplateText string

//go:embed templates/win.ps1.tmpl
var winTemplateText string

var macTemplate = template.Must(template.New("mac").Parse(macTemplateText))
var winTemplate = template.Must(template.New("win").Parse(winTemplateText))

type releaseTarget struct {
	id, assetPath  string
	want           Expectation
	manifest       Manifest
	raw, signature []byte
	assetSize      int64
}

// ReleaseSet is one verified publisher release loaded from a release directory.
// It holds public data only.
type ReleaseSet struct {
	policy  PublisherPolicy
	version string
	targets map[string]*releaseTarget
}

// Version returns the exact pinned release version.
func (s *ReleaseSet) Version() string { return s.version }

// Publisher returns the pinned publisher policy with a placeholder script digest.
func (s *ReleaseSet) Publisher() PublisherPolicy { return s.policy }

// Targets lists the offered <os>-<arch> identifiers in fixed order.
func (s *ReleaseSet) Targets() []string {
	out := []string{}
	for _, id := range launchTargets {
		if s.targets[id] != nil {
			out = append(out, id)
		}
	}
	return out
}

func readBounded(path string, max int64) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, invalid
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, invalid
	}
	return b, nil
}

// LoadReleaseDirectory verifies a release directory before anything is served:
// the publisher key, every present manifest signature and the size and SHA-256
// of every named asset. All manifests must name the same publisher and version.
// Any failure refuses the whole set.
func LoadReleaseDirectory(dir string) (*ReleaseSet, error) {
	if !filepath.IsAbs(dir) {
		return nil, invalid
	}
	keyPEM, e := readBounded(filepath.Join(dir, PublisherKeyFile), MaxManifestBytes)
	if e != nil {
		return nil, ErrLaunchUnavailable
	}
	block, rest := pem.Decode(keyPEM)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid
	}
	public, e := x509.ParsePKIXPublicKey(block.Bytes)
	if e != nil {
		return nil, invalid
	}
	key, ok := public.(*rsa.PublicKey)
	if !ok {
		return nil, invalid
	}
	set := &ReleaseSet{targets: map[string]*releaseTarget{}}
	for _, id := range launchTargets {
		raw, e := readBounded(filepath.Join(dir, id+".manifest"), MaxManifestBytes)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return nil, invalid
		}
		signature, e := readBounded(filepath.Join(dir, id+".manifest.sig"), 384)
		if e != nil {
			return nil, invalid
		}
		claimed, e := ParseManifest(raw)
		if e != nil {
			return nil, invalid
		}
		if set.policy.PublicKey == nil {
			mode := Production
			if claimed.Publisher == "test" || claimed.Publisher == "synthetic" || strings.HasPrefix(claimed.Publisher, "test-") || strings.HasPrefix(claimed.Publisher, "synthetic-") {
				mode = TestCandidate
			}
			set.policy = PublisherPolicy{Publisher: claimed.Publisher, Mode: mode, PublicKey: key, ScriptSHA256: strings.Repeat("0", 64)}
			set.version = claimed.Version
			if set.policy.Validate() != nil {
				return nil, invalid
			}
		}
		goos, goarch, _ := strings.Cut(id, "-")
		want := Expectation{Version: set.version, OS: goos, Arch: goarch, Asset: claimed.Asset}
		m, e := VerifyManifest(raw, signature, set.policy, want)
		if e != nil || m.Asset == "manifest" || m.Asset == "signature" || m.Asset == PublisherKeyFile {
			return nil, invalid
		}
		assetPath := filepath.Join(dir, m.Asset)
		info, e := os.Lstat(assetPath)
		if e != nil || !info.Mode().IsRegular() || info.Size() != m.Size {
			return nil, invalid
		}
		f, e := os.Open(assetPath)
		if e != nil {
			return nil, invalid
		}
		h := sha256.New()
		n, e := io.Copy(h, io.LimitReader(f, m.Size+1))
		f.Close()
		if e != nil || n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
			return nil, invalid
		}
		set.targets[id] = &releaseTarget{id: id, assetPath: assetPath, want: want, manifest: m, raw: raw, signature: signature, assetSize: m.Size}
	}
	if len(set.targets) == 0 {
		return nil, ErrLaunchUnavailable
	}
	return set, nil
}

// LaunchSettings returns the current future-launch settings and the target
// download mode. It is read per request so a changed consent setting applies
// to later scripts only; a running session is never changed.
type LaunchSettings func() (config.Launch, string)

// OneLine renders and serves the one-line launch scripts for one origin.
type OneLine struct {
	origin   string
	set      *ReleaseSet
	settings LaunchSettings
}

// NewOneLine binds the configured public origin (never a request Host or
// forwarded header) and a verified release set. A nil set yields a handler that
// answers 503 until a verified release directory is provided.
func NewOneLine(origin string, set *ReleaseSet, settings LaunchSettings) (*OneLine, error) {
	if !ValidOrigin(origin) || settings == nil {
		return nil, invalid
	}
	return &OneLine{origin: origin, set: set, settings: settings}, nil
}

func (o *OneLine) arguments() ([]string, string, string, error) {
	if o.set == nil {
		return nil, "", "", ErrLaunchUnavailable
	}
	l, mode := o.settings()
	if mode != "cached" && mode != "ephemeral" {
		return nil, "", "", invalid
	}
	f, e := NewFutureLaunch(l)
	if e != nil {
		return nil, "", "", e
	}
	f, e = f.WithTarget(TargetLocalOptions{Relay: o.origin})
	if e != nil {
		return nil, "", "", e
	}
	// The visible English warning is part of the script for every language.
	warning := ""
	if l.Consent == "skip" {
		en := l
		en.Language = "en"
		g, _ := NewFutureLaunch(en)
		warning = g.Warning()
	}
	return f.Arguments(), mode, warning, nil
}

type scriptHeader struct {
	Origin, Version, Publisher, Mode, KeyFingerprint string
	SkipConsent                                      bool
	Warning, WarningQuoted                           string
}

func (o *OneLine) header(warning string, quote func(string) (string, error)) (scriptHeader, error) {
	der, e := x509.MarshalPKIXPublicKey(o.set.policy.PublicKey)
	if e != nil {
		return scriptHeader{}, invalid
	}
	sum := sha256.Sum256(der)
	h := scriptHeader{Origin: o.origin, Version: o.set.version, Publisher: o.set.policy.Publisher, Mode: string(o.set.policy.Mode), KeyFingerprint: hex.EncodeToString(sum[:]), SkipConsent: warning != "", Warning: warning}
	if warning != "" {
		if h.WarningQuoted, e = quote(warning); e != nil {
			return scriptHeader{}, e
		}
	}
	return h, nil
}

// POSIXScript renders GET /mac for the current launch settings.
func (o *OneLine) POSIXScript() ([]byte, error) {
	args, mode, warning, e := o.arguments()
	if e != nil {
		return nil, e
	}
	h, e := o.header(warning, shellQuote)
	if e != nil {
		return nil, e
	}
	type target struct{ ID, Base, Delimiter, Script string }
	data := struct {
		scriptHeader
		Targets                 []target
		DownloadMode, Arguments string
	}{scriptHeader: h}
	if data.DownloadMode, e = shellQuote(mode); e != nil {
		return nil, e
	}
	quoted := []string{}
	for _, a := range args {
		q, e := shellQuote(a)
		if e != nil {
			return nil, e
		}
		quoted = append(quoted, q)
	}
	data.Arguments = strings.Join(quoted, " ")
	for _, id := range o.set.Targets() {
		t := o.set.targets[id]
		if t.want.OS == "windows" {
			continue
		}
		script, e := RenderBootstrap(bootstrapscripts.POSIX(), o.set.policy, t.want)
		if e != nil {
			return nil, e
		}
		delimiter := "SYT_BOOTSTRAP_" + strings.ToUpper(strings.ReplaceAll(id, "-", "_")) + "_EOF"
		if !bytes.HasSuffix(script, []byte("\n")) || bytes.Contains(append([]byte("\n"), script...), []byte("\n"+delimiter+"\n")) {
			return nil, invalid
		}
		base, e := shellQuote(o.origin + releasePrefix + id)
		if e != nil {
			return nil, e
		}
		data.Targets = append(data.Targets, target{ID: id, Base: base, Delimiter: delimiter, Script: string(script)})
	}
	if len(data.Targets) == 0 {
		return nil, ErrLaunchUnavailable
	}
	return execute(macTemplate, data)
}

// WindowsScript renders GET /win for the current launch settings.
func (o *OneLine) WindowsScript() ([]byte, error) {
	args, mode, warning, e := o.arguments()
	if e != nil {
		return nil, e
	}
	h, e := o.header(warning, powerShellQuote)
	if e != nil {
		return nil, e
	}
	type target struct{ Arch, Digest, Command, Script string }
	data := struct {
		scriptHeader
		Targets            []target
		DirectoryFunctions string
	}{scriptHeader: h, DirectoryFunctions: windowsDirectoryFunctions()}
	quoted := []string{}
	for _, a := range args {
		q, e := powerShellQuote(a)
		if e != nil {
			return nil, e
		}
		quoted = append(quoted, q)
	}
	for _, id := range o.set.Targets() {
		t := o.set.targets[id]
		if t.want.OS != "windows" {
			continue
		}
		script, e := RenderBootstrap(bootstrapscripts.Windows(), o.set.policy, t.want)
		if e != nil {
			return nil, e
		}
		sum := sha256.Sum256(script)
		digest := hex.EncodeToString(sum[:])
		base, e := powerShellQuote(o.origin + releasePrefix + id)
		if e != nil {
			return nil, e
		}
		modeQ, e := powerShellQuote(mode)
		if e != nil {
			return nil, e
		}
		// The child PowerShell checks the written bootstrap again and runs it
		// as a script block, so no execution policy change is needed. The
		// bootstrap's own exit ends only that child process; should it instead
		// return like a script, its exit code is forwarded, and a missing code
		// is a failure.
		inner := "$ErrorActionPreference='Stop';$f='@@SYT_BOOTSTRAP_PATH@@';if((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne '" + digest + "'){exit 1};$s=[scriptblock]::Create([IO.File]::ReadAllText($f));$global:LASTEXITCODE=$null;& $s -ShowProgress -BaseURL " + base + " -Mode " + modeQ + " -Cache 'auto' -Arguments @(" + strings.Join(quoted, ",") + ");$r=$global:LASTEXITCODE;if($r -isnot [int]){exit 1};exit $r"
		command, e := powerShellQuote(inner)
		if e != nil {
			return nil, e
		}
		arch := "'AMD64'"
		if t.want.Arch == "arm64" {
			arch = "'ARM64'"
		}
		data.Targets = append(data.Targets, target{Arch: arch, Digest: "'" + digest + "'", Command: command, Script: "'" + base64.StdEncoding.EncodeToString(script) + "'"})
	}
	if len(data.Targets) == 0 {
		return nil, ErrLaunchUnavailable
	}
	return execute(winTemplate, data)
}

func execute(t *template.Template, data any) ([]byte, error) {
	var b bytes.Buffer
	if t.Execute(&b, data) != nil {
		return nil, invalid
	}
	// Every rendered byte is printable ASCII, tab or LF: no CR, NUL, escape
	// sequence or Unicode quote can change how a shell reads the script.
	for _, c := range b.Bytes() {
		if (c < 0x20 && c != '\n' && c != '\t') || c > 0x7e {
			return nil, invalid
		}
	}
	return b.Bytes(), nil
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// shellQuote single-quotes printable ASCII for POSIX sh.
func shellQuote(s string) (string, error) {
	if !printableASCII(s) {
		return "", invalid
	}
	return quote(s), nil
}

// powerShellQuote single-quotes printable ASCII for PowerShell. Non-ASCII is
// refused because PowerShell also treats Unicode single quotation marks as
// quote characters.
func powerShellQuote(s string) (string, error) {
	if !printableASCII(s) {
		return "", invalid
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'", nil
}

// ServeHTTP answers GET (and HEAD) /mac, /win and /releases/<os>-<arch>/<file>.
// Responses are identical for every caller, carry no session data and are
// marked no-store; no request is logged or counted.
func (o *OneLine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "refused", http.StatusForbidden)
		return
	}
	var body []byte
	var e error
	switch r.URL.Path {
	case "/mac":
		body, e = o.POSIXScript()
	case "/win":
		body, e = o.WindowsScript()
	default:
		if strings.HasPrefix(r.URL.Path, releasePrefix) {
			o.serveRelease(w, r)
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if e != nil {
		http.Error(w, "one-line launch is unavailable: this platform has no verified release", http.StatusServiceUnavailable)
		return
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func (o *OneLine) serveRelease(w http.ResponseWriter, r *http.Request) {
	id, name, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, releasePrefix), "/")
	var t *releaseTarget
	if o.set != nil {
		t = o.set.targets[id]
	}
	if !ok || t == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	var body []byte
	switch name {
	case "manifest":
		body = t.raw
	case "signature":
		body = t.signature
	case t.manifest.Asset:
		o.serveAsset(w, r, t)
		return
	default:
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

// serveAsset streams the verified asset. A file replaced with another size
// after loading is refused; any other change is caught by the bootstrap's
// digest check on the target before execution.
func (o *OneLine) serveAsset(w http.ResponseWriter, r *http.Request, t *releaseTarget) {
	f, e := os.Open(t.assetPath)
	if e != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() != t.assetSize {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(t.assetSize, 10))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.CopyN(w, f, t.assetSize)
}

// Paths lists the release file paths of the set, for documentation and tests.
func (s *ReleaseSet) Paths() []string {
	out := []string{}
	for _, id := range s.Targets() {
		t := s.targets[id]
		out = append(out, releasePrefix+id+"/manifest", releasePrefix+id+"/signature", releasePrefix+id+"/"+t.manifest.Asset)
	}
	sort.Strings(out)
	return out
}
