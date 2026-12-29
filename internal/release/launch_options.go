package release

import (
	"bytes"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/notice"
)

// FutureLaunch is an immutable target-local choice. It carries no grant or
// running-session handle; callers must deliberately execute it on that target.
type FutureLaunch struct {
	args    []string
	warning string
}

// NewFutureLaunch accepts only enumerated visible local launch settings. The
// retired launch.registration marker carries no policy and is ignored:
// registration policy is registration.require_invitation, which share-your-terminal host
// learns from the platform and, when on, answers with a local prompt.
func NewFutureLaunch(l config.Launch) (FutureLaunch, error) {
	if (l.Consent != "prompt" && l.Consent != "skip") || (l.Language != "auto" && l.Language != "zh-CN" && l.Language != "en") || (l.ReleaseChannel != "stable" && l.ReleaseChannel != "candidate") {
		return FutureLaunch{}, invalid
	}
	if !notice.Valid(l.NoticeZH) || !notice.Valid(l.NoticeEN) {
		return FutureLaunch{}, invalid
	}
	a := []string{"host", "--lang", l.Language, fmt.Sprint("--show-tui=", l.ShowTUI)}
	// Operator notices travel as base64url so every launcher argument stays
	// printable ASCII; syt decodes and re-validates them.
	if l.NoticeZH != "" {
		a = append(a, "--notice-zh", notice.Encode(l.NoticeZH))
	}
	if l.NoticeEN != "" {
		a = append(a, "--notice-en", notice.Encode(l.NoticeEN))
	}
	warning := ""
	if l.Consent == "skip" {
		a = append(a, "--yes")
		warning = "This visible new target process skips the consent prompt (--yes). Remote control can execute programs and read or write accessible files. Run deliberately on the target; stop it locally when finished."
		if l.Language == "zh-CN" {
			warning = "此可见的新被控进程将通过 --yes 跳过确认。主控能够执行程序并读写当前账号可访问的文件。请在被控电脑上有意执行，结束时从本机停止。"
		}
	}
	return FutureLaunch{a, warning}, nil
}

// Arguments returns detached argv for the current reviewed bootstrap handoff.
func (f FutureLaunch) Arguments() []string { return append([]string{}, f.args...) }

// Warning describes deliberate skip-consent execution on the local target.
func (f FutureLaunch) Warning() string { return f.warning }

// Launcher binds reviewed local source, exact expected release and independent
// publisher/script trust. It accepts no arbitrary parameters or trust overrides.
// Windows passes the bootstrap's Arguments parameter; Unix uses its "$@" handoff.
func (f FutureLaunch) Launcher(template []byte, source, base, cache, mode string, p PublisherPolicy, w Expectation) (string, error) {
	if len(f.args) == 0 || !bytes.Contains(template, []byte("@@VERSION@@")) || !bytes.Contains(template, []byte("@@PUBLISHER@@")) {
		return "", invalid
	}
	// The public download location and per-user automatic cache are fixed data.
	baseURL, parseErr := url.Parse(base)
	if parseErr != nil || baseURL.Scheme != "https" || baseURL.Hostname() == "" || baseURL.User != nil || baseURL.RawQuery != "" || baseURL.Fragment != "" {
		return "", invalid
	}
	if cache != "auto" || (mode != "cached" && mode != "ephemeral") || len(base) > 2048 || !strings.HasPrefix(base, "https://") || strings.ContainsAny(base, "'\"\\ \r\n\t;$`(),") {
		return "", invalid
	}
	script, e := RenderBootstrap(template, p, w)
	if e != nil {
		return "", e
	}
	line, e := TrustedLauncher(script, source, p, w.OS)
	if e != nil {
		return "", e
	}
	if w.OS == "windows" {
		if !bytes.HasPrefix(template, []byte("param(")) || !bytes.Contains(template, []byte("[string[]]$Arguments=@()")) {
			return "", invalid
		}
		parts := []string{}
		for _, a := range f.args {
			parts = append(parts, "'"+strings.ReplaceAll(a, "'", "''")+"'")
		}
		// TrustedLauncher uses & $f @args, so named binding is inside that script.
		line = strings.Replace(line, "& $f @args;", fmt.Sprintf("& $f -BaseURL '%s' -Mode '%s' -Cache 'auto' -Arguments @(%s);", base, mode, strings.Join(parts, ",")), 1)
		return line, nil
	}
	if !bytes.HasPrefix(template, []byte("#!/bin/sh\n")) || !bytes.Contains(script, []byte(`exec("$version/`+ClientName(w.Asset)+`",@args)`)) {
		return "", invalid
	}
	line += " --download " + quote(base) + " " + quote(mode) + " " + quote(cache)
	for _, a := range f.args {
		line += " " + quote(a)
	}
	return line, nil
}

// TargetLocalOptions are supplied privately on the target, outside management.
// Relay is the platform HTTPS origin; share-your-terminal host learns the SSH gateway from the
// platform after registration, so no gateway address or pin is passed.
// InvitationFile is optional and names protected local input, never invitation
// bytes in argv; without it share-your-terminal host prompts locally when the platform
// requires an invitation.
type TargetLocalOptions struct{ Relay, InvitationFile string }

// WithTarget adds the current share-your-terminal host inputs as typed local data. Every flag it
// emits is one share-your-terminal host accepts.
func (f FutureLaunch) WithTarget(o TargetLocalOptions) (FutureLaunch, error) {
	if !ValidOrigin(o.Relay) || len(f.args) == 0 {
		return FutureLaunch{}, invalid
	}
	if o.InvitationFile != "" && (!filepath.IsAbs(o.InvitationFile) || len(o.InvitationFile) > 4096 || strings.IndexFunc(o.InvitationFile, func(r rune) bool { return r < 32 || r == 127 }) >= 0) {
		return FutureLaunch{}, invalid
	}
	copy := FutureLaunch{args: f.Arguments(), warning: f.warning}
	copy.args = append(copy.args, "--relay", o.Relay)
	if o.InvitationFile != "" {
		copy.args = append(copy.args, "--invitation-file", o.InvitationFile)
	}
	return copy, nil
}

// ValidOrigin accepts an https origin with no user, path, query or fragment
// whose host and port use only [A-Za-z0-9.-] and digits. The bootstrap base
// URL grammar allows no other characters, and the restriction keeps the
// origin inert wherever a launcher embeds it. IP literals for IPv6 are refused.
func ValidOrigin(s string) bool {
	if len(s) > 2048 || !strings.HasPrefix(s, "https://") {
		return false
	}
	u, e := url.Parse(s)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || "https://"+u.Host != s {
		return false
	}
	host, port := u.Hostname(), u.Port()
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasPrefix(host, "-") || strings.Contains(host, "..") {
		return false
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	if strings.Contains(u.Host, ":") {
		if port == "" || len(port) > 5 || port[0] == '0' {
			return false
		}
		n := 0
		for _, r := range port {
			if r < '0' || r > '9' {
				return false
			}
			n = n*10 + int(r-'0')
		}
		if n < 1 || n > 65535 {
			return false
		}
	}
	return true
}
