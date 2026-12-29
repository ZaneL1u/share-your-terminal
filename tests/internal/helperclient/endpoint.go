// Package helperclient is a test-only helper SSH client. It reproduces what a
// helper's standard OpenSSH does with the one line a target prints,
// `ssh -J HOST[:PORT] SESSION-ID`: authenticate to the platform gateway with
// the registered helper key, open a direct-tcpip channel to SESSION-ID:22 and
// run the end-to-end inner SSH over it with the same key. The gateway host key
// is pinned and the inner host is accepted only with a host certificate from
// the platform CA whose principal is the session ID, exactly as the helper's
// one-time known_hosts lines require.
//
// The package deliberately does not import product parsing code: it is an
// independent oracle for the documented formats.
package helperclient

import (
	"bytes"
	"errors"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// ErrFormat reports a helper command or known_hosts document that does not
// have the documented shape.
var ErrFormat = errors.New("helperclient: unexpected format")

// sessionID is the documented session ID shape: either prefix and ten lowercase
// base32 symbols without i, l, o and u.
var sessionID = regexp.MustCompile(`^(share-your-terminal|syt)-[0-9a-hjkmnp-tv-z]{10}$`)

// ValidSessionID reports whether s has the documented session ID shape.
func ValidSessionID(s string) bool { return sessionID.MatchString(s) }

// Endpoint is what one helper command line names.
type Endpoint struct {
	// Jump is the -J argument exactly as printed (HOST or HOST:PORT).
	Jump string
	// Gateway is the dialable gateway address (host:port, port 22 by default).
	Gateway string
	// SessionID is the routable session ID; it is not a secret.
	SessionID string
}

// ParseCommand parses exactly one target command line, without its trailing
// newline: `ssh -J HOST[:PORT] SESSION-ID`. Anything else is refused.
func ParseCommand(line string) (Endpoint, error) {
	f := strings.Split(line, " ")
	if len(f) != 4 || f[0] != "ssh" || f[1] != "-J" || !ValidSessionID(f[3]) || f[2] == "" {
		return Endpoint{}, ErrFormat
	}
	gateway, e := jumpAddress(f[2])
	if e != nil {
		return Endpoint{}, e
	}
	return Endpoint{Jump: f[2], Gateway: gateway, SessionID: f[3]}, nil
}

// jumpAddress follows OpenSSH's -J parsing for the forms a target prints:
// HOST, HOST:PORT, [V6] and [V6]:PORT. No user@ part is ever printed.
func jumpAddress(s string) (string, error) {
	if strings.ContainsAny(s, "@/ \t") {
		return "", ErrFormat
	}
	host, port := s, "22"
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			return "", ErrFormat
		}
		host = s[1:end]
		switch rest := s[end+1:]; {
		case rest == "":
		case strings.HasPrefix(rest, ":"):
			port = rest[1:]
		default:
			return "", ErrFormat
		}
		if net.ParseIP(host) == nil {
			return "", ErrFormat
		}
	case strings.Count(s, ":") == 1:
		host, port, _ = strings.Cut(s, ":")
	case strings.Contains(s, ":"):
		// An unbracketed IPv6 literal is ambiguous to OpenSSH's -J.
		return "", ErrFormat
	}
	n, e := strconv.ParseUint(port, 10, 16)
	if host == "" || e != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return "", ErrFormat
	}
	return net.JoinHostPort(host, port), nil
}

// KnownHosts is the helper's one-time known_hosts configuration published at
// /ssh/known_hosts: the platform host CA for every session ID and the
// gateway's own host key.
type KnownHosts struct {
	// Pattern is the @cert-authority host pattern ("syt-*").
	Pattern string
	// HostCA signs target host certificates.
	HostCA ssh.PublicKey
	// GatewayHost is the known_hosts host field for the gateway, for example
	// "relay.example" or "[127.0.0.1]:2222".
	GatewayHost string
	// GatewayKey is the gateway's pinned host key.
	GatewayKey ssh.PublicKey
}

// ParseKnownHosts accepts exactly the two documented lines: a
// "@cert-authority PATTERN KEY" line, then one plain "HOST KEY" line.
func ParseKnownHosts(b []byte) (KnownHosts, error) {
	var k KnownHosts
	if len(b) == 0 || b[len(b)-1] != '\n' || bytes.Count(b, []byte("\n")) != 2 || bytes.Contains(b, []byte("\r")) {
		return k, ErrFormat
	}
	marker, hosts, key, comment, rest, e := ssh.ParseKnownHosts(b)
	if e != nil || marker != "cert-authority" || (len(hosts) != 1 && strings.Join(hosts, ",") != "share-your-terminal-*,syt-*") || comment != "" {
		return k, ErrFormat
	}
	k.Pattern, k.HostCA = strings.Join(hosts, ","), key
	marker, hosts, key, comment, rest, e = ssh.ParseKnownHosts(rest)
	if e != nil || marker != "" || len(hosts) != 1 || comment != "" || len(bytes.TrimSpace(rest)) != 0 {
		return KnownHosts{}, ErrFormat
	}
	k.GatewayHost, k.GatewayKey = hosts[0], key
	if strings.Contains(k.Pattern, "!") || strings.HasPrefix(k.GatewayHost, "|") {
		return KnownHosts{}, ErrFormat
	}
	return k, nil
}

// Covers reports whether these lines vouch for gateway (a dialable host:port)
// the way OpenSSH looks it up: by the normalized known_hosts host field.
func (k KnownHosts) Covers(gateway string) bool {
	return k.GatewayKey != nil && knownhosts.Normalize(gateway) == k.GatewayHost
}

// MatchesCA reports whether the CA line applies to host, using OpenSSH's
// wildcard semantics for the platform's current and legacy patterns.
func (k KnownHosts) MatchesCA(host string) bool {
	for _, pattern := range strings.Split(k.Pattern, ",") {
		if ok, e := path.Match(pattern, host); e == nil && ok && !strings.Contains(host, "/") {
			return true
		}
	}
	return false
}
