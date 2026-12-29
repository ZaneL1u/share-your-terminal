package session

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"golang.org/x/crypto/ssh"
)

// maxKnownHostsBytes bounds the platform's public known_hosts response. The
// real document is two lines of platform public keys.
const maxKnownHostsBytes = 16 << 10

// ErrGateway rejects an unusable platform known_hosts document.
var ErrGateway = errors.New("platform SSH gateway address unavailable")

// Gateway is the platform's advertised SSH gateway. The target reads it from
// the platform's public known_hosts, so the helper command names exactly the
// host and port that helpers already trust for the gateway hop.
type Gateway struct {
	Host string
	Port uint16
}

// HelperDisplay is one helper the platform chose to show on the target (its
// show_helpers switch). It carries a display name and fingerprint only.
type HelperDisplay struct {
	Name        string
	Fingerprint string
}

// Share is the target-local helper connection information. It holds no
// secret: the session ID is routing identity and only registered helper keys
// can use it. It is shown on the local screen or stdout only and is never
// logged, persisted or sent to the platform's management API.
type Share struct {
	SessionID string
	Gateway   Gateway
	// GatewayFailed reports a completed lookup failure without exposing its cause.
	GatewayFailed bool
	// Helpers is non-empty only while the platform shows helper names.
	Helpers []HelperDisplay
}

// Command returns the one-line helper command, or "" until both the session
// ID and the gateway address are known.
func (s Share) Command() string { return HelperCommand(s.Gateway, s.SessionID) }

// HelperCommand formats `ssh -J <host> <session-id>` for gateway port 22 and
// `ssh -J <host>:<port> <session-id>` otherwise. An IPv6 literal is always
// bracketed, because OpenSSH's -J splits an unbracketed host at its first
// colon. Invalid inputs return "".
func HelperCommand(g Gateway, sessionID string) string {
	if _, ok := protocol.ResolveHelperName(sessionID); !ok || strings.ToLower(sessionID) != sessionID || g.Port == 0 || !gatewayHost(g.Host) {
		return ""
	}
	host := g.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if g.Port != 22 {
		host += ":" + strconv.Itoa(int(g.Port))
	}
	return "ssh -J " + host + " " + sessionID
}

// gatewayHost accepts an IP literal without zone or a DNS name, matching the
// platform's ssh_advertise_host validation.
func gatewayHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ParseKnownHostsGateway extracts the gateway host and port from the
// platform's helper known_hosts: exactly one host certificate authority line
// and exactly one plain line naming a single gateway host.
func ParseKnownHostsGateway(b []byte) (Gateway, error) {
	var gateway Gateway
	plain, authorities := 0, 0
	for rest := b; len(bytes.TrimSpace(rest)) > 0; {
		marker, hosts, _, _, next, e := ssh.ParseKnownHosts(rest)
		if e != nil {
			return Gateway{}, ErrGateway
		}
		rest = next
		switch marker {
		case "cert-authority":
			authorities++
		case "":
			plain++
			if len(hosts) != 1 {
				return Gateway{}, ErrGateway
			}
			if gateway, e = parseGatewayEntry(hosts[0]); e != nil {
				return Gateway{}, e
			}
		default:
			return Gateway{}, ErrGateway
		}
	}
	if plain != 1 || authorities != 1 {
		return Gateway{}, ErrGateway
	}
	return gateway, nil
}

// parseGatewayEntry reads OpenSSH's normalized form: a bare host for port 22,
// otherwise [host]:port.
func parseGatewayEntry(entry string) (Gateway, error) {
	host, port := entry, uint64(22)
	if strings.HasPrefix(entry, "[") {
		h, p, e := net.SplitHostPort(entry)
		if e != nil {
			return Gateway{}, ErrGateway
		}
		if port, e = strconv.ParseUint(p, 10, 16); e != nil || port == 0 || strconv.FormatUint(port, 10) != p {
			return Gateway{}, ErrGateway
		}
		host = h
	}
	if !gatewayHost(host) || strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return Gateway{}, ErrGateway
	}
	return Gateway{Host: host, Port: uint16(port)}, nil
}

// fetchGateway reads the platform's public known_hosts over the same
// verified TLS trust as registration. The request carries no session data.
func fetchGateway(ctx context.Context, clock lifecycle.Clock, timeout time.Duration, origin string, client *http.Client) (Gateway, error) {
	client, e := controller.VerifiedHTTPClient(client)
	if e != nil {
		return Gateway{}, ErrGateway
	}
	bounded, stop := lifecycle.WithTimeout(ctx, clock, timeout)
	defer stop()
	req, e := http.NewRequestWithContext(bounded, http.MethodGet, strings.TrimSuffix(origin, "/")+relay.KnownHostsPath, nil)
	if e != nil || req.URL.Scheme != "https" {
		return Gateway{}, ErrGateway
	}
	resp, e := client.Do(req)
	if e != nil {
		return Gateway{}, ErrGateway
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Gateway{}, ErrGateway
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, maxKnownHostsBytes+1))
	if e != nil || len(b) > maxKnownHostsBytes {
		return Gateway{}, ErrGateway
	}
	return ParseKnownHostsGateway(b)
}
