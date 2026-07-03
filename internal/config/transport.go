package config

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// TransportPolicy authenticates one immediate transport peer. It never mutates
// TLS or RemoteAddr, and returns only a validated source for admission accounting.
type TransportPolicy struct {
	mode, origin, host string
	proxies            []netip.Prefix
}

// NewTransportPolicy freezes the deployment trust settings for this listener.
func NewTransportPolicy(d Document) (*TransportPolicy, error) { return transportPolicy(d, false) }

// NewDirectTransportPolicy is for a listener explicitly owned as real direct TLS.
// It does not infer deployment mode or ever accept forwarded identity. The
// listener owns its certificate; use NewTransportPolicy for configured servers.
func NewDirectTransportPolicy(d Document) (*TransportPolicy, error) { return transportPolicy(d, true) }

func transportPolicy(d Document, direct bool) (*TransportPolicy, error) {
	if d.Validate() != nil {
		return nil, invalid()
	}
	u, e := url.Parse(d.Server.PublicURL)
	if e != nil || !host(u.Hostname(), false) {
		return nil, invalid()
	}
	mode := d.TLS.Mode
	if direct {
		mode = "direct"
	}
	p := &TransportPolicy{mode: mode, origin: strings.TrimSuffix(d.Server.PublicURL, "/"), host: u.Host}
	for _, s := range d.TLS.TrustedProxyCIDRs {
		c, e := netip.ParsePrefix(s)
		if e != nil || c != c.Masked() || c.Addr().Zone() != "" {
			return nil, invalid()
		}
		p.proxies = append(p.proxies, c)
	}
	if p.mode == "reverse_proxy" && len(p.proxies) == 0 {
		return nil, invalid()
	}
	return p, nil
}

// Verify rejects forwarding chains, ambiguity and untrusted peers. Empty Origin
// is permitted only for native WSS; a supplied Origin must match exactly.
func (p *TransportPolicy) Verify(r *http.Request, native bool) (netip.Addr, error) {
	peer, e := netip.ParseAddrPort(r.RemoteAddr)
	if e != nil || peer.Port() == 0 || peer.Addr().Zone() != "" {
		return netip.Addr{}, invalid()
	}
	total, count := len(r.Host), 0
	for k, vs := range r.Header {
		low := strings.ToLower(k)
		for _, v := range vs {
			total += len(k) + len(v) + 4
			count++
		}
		if total > 16384 || count > 64 {
			return netip.Addr{}, invalid()
		}
		forwarding := low == "forwarded" || low == "x-real-ip" || strings.HasPrefix(low, "x-forwarded-")
		if forwarding && (p.mode == "direct" || (low != "x-forwarded-proto" && low != "x-forwarded-host" && low != "x-forwarded-for")) {
			return netip.Addr{}, invalid()
		}
	}
	origins := r.Header.Values("Origin")
	if !(native && len(origins) == 0) && (len(origins) != 1 || origins[0] != p.origin) {
		return netip.Addr{}, invalid()
	}
	if p.mode == "direct" {
		if r.TLS == nil {
			return netip.Addr{}, invalid()
		}
		return peer.Addr().Unmap(), nil
	}
	trusted := false
	for _, c := range p.proxies {
		if c.Contains(peer.Addr().Unmap()) {
			trusted = true
		}
	}
	if !trusted {
		return netip.Addr{}, invalid()
	}
	one := func(k string) (string, bool) {
		v := r.Header.Values(k)
		return func() (string, bool) {
			if len(v) != 1 || len(v[0]) == 0 || len(v[0]) > 512 || strings.ContainsAny(v[0], ", \t\r\n") {
				return "", false
			}
			return v[0], true
		}()
	}
	proto, ok := one("X-Forwarded-Proto")
	if !ok || proto != "https" {
		return netip.Addr{}, invalid()
	}
	authority, ok := one("X-Forwarded-Host")
	if !ok || authority != p.host || r.Host != p.host {
		return netip.Addr{}, invalid()
	}
	raw, ok := one("X-Forwarded-For")
	if !ok {
		return netip.Addr{}, invalid()
	}
	client, e := netip.ParseAddr(raw)
	if e != nil || client.Zone() != "" || client.Is4In6() || client.String() != raw {
		return netip.Addr{}, invalid()
	}
	return client, nil
}

// Direct reports the frozen listener policy, not the document default mode.
func (p *TransportPolicy) Direct() bool { return p.mode == "direct" }
