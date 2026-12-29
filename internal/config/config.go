// Package config owns bounded typed configuration and immutable effective snapshots.
// Configuration values contain infrastructure secrets and must never be logged or
// serialized into management responses. Only explicit safe DTOs may leave this package.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/ZaneL1u/share-your-terminal/internal/notice"
)

// MaxDocumentBytes bounds disk, parser and serialized update input.
const MaxDocumentBytes = 1 << 20

// Duration is a checked TOML duration string, never an implicit number of seconds.
type Duration time.Duration

// Duration returns the standard monotonic-compatible duration value.
func (d Duration) Duration() time.Duration { return time.Duration(d) }

// MarshalText encodes a duration with its unit.
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

// UnmarshalText rejects negative and overflowing durations.
func (d *Duration) UnmarshalText(b []byte) error {
	v, e := time.ParseDuration(string(b))
	if e != nil || v < 0 {
		return invalid()
	}
	*d = Duration(v)
	return nil
}

// Bytes is a checked byte count; TOML requires B, KiB, MiB or GiB suffixes.
type Bytes uint64

// MarshalText emits an unambiguous integer byte count.
func (b Bytes) MarshalText() ([]byte, error) {
	return []byte(strconv.FormatUint(uint64(b), 10) + "B"), nil
}

// UnmarshalText rejects fractions, missing units and multiplication overflow.
func (b *Bytes) UnmarshalText(raw []byte) error {
	s := string(raw)
	for _, u := range []struct {
		name string
		n    uint64
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.name) {
			v, e := strconv.ParseUint(strings.TrimSuffix(s, u.name), 10, 64)
			if e != nil || v > ^uint64(0)/u.n {
				return invalid()
			}
			*b = Bytes(v * u.n)
			return nil
		}
	}
	return invalid()
}

// Document contains only settings and explicitly permitted infrastructure/account state.
// It is a detached editable value, not a management API response.
type Document struct {
	SchemaVersion  uint64         `toml:"schema_version"`
	Revision       uint64         `toml:"revision"`
	Server         Server         `toml:"server"`
	TLS            TLS            `toml:"tls"`
	Admin          Admin          `toml:"admin"`
	Launch         Launch         `toml:"launch"`
	Session        Session        `toml:"session"`
	Access         Access         `toml:"access"`
	Limits         Limits         `toml:"limits"`
	Visibility     Visibility     `toml:"visibility"`
	TargetHistory  TargetHistory  `toml:"target_history"`
	Privacy        Privacy        `toml:"privacy"`
	TargetDownload TargetDownload `toml:"target_download"`
	Metrics        Metrics        `toml:"metrics"`
	Helpers        []Helper       `toml:"helpers"`
	Registration   Registration   `toml:"registration"`
	Target         Target         `toml:"target"`
	Infrastructure Infrastructure `toml:"infrastructure"`
	// KeyChanges is persisted as [[admin.key_changes]]. It is kept outside Admin
	// so that helper key changes are not account changes and Admin stays comparable.
	KeyChanges []KeyChange `toml:"-"`
}

// diskAdmin and diskDocument are the TOML disk shape. They place KeyChanges
// under the [admin] table while Document keeps it out of the Admin value.
type diskAdmin struct {
	Admin
	KeyChanges []KeyChange `toml:"key_changes"`
}
type diskDocument struct {
	Document
	Admin diskAdmin `toml:"admin"`
}

func toDisk(d Document) diskDocument {
	return diskDocument{Document: d, Admin: diskAdmin{Admin: d.Admin, KeyChanges: d.KeyChanges}}
}
func fromDisk(dd diskDocument) Document {
	d := dd.Document
	d.Admin = dd.Admin.Admin
	d.KeyChanges = dd.Admin.KeyChanges
	return d
}

// Server holds validated server settings.
type Server struct {
	PublicURL               string `toml:"public_url"`
	HTTPListen              string `toml:"http_listen"`
	SSHListen               string `toml:"ssh_listen"`
	SSHAdvertiseHost        string `toml:"ssh_advertise_host"`
	SSHAdvertisePort        uint16 `toml:"ssh_advertise_port"`
	GatewayHostPrivateKey   string `toml:"gateway_host_private_key"`
	RoutingTicketSigningKey string `toml:"routing_ticket_signing_key"`
}

// TLS holds validated tls settings.
type TLS struct {
	Mode              string   `toml:"mode"`
	CertificateFile   string   `toml:"certificate_file"`
	PrivateKeyFile    string   `toml:"private_key_file"`
	TrustedProxyCIDRs []string `toml:"trusted_proxy_cidrs"`
}

// Admin holds validated admin settings.
type Admin struct {
	Username         string `toml:"username"`
	PasswordHash     string `toml:"password_hash"`
	BootstrapPending bool   `toml:"bootstrap_pending"`
	AuthEpoch        uint64 `toml:"auth_epoch"`
	// TOTPSecret is optional canonical unpadded base32 (RFC 4648); empty disables TOTP.
	TOTPSecret string `toml:"totp_secret"`
}

// Launch holds validated launch settings.
type Launch struct {
	Consent  string `toml:"consent"`
	Language string `toml:"language"`
	ShowTUI  bool   `toml:"show_tui"`
	// NoticeZH / NoticeEN are the operator's one-sentence authorization notice
	// shown in the target's consent prompt for that language (for example
	// "本次仅授权 Example Assist（assist.example.com）进行远程协助"). Empty uses the
	// default wording naming the platform host. See internal/notice.
	NoticeZH string `toml:"notice_zh"`
	NoticeEN string `toml:"notice_en"`
	// Registration is the retired pre-P09 `launch.registration` marker. Earlier
	// schemas required the literal "invite"; it never expressed an operator
	// choice, so it is not mapped to registration.require_invitation. Load
	// accepts an absent key, "" or "invite" so old files still load, then
	// discards the value: it is empty in every snapshot and is omitted on write.
	// Registration policy is only registration.require_invitation (default off).
	Registration     string `toml:"registration,omitempty"`
	ReleaseChannel   string `toml:"release_channel"`
	ReleaseDirectory string `toml:"release_directory"`
}

// Session holds validated session settings.
type Session struct {
	MaxDuration                     Duration `toml:"max_duration"`
	IdleTimeout                     Duration `toml:"idle_timeout"`
	PeriodicReauthorization         bool     `toml:"periodic_reauthorization"`
	Reconnect                       bool     `toml:"reconnect"`
	HeartbeatInterval               Duration `toml:"heartbeat_interval"`
	TransportFailureTimeout         Duration `toml:"transport_failure_timeout"`
	UnauthenticatedHandshakeTimeout Duration `toml:"unauthenticated_handshake_timeout"`
}

// Access holds validated access settings.
type Access struct {
	AllowShell                  bool `toml:"allow_shell"`
	AllowExec                   bool `toml:"allow_exec"`
	AllowSFTP                   bool `toml:"allow_sftp"`
	AllowAgentForwarding        bool `toml:"allow_agent_forwarding"`
	AllowX11Forwarding          bool `toml:"allow_x11_forwarding"`
	AllowReverseForwarding      bool `toml:"allow_reverse_forwarding"`
	AllowArbitraryTCPForwarding bool `toml:"allow_arbitrary_tcp_forwarding"`
}

// Limits holds validated limits settings.
type Limits struct {
	MaxSessions                               uint64 `toml:"max_sessions"`
	MaxInvitations                            uint64 `toml:"max_invitations"`
	MaxConnectionsPerSession                  uint64 `toml:"max_connections_per_session"`
	MaxChannelsPerConnection                  uint64 `toml:"max_channels_per_connection"`
	MaxParallelTransfersPerSession            uint64 `toml:"max_parallel_transfers_per_session"`
	MaxPendingHandshakes                      uint64 `toml:"max_pending_handshakes"`
	MaxRegistrationAttemptsPerMinutePerSource uint64 `toml:"max_registration_attempts_per_minute_per_source"`
	MaxLoginAttemptsPerMinutePerSource        uint64 `toml:"max_login_attempts_per_minute_per_source"`
	RelayBufferBytes                          Bytes  `toml:"relay_buffer_bytes"`
}

// Visibility holds validated visibility settings.
type Visibility struct {
	ShowOSArch             bool `toml:"show_os_arch"`
	ShowClientVersion      bool `toml:"show_client_version"`
	ShowDeviceHostname     bool `toml:"show_device_hostname"`
	ShowNetworkAddress     bool `toml:"show_network_address"`
	ShowConnectionCommands bool `toml:"show_connection_commands"`
	ShowRoutingIdentifiers bool `toml:"show_routing_identifiers"`
}

// TargetHistory holds validated targethistory settings.
type TargetHistory struct {
	MaxEvents                uint64 `toml:"max_events"`
	MaxTotalBytes            Bytes  `toml:"max_total_bytes"`
	MaxOutputBytesPerCommand Bytes  `toml:"max_output_bytes_per_command"`
	Persist                  bool   `toml:"persist"`
}

// Privacy holds validated privacy settings.
type Privacy struct {
	AccessLogs  bool `toml:"access_logs"`
	SessionLogs bool `toml:"session_logs"`
	ContentLogs bool `toml:"content_logs"`
	Telemetry   bool `toml:"telemetry"`
}

// TargetDownload holds validated targetdownload settings.
type TargetDownload struct {
	Mode                  string `toml:"mode"`
	CacheRoot             string `toml:"cache_root"`
	VerifyBeforeReuse     bool   `toml:"verify_before_reuse"`
	KeepUnusedVersions    uint64 `toml:"keep_unused_versions"`
	ProtectActiveVersions bool   `toml:"protect_active_versions"`
}

// Metrics holds validated metrics settings.
type Metrics struct {
	SampleInterval Duration `toml:"sample_interval"`
	Scope          string   `toml:"scope"`
	RateTimebase   string   `toml:"rate_timebase"`
	HistorySamples uint64   `toml:"history_samples"`
	Persist        bool     `toml:"persist"`
}

// Defaults returns independent bounded defaults. They are implementation choices,
// not measured capacity guarantees. No account or infrastructure key is fabricated.
func Defaults() Document {
	return Document{SchemaVersion: 1,
		Server: Server{PublicURL: "https://relay.example", HTTPListen: "127.0.0.1:8080", SSHListen: "127.0.0.1:2222", SSHAdvertiseHost: "relay.example", SSHAdvertisePort: 2222},
		TLS:    TLS{Mode: "reverse_proxy", TrustedProxyCIDRs: []string{}}, Admin: Admin{Username: "admin", BootstrapPending: true},
		Launch:     Launch{Consent: "prompt", Language: "auto", ShowTUI: true, ReleaseChannel: "stable", ReleaseDirectory: "releases"},
		Session:    Session{Reconnect: true, HeartbeatInterval: Duration(20 * time.Second), TransportFailureTimeout: Duration(90 * time.Second), UnauthenticatedHandshakeTimeout: Duration(15 * time.Second)},
		Access:     Access{AllowShell: true, AllowExec: true, AllowSFTP: true},
		Limits:     Limits{MaxSessions: 256, MaxInvitations: 1024, MaxConnectionsPerSession: 8, MaxChannelsPerConnection: 16, MaxParallelTransfersPerSession: 4, MaxPendingHandshakes: 64, MaxRegistrationAttemptsPerMinutePerSource: 10, MaxLoginAttemptsPerMinutePerSource: 5, RelayBufferBytes: 256 << 20},
		Visibility: Visibility{ShowOSArch: true, ShowClientVersion: true}, TargetHistory: TargetHistory{MaxEvents: 10000, MaxTotalBytes: 32 << 20, MaxOutputBytesPerCommand: 1 << 20},
		TargetDownload: TargetDownload{Mode: "cached", CacheRoot: "auto", VerifyBeforeReuse: true, KeepUnusedVersions: 1, ProtectActiveVersions: true},
		Metrics:        Metrics{SampleInterval: Duration(2 * time.Second), Scope: "assistance_session", RateTimebase: "monotonic_elapsed", HistorySamples: 60},
		Helpers:        []Helper{}, KeyChanges: []KeyChange{}}
}

// Validate checks semantic bounds and non-overridable product invariants.
func (d Document) Validate() error {
	if d.SchemaVersion != 1 {
		return invalid()
	}
	u, e := url.Parse(d.Server.PublicURL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || !validPublicPort(u.Host) || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return invalid()
	}
	for _, addr := range []string{d.Server.HTTPListen, d.Server.SSHListen} {
		h, p, e := net.SplitHostPort(addr)
		if e != nil || !host(h, true) {
			return invalid()
		}
		n, e := strconv.ParseUint(p, 10, 16)
		if e != nil || n == 0 {
			return invalid()
		}
	}
	if !host(d.Server.SSHAdvertiseHost, false) || d.Server.SSHAdvertisePort == 0 {
		return invalid()
	}
	if !oneOf(d.TLS.Mode, "reverse_proxy", "direct") || len(d.TLS.TrustedProxyCIDRs) > 64 {
		return invalid()
	}
	for _, s := range d.TLS.TrustedProxyCIDRs {
		if _, e := netip.ParsePrefix(s); e != nil {
			return invalid()
		}
	}
	if d.TLS.Mode == "direct" && (d.TLS.CertificateFile == "" || d.TLS.PrivateKeyFile == "") {
		return invalid()
	}
	for _, s := range []string{d.Admin.Username, d.Launch.ReleaseDirectory, d.TargetDownload.CacheRoot} {
		if !safeText(s, 4096) {
			return invalid()
		}
	}
	for _, s := range []string{d.TLS.CertificateFile, d.TLS.PrivateKeyFile, d.Server.GatewayHostPrivateKey, d.Server.RoutingTicketSigningKey} {
		if len(s) > 16384 || strings.IndexByte(s, 0) >= 0 {
			return invalid()
		}
	}
	if d.Admin.AuthEpoch > uint64(1<<63-1) || !validTOTPSecret(d.Admin.TOTPSecret) {
		return invalid()
	}
	if validateHelpers(d.Helpers) != nil || validateKeyChanges(d.KeyChanges) != nil {
		return invalid()
	}
	if ca := d.Infrastructure.HostCAPrivateKey; ca != "" {
		k, e := decodeEd25519(ca)
		if e != nil {
			return invalid()
		}
		clear(k)
		if ca == d.Server.GatewayHostPrivateKey || ca == d.Server.RoutingTicketSigningKey {
			return invalid()
		}
	}
	if d.Admin.PasswordHash != "" {
		if !validHash(d.Admin.PasswordHash) {
			return invalid()
		}
	} else if !d.Admin.BootstrapPending {
		return invalid()
	}
	if !oneOf(d.Launch.Consent, "prompt", "skip") || !oneOf(d.Launch.Language, "auto", "zh-CN", "en") || !oneOf(d.Launch.Registration, "", "invite") || !oneOf(d.Launch.ReleaseChannel, "stable", "candidate") {
		return invalid()
	}
	if !notice.Valid(d.Launch.NoticeZH) || !notice.Valid(d.Launch.NoticeEN) {
		return invalid()
	}
	if d.Session.MaxDuration != 0 || d.Session.IdleTimeout != 0 || d.Session.PeriodicReauthorization || !d.Session.Reconnect {
		return invalid()
	}
	for _, v := range []Duration{d.Session.HeartbeatInterval, d.Session.TransportFailureTimeout, d.Session.UnauthenticatedHandshakeTimeout} {
		if v < Duration(time.Second) || v > Duration(10*time.Minute) {
			return invalid()
		}
	}
	if d.Session.TransportFailureTimeout <= d.Session.HeartbeatInterval {
		return invalid()
	}
	if d.Access.AllowAgentForwarding || d.Access.AllowX11Forwarding || d.Access.AllowReverseForwarding || d.Access.AllowArbitraryTCPForwarding {
		return invalid()
	}
	for _, v := range []uint64{d.Limits.MaxSessions, d.Limits.MaxInvitations, d.Limits.MaxConnectionsPerSession, d.Limits.MaxChannelsPerConnection, d.Limits.MaxParallelTransfersPerSession, d.Limits.MaxPendingHandshakes, d.Limits.MaxRegistrationAttemptsPerMinutePerSource, d.Limits.MaxLoginAttemptsPerMinutePerSource} {
		if v == 0 || v > 65536 {
			return invalid()
		}
	}
	if d.Limits.RelayBufferBytes < 1<<20 || d.Limits.RelayBufferBytes > 4<<30 {
		return invalid()
	}
	if d.Visibility.ShowConnectionCommands || d.Visibility.ShowRoutingIdentifiers || d.Privacy.AccessLogs || d.Privacy.SessionLogs || d.Privacy.ContentLogs || d.Privacy.Telemetry || d.TargetHistory.Persist || d.Metrics.Persist {
		return invalid()
	}
	if d.TargetHistory.MaxEvents == 0 || d.TargetHistory.MaxEvents > 100000 || d.TargetHistory.MaxTotalBytes == 0 || d.TargetHistory.MaxTotalBytes > 256<<20 || d.TargetHistory.MaxOutputBytesPerCommand == 0 || d.TargetHistory.MaxOutputBytesPerCommand > d.TargetHistory.MaxTotalBytes {
		return invalid()
	}
	if !oneOf(d.TargetDownload.Mode, "cached", "ephemeral") || !d.TargetDownload.VerifyBeforeReuse || !d.TargetDownload.ProtectActiveVersions || d.TargetDownload.KeepUnusedVersions > 10 {
		return invalid()
	}
	if d.Metrics.SampleInterval != Duration(2*time.Second) || d.Metrics.Scope != "assistance_session" || d.Metrics.RateTimebase != "monotonic_elapsed" || d.Metrics.HistorySamples == 0 || d.Metrics.HistorySamples > 3600 {
		return invalid()
	}
	return nil
}

// validPublicPort distinguishes an omitted port from an explicitly empty one.
// Only colons outside an IPv6 bracket pair introduce a port.
func validPublicPort(authority string) bool {
	suffix := authority
	if strings.HasPrefix(authority, "[") {
		end := strings.LastIndexByte(authority, ']')
		if end < 0 {
			return false
		}
		suffix = authority[end+1:]
	} else {
		colon := strings.IndexByte(authority, ':')
		if colon < 0 {
			return true
		}
		suffix = authority[colon:]
	}
	if suffix == "" {
		return true
	}
	if suffix[0] != ':' || len(suffix) == 1 {
		return false
	}
	port := suffix[1:]
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0
}

func oneOf(s string, vals ...string) bool {
	for _, v := range vals {
		if s == v {
			return true
		}
	}
	return false
}
func safeText(s string, n int) bool {
	return len(s) > 0 && len(s) <= n && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 }) < 0
}
func host(s string, empty bool) bool {
	if s == "" {
		return empty
	}
	if net.ParseIP(s) != nil {
		return true
	}
	if len(s) > 253 {
		return false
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

// Hash validation only bounds the Argon2id envelope. P07 owns password hashing and verification.
func validHash(s string) bool {
	if len(s) > 512 {
		return false
	}
	p := strings.Split(s, "$")
	if len(p) != 6 || p[0] != "" || p[1] != "argon2id" || p[2] != "v=19" {
		return false
	}
	var m, t, pn uint64
	if _, e := fmt.Sscanf(p[3], "m=%d,t=%d,p=%d", &m, &t, &pn); e != nil || p[3] != fmt.Sprintf("m=%d,t=%d,p=%d", m, t, pn) || m < 8192 || m > 262144 || t < 1 || t > 10 || pn < 1 || pn > 16 {
		return false
	}
	salt, e := base64.RawStdEncoding.Strict().DecodeString(p[4])
	if e != nil || len(salt) < 16 || len(salt) > 64 || base64.RawStdEncoding.EncodeToString(salt) != p[4] {
		return false
	}
	hash, e := base64.RawStdEncoding.Strict().DecodeString(p[5])
	return e == nil && len(hash) >= 16 && len(hash) <= 64 && base64.RawStdEncoding.EncodeToString(hash) == p[5]
}

// Overrides contains only explicitly present values. Caller maps are copied by Load.
type Overrides struct {
	Environment map[string]string
	CLI         map[string]string
	Switches    map[string]bool
}

// Snapshot holds immutable effective and disk values plus their independent metadata.
type Snapshot struct {
	effective Document
	disk      Document
	digest    [32]byte
	sources   map[string]string
}

// Values returns a detached effective document; callers may not persist it as an update.
func (s Snapshot) Values() Document { return clone(s.effective) }

// DiskValues returns a detached document without memory-only overrides.
func (s Snapshot) DiskValues() Document { return clone(s.disk) }

// Revision returns the persisted revision.
func (s Snapshot) Revision() uint64 { return s.disk.Revision }

// Digest returns SHA256 of the exact loaded disk bytes, not effective configuration.
func (s Snapshot) Digest() [32]byte { return s.digest }

// Source returns default, file, environment or cli without revealing a value.
func (s Snapshot) Source(field string) string {
	if v := s.sources[field]; v != "" {
		return v
	}
	return "default"
}
func clone(d Document) Document {
	d.TLS.TrustedProxyCIDRs = append([]string{}, d.TLS.TrustedProxyCIDRs...)
	d.Helpers = append([]Helper{}, d.Helpers...)
	d.KeyChanges = append([]KeyChange{}, d.KeyChanges...)
	return d
}

// Load parses a provided document. nil means no file; a non-nil empty file is invalid.
// Unknown fields and plaintext are rejected, even when higher-priority overrides exist.
func Load(data []byte, o Overrides) (Snapshot, error) {
	d := Defaults()
	sources := map[string]string{}
	if data != nil {
		if len(data) > MaxDocumentBytes || len(data) == 0 {
			return Snapshot{}, invalid()
		}
		d.SchemaVersion = 0
		dd := toDisk(d)
		if e := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&dd); e != nil {
			return Snapshot{}, invalid()
		}
		d = clone(fromDisk(dd))
		if e := normalizeTimes(&d); e != nil {
			return Snapshot{}, e
		}
		if !oneOf(d.Launch.Registration, "", "invite") {
			return Snapshot{}, invalid()
		}
		// The retired marker is validated above and then ignored; see Launch.Registration.
		d.Launch.Registration = ""
		var fields map[string]any
		if e := toml.Unmarshal(data, &fields); e != nil {
			return Snapshot{}, invalid()
		}
		markFields(sources, "", fields)
	}
	if e := d.Validate(); e != nil {
		return Snapshot{}, e
	}
	disk := clone(d)
	for _, layer := range []struct {
		values map[string]string
		env    bool
		source string
	}{{o.Environment, true, "environment"}, {o.CLI, false, "cli"}} {
		for k, v := range layer.values {
			name := k
			if layer.env {
				var known bool
				if suffix, legacy := strings.CutPrefix(k, "SYT_"); legacy {
					if _, present := layer.values[environmentPrefix+suffix]; present {
						continue
					}
					k = environmentPrefix + suffix
				}
				name, known = environmentFlag(k)
				if !known {
					continue
				}
			}
			field, e := apply(&d, name, v)
			if e != nil {
				return Snapshot{}, e
			}
			sources[field] = layer.source
		}
		if e := d.Validate(); e != nil {
			return Snapshot{}, e
		}
	}
	for k, v := range o.Switches {
		switch k {
		case "show-tui":
			d.Launch.ShowTUI = v
			sources["launch.show_tui"] = "cli"
		default:
			return Snapshot{}, invalid()
		}
	}
	if e := d.Validate(); e != nil {
		return Snapshot{}, e
	}
	return Snapshot{effective: clone(d), disk: disk, digest: sha256.Sum256(data), sources: sources}, nil
}
func markFields(dst map[string]string, prefix string, m map[string]any) {
	for k, v := range m {
		name := prefix + k
		if child, ok := v.(map[string]any); ok {
			markFields(dst, name+".", child)
		} else {
			dst[name] = "file"
		}
	}
}
func environmentFlag(k string) (string, bool) {
	switch k {
	case "SHARE_YOUR_TERMINAL_PUBLIC_URL":
		return "public-url", true
	case "SHARE_YOUR_TERMINAL_HTTP_LISTEN":
		return "http-listen", true
	case "SHARE_YOUR_TERMINAL_SSH_LISTEN":
		return "ssh-listen", true
	case "SHARE_YOUR_TERMINAL_SSH_ADVERTISE_HOST":
		return "ssh-advertise-host", true
	case "SHARE_YOUR_TERMINAL_SSH_ADVERTISE_PORT":
		return "ssh-advertise-port", true
	case "SHARE_YOUR_TERMINAL_TLS_MODE":
		return "tls-mode", true
	case "SHARE_YOUR_TERMINAL_LANG":
		return "lang", true
	case "SHARE_YOUR_TERMINAL_DOWNLOAD_MODE":
		return "download-mode", true
	case "SHARE_YOUR_TERMINAL_CACHE_DIR":
		return "cache-dir", true
	}
	return "", false
}
func apply(d *Document, k, v string) (string, error) {
	if !safeText(v, 4096) {
		return "", invalid()
	}
	switch k {
	case "public-url":
		d.Server.PublicURL = v
		return "server.public_url", nil
	case "http-listen":
		d.Server.HTTPListen = v
		return "server.http_listen", nil
	case "ssh-listen":
		d.Server.SSHListen = v
		return "server.ssh_listen", nil
	case "ssh-advertise-host":
		d.Server.SSHAdvertiseHost = v
		return "server.ssh_advertise_host", nil
	case "ssh-advertise-port":
		n, e := strconv.ParseUint(v, 10, 16)
		if e != nil {
			return "", invalid()
		}
		d.Server.SSHAdvertisePort = uint16(n)
		return "server.ssh_advertise_port", nil
	case "tls-mode":
		d.TLS.Mode = v
		return "tls.mode", nil
	case "lang":
		d.Launch.Language = v
		return "launch.language", nil
	case "download-mode":
		d.TargetDownload.Mode = v
		return "target_download.mode", nil
	case "cache-dir":
		d.TargetDownload.CacheRoot = v
		return "target_download.cache_root", nil
	}
	return "", invalid()
}

// Encode serializes a validated disk document; plaintext is not representable.
func Encode(d Document) ([]byte, error) {
	if e := d.Validate(); e != nil {
		return nil, e
	}
	b, e := toml.Marshal(toDisk(clone(d)))
	if e != nil || len(b) > MaxDocumentBytes {
		return nil, invalid()
	}
	return b, nil
}
