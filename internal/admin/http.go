package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
)

const cookieName = "__Secure-syt-admin"
const cookiePath = "/api/"
const maxBody = 64 << 10
const maxHeaders = 8 << 10

// HTTPOptions bounds process-local management resources. Zero fields select
// implementation defaults; these limits never expire target authorization.
// Clock supplies monotonic rate accounting, not HTTP socket deadlines.
type HTTPOptions struct {
	Clock                                         lifecycle.Clock
	MaxRequests, MaxHashes, MaxLogins, MaxSources int
	AttemptsPerMinute                             int
	RequestTimeout                                time.Duration
}

type login struct {
	csrf    [32]byte
	account config.Admin
	seq     uint64
}
type bucket struct {
	tokens   float64
	capacity float64
	at       time.Time
}

// HTTP is the production verified-transport management handler. Its sole account writer
// is config.Service. Login tokens are held only as digests in bounded memory;
// neither cookies nor rate state are persisted or emitted in diagnostics.
// Use Account.Reload/Recover for later configuration assembly so publication
// shares the login boundary. Arbitrary direct Service updates are not serialized
// with token creation; published snapshots are nevertheless rechecked on use.
type HTTP struct {
	account        *Account
	started        config.Document
	configuredRate bool
	opts           HTTPOptions
	origin, host   string
	policy         *config.TransportPolicy
	mu             sync.Mutex
	active         config.Admin
	logins         map[[32]byte]login
	loginSeq       uint64
	sources        map[netip.Addr]bucket
	connections    map[net.Conn]struct{}
	requests       int
	closed         bool
	authority      *relay.Authority
	apply          func(config.Document)
	used           bool
	hashes         chan struct{}
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	totpPending    *totpPending
	totpUsed       totpReplay
}

// NewHTTP freezes the common direct-TLS or one-hop proxy peer policy.
// Origin and authority derive only from the configured public HTTPS origin.
func NewHTTP(a *Account, o HTTPOptions) (*HTTP, error) {
	if a == nil || a.config == nil {
		return nil, ErrAccount
	}
	d := a.config.Snapshot().Values()
	if d.Validate() != nil {
		return nil, ErrAccount
	}
	policy, e := config.NewTransportPolicy(d)
	if e != nil {
		return nil, ErrAccount
	}
	origin := strings.TrimSuffix(d.Server.PublicURL, "/")
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.Host == "" {
		return nil, ErrAccount
	}
	if o.Clock == nil {
		o.Clock = lifecycle.RealClock{}
	}
	if o.MaxRequests == 0 {
		o.MaxRequests = 32
	}
	if o.MaxHashes == 0 {
		o.MaxHashes = 2
	}
	if o.MaxLogins == 0 {
		o.MaxLogins = 64
	}
	if o.MaxSources == 0 {
		o.MaxSources = 256
	}
	configuredRate := o.AttemptsPerMinute == 0
	if o.AttemptsPerMinute == 0 {
		o.AttemptsPerMinute = int(d.Limits.MaxLoginAttemptsPerMinutePerSource)
	}
	if o.RequestTimeout == 0 {
		o.RequestTimeout = 15 * time.Second
	}
	if o.MaxRequests < 1 || o.MaxRequests > 1024 || o.MaxHashes < 1 || o.MaxHashes > 2 || o.MaxLogins < 1 || o.MaxLogins > 65536 || o.MaxSources < 1 || o.MaxSources > 65536 || o.AttemptsPerMinute < 1 || o.AttemptsPerMinute > 65536 || o.RequestTimeout < time.Millisecond || o.RequestTimeout > time.Minute {
		return nil, ErrAccount
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &HTTP{account: a, started: d, configuredRate: configuredRate, opts: o, policy: policy, origin: origin, host: u.Host, active: a.config.Snapshot().DiskValues().Admin, logins: make(map[[32]byte]login), sources: make(map[netip.Addr]bucket), connections: make(map[net.Conn]struct{}), hashes: make(chan struct{}, o.MaxHashes), ctx: ctx, cancel: cancel}, nil
}

// Server supplies bounded non-streaming deadlines and silent diagnostics. A
// shared relay server must route this handler with equivalent header limits and
// preserve its own streaming policy; these deadlines are for admin-only HTTP.
func (h *HTTP) Server() *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: h.opts.RequestTimeout, WriteTimeout: h.opts.RequestTimeout, IdleTimeout: 30 * time.Second, MaxHeaderBytes: maxHeaders, ConnState: h.connectionState, ErrorLog: log.New(io.Discard, "", 0)}
}

// connectionState caps even pre-header TLS/HTTP sockets, where no handler
// request lease exists yet. Rejected sockets never enter the bounded map.
// Server is admin-only; a shared relay owner must supply its own socket budget.
func (h *HTTP) connectionState(c net.Conn, state http.ConnState) {
	h.mu.Lock()
	reject := false
	switch state {
	case http.StateNew:
		if h.closed || len(h.connections) >= h.opts.MaxRequests {
			reject = true
		} else {
			h.connections[c] = struct{}{}
		}
	case http.StateClosed, http.StateHijacked:
		delete(h.connections, c)
	}
	h.mu.Unlock()
	if reject {
		_ = c.Close()
	}
}

// Close cancels admitted operations, joins them, and drops memory credentials.
// The owner must separately close the HTTP listener/server to stop socket work.
func (h *HTTP) Close() {
	h.mu.Lock()
	h.closed = true
	h.cancel()
	h.mu.Unlock()
	h.wg.Wait()
	h.mu.Lock()
	clear(h.logins)
	clear(h.sources)
	h.clearPendingLocked()
	h.mu.Unlock()
}
func refused(w http.ResponseWriter, status int) {
	w.Header().Set("Connection", "close")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "{\"error\":\"refused\"}\n")
}
func (h *HTTP) enter() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.used = true
	if h.closed || h.requests >= h.opts.MaxRequests {
		return false
	}
	h.requests++
	h.wg.Add(1)
	return true
}
func (h *HTTP) leave() { h.mu.Lock(); h.requests--; h.mu.Unlock(); h.wg.Done() }
func (h *HTTP) refreshLocked() config.Admin {
	a := h.account.config.Snapshot().DiskValues().Admin
	if a != h.active {
		clear(h.logins)
		h.clearPendingLocked()
		h.active = a
	}
	return a
}
func (h *HTTP) charge(source netip.Addr) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.opts.Clock.Now()
	cap := float64(h.opts.AttemptsPerMinute)
	configured := float64(h.account.config.Snapshot().Values().Limits.MaxLoginAttemptsPerMinutePerSource)
	if h.configuredRate {
		cap = configured
	}
	for key, b := range h.sources {
		if now.Sub(b.at) >= time.Minute {
			delete(h.sources, key)
		}
	}
	b, ok := h.sources[source]
	if !ok {
		if len(h.sources) >= h.opts.MaxSources {
			h.evictSourceLocked(now)
		}
		b = bucket{tokens: cap, capacity: cap, at: now}
	}
	if b.capacity != cap {
		b.tokens = math.Max(0, b.tokens+cap-b.capacity)
		b.capacity = cap
	}
	elapsed := now.Sub(b.at)
	if elapsed < 0 {
		return false
	}
	b.tokens = math.Min(cap, b.tokens+elapsed.Seconds()*cap/60)
	b.at = now
	allowed := b.tokens >= 1
	if allowed {
		b.tokens--
	}
	h.sources[source] = b
	return allowed
}

// evictSourceLocked frees one slot for a new source instead of refusing it, so
// many attacker addresses cannot lock the administrator out. It drops the
// bucket closest to full: forgetting it loses the least rate-limit state.
// Hash concurrency still bounds total guessing work.
func (h *HTTP) evictSourceLocked(now time.Time) {
	var victim netip.Addr
	best := -1.0
	for key, b := range h.sources {
		tokens := math.Min(b.capacity, b.tokens+now.Sub(b.at).Seconds()*b.capacity/60)
		if tokens > best {
			victim, best = key, tokens
		}
	}
	delete(h.sources, victim)
}
func (h *HTTP) hashEnter(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case h.hashes <- struct{}{}:
		return true
	default:
		return false
	}
}
func sourceOf(r *http.Request) (netip.Addr, bool) {
	host, port, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil || port == "" {
		return netip.Addr{}, false
	}
	ap, e := netip.ParseAddrPort(net.JoinHostPort(host, port))
	if e != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}
func strictToken(s string) bool {
	if len(s) != 43 {
		return false
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return e == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == s
}
func singleHeader(r *http.Request, key, value string) bool {
	v := r.Header.Values(key)
	return len(v) == 1 && v[0] == value
}
func headerOK(r *http.Request) bool {
	total, count := len(r.Host), 0
	for k, vs := range r.Header {
		for _, v := range vs {
			count++
			total += len(k) + len(v) + 4
			if total > maxHeaders || count > 64 {
				return false
			}
		}
		low := strings.ToLower(k)
		if low == "authorization" {
			return false
		}
	}
	return total <= maxHeaders
}

// ServeHTTP uses exact routes with no URL token, alias, query or escaped path.
// POST login is deliberately unauthenticated. Every later mutation requires the
// login-specific CSRF token and exact configured Origin as well as the cookie.
func (h *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; font-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	source, transportErr := h.policy.Verify(r, r.Method == http.MethodGet)
	if transportErr != nil || r.Host != h.host || !headerOK(r) {
		refused(w, 403)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		refused(w, 403)
		return
	}
	if r.RequestURI != r.URL.Path || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		// No embedded asset has an escaped or alternate spelling, so the asset
		// namespace reports it absent; every other route keeps the 403 refusal.
		if assetNamespace(r.URL.Path) {
			refused(w, 404)
		} else {
			refused(w, 403)
		}
		return
	}
	public := assetPath(r.URL.Path)
	if !public && r.URL.Path != "/api/session-status" && r.URL.Path != "/api/login" && r.URL.Path != "/api/logout" && r.URL.Path != "/api/password" && r.URL.Path != "/api/config" && r.URL.Path != "/api/config/check" && r.URL.Path != "/api/config/recover" && r.URL.Path != helpersPath && r.URL.Path != switchesPath && !totpRoute(r.URL.Path) {
		refused(w, 404)
		return
	}
	if (public || r.URL.Path == "/api/session-status") && r.Method != http.MethodGet {
		refused(w, 405)
		return
	}
	if r.Method != http.MethodPost && !((public || r.URL.Path == "/api/session-status") && r.Method == http.MethodGet) && !(r.URL.Path == "/api/config" && (r.Method == http.MethodGet || r.Method == http.MethodPatch)) && !(r.URL.Path == helpersPath && (r.Method == http.MethodGet || r.Method == http.MethodPatch || r.Method == http.MethodDelete)) && !(r.URL.Path == switchesPath && r.Method == http.MethodPatch) && !(r.URL.Path == totpPath && r.Method == http.MethodGet) {
		refused(w, 405)
		return
	}
	if (r.Method == http.MethodGet && !h.readOriginOK(r)) || (r.Method != http.MethodGet && !singleHeader(r, "Origin", h.origin)) {
		refused(w, 403)
		return
	}
	if r.Method != http.MethodGet && (!singleHeader(r, "Content-Type", "application/json") || len(r.Header.Values("Content-Encoding")) != 0) {
		refused(w, 400)
		return
	}
	if !h.enter() {
		h.mu.Lock()
		closed := h.closed
		h.mu.Unlock()
		if closed {
			refused(w, 503)
		} else {
			refused(w, 429)
		}
		return
	}
	defer h.leave()
	ctx, cancel := context.WithTimeout(r.Context(), h.opts.RequestTimeout)
	defer cancel()
	stop := lifecycle.OnCancel(h.ctx, cancel)
	defer stop()
	r = r.WithContext(ctx)
	deadline := time.Now().Add(h.opts.RequestTimeout)
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
	// net/http already owns a background socket read for bodyless requests.
	// They have no unread body to interrupt during cleanup. Expiring that
	// background read cancels the connection context and poisons later requests.
	body := &requestBody{ReadCloser: http.MaxBytesReader(w, r.Body, maxBody), complete: r.Body == nil || r.Body == http.NoBody}
	r.Body = body
	defer func() {
		// Malformed JSON may leave an unread body. Do not let net/http's final
		// body drain wait on a hostile peer after releasing our request lease.
		if !body.complete {
			_ = rc.SetReadDeadline(time.Now())
		}
		_ = r.Body.Close()
		_ = rc.SetReadDeadline(time.Time{})
		// net/http clears the write deadline after finishRequest has flushed.
		// Clearing it here would leave that actual TLS write unbounded.
	}()
	stopBody := lifecycle.OnCancel(ctx, func() {
		// Body.Close alone can wait for a stalled Read holding the body mutex.
		// Break the actual socket operation first so cancellation joins promptly.
		_ = rc.SetReadDeadline(time.Now())
		_ = rc.SetWriteDeadline(time.Now())
		_ = r.Body.Close()
	})
	defer stopBody()
	if public {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			refused(w, 400)
			return
		}
		h.serveAsset(w, r)
		return
	}
	if r.URL.Path == "/api/login" {
		if !h.charge(source) {
			refused(w, 429)
			return
		}
		h.login(w, r, source)
		return
	}
	token, entry, ok := h.authorize(r)
	if !ok {
		refused(w, 401)
		return
	}
	if r.URL.Path == "/api/session-status" {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			refused(w, 400)
			return
		}
		h.sessionResponse(w)
		return
	}
	if r.URL.Path == "/api/config" && r.Method == http.MethodGet {
		h.configResponse(w)
		return
	}
	if r.URL.Path == helpersPath && r.Method == http.MethodGet {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			refused(w, 400)
			return
		}
		h.helpersResponse(w)
		return
	}
	if r.URL.Path == totpPath && r.Method == http.MethodGet {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			refused(w, 400)
			return
		}
		h.totpResponse(w)
		return
	}
	csrf := r.Header.Values("X-CSRF-Token")
	if len(csrf) != 1 || !strictToken(csrf[0]) {
		refused(w, 403)
		return
	}
	sum := sha256.Sum256([]byte(csrf[0]))
	if subtle.ConstantTimeCompare(sum[:], entry.csrf[:]) != 1 {
		refused(w, 403)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/config") {
		h.configRequest(w, r, entry)
		return
	}
	if r.URL.Path == helpersPath || r.URL.Path == switchesPath {
		h.helperRequest(w, r, entry, source)
		return
	}
	if totpRoute(r.URL.Path) {
		h.totpRequest(w, r, token, entry, source)
		return
	}
	if r.URL.Path == "/api/logout" {
		if _, e := readFields(w, r); e != nil {
			refused(w, 400)
			return
		}
		h.mu.Lock()
		h.refreshLocked()
		delete(h.logins, token)
		if h.totpPending != nil && h.totpPending.session == token {
			h.clearPendingLocked()
		}
		h.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: cookiePath, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !h.charge(source) || !h.hashEnter(ctx) {
		refused(w, 429)
		return
	}
	defer func() { <-h.hashes }()
	fields, e := readFields(w, r, "current_password", "password", "expected_revision")
	if e != nil {
		refused(w, 400)
		return
	}
	var current, password string
	var revision uint64
	if json.Unmarshal(fields["current_password"], &current) != nil || json.Unmarshal(fields["password"], &password) != nil || json.Unmarshal(fields["expected_revision"], &revision) != nil || !passwordOK(password) {
		refused(w, 400)
		return
	}
	// A stolen login cookie alone must not be able to take over the account.
	if e := h.account.hasher.Verify(ctx, entry.account.PasswordHash, current); e != nil {
		status := 403
		if errors.Is(e, ErrBusy) {
			status = 429
		}
		if ctx.Err() != nil {
			status = 503
		}
		refused(w, status)
		return
	}
	change, e := h.account.updatePassword(ctx, entry.account, revision, password)
	if e != nil {
		status := 503
		if errors.Is(e, pe.New(pe.ConfigConflict)) {
			status = 409
		}
		if errors.Is(e, ErrAccount) {
			status = 401
		}
		if errors.Is(e, ErrBusy) {
			status = 429
		}
		refused(w, status)
		return
	}
	if !change.Published || !change.AccountChanged {
		refused(w, 503)
		return
	}
	h.mu.Lock()
	h.refreshLocked()
	h.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: cookiePath, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}
func (h *HTTP) authorize(r *http.Request) ([32]byte, login, bool) {
	var zero [32]byte
	if len(r.Header.Values("Cookie")) != 1 {
		return zero, login{}, false
	}
	cookies := r.CookiesNamed(cookieName)
	if len(cookies) != 1 || !strictToken(cookies[0].Value) {
		return zero, login{}, false
	}
	sum := sha256.Sum256([]byte(cookies[0].Value))
	h.mu.Lock()
	defer h.mu.Unlock()
	active := h.refreshLocked()
	entry, ok := h.logins[sum]
	return sum, entry, ok && entry.account == active
}

// login checks the password and, when TOTP is enabled, a code in the same
// request. Every attempt was already charged to the source budget; a wrong
// password and a wrong or replayed code are the same 401. Only a request with
// no code at all against an enabled TOTP is told code_required (no factor is
// evaluated, so its token is refunded).
func (h *HTTP) login(w http.ResponseWriter, r *http.Request, source netip.Addr) {
	if !h.hashEnter(r.Context()) {
		refused(w, 429)
		return
	}
	defer func() { <-h.hashes }()
	fields, e := readFieldSet(r, []string{"password"}, []string{"code"})
	var password, code string
	if e != nil || json.Unmarshal(fields["password"], &password) != nil {
		refused(w, 400)
		return
	}
	raw, hasCode := fields["code"]
	if hasCode && (json.Unmarshal(raw, &code) != nil || len(code) > 64) {
		refused(w, 400)
		return
	}
	snapshot := h.account.config.Snapshot().DiskValues().Admin
	if snapshot.TOTPSecret != "" && !hasCode {
		h.refund(source)
		refusedReason(w, 401, "code_required")
		return
	}
	if e := h.account.hasher.Verify(r.Context(), snapshot.PasswordHash, password); e != nil {
		status := 401
		if errors.Is(e, ErrBusy) {
			status = 429
		}
		if r.Context().Err() != nil {
			status = 503
		}
		refused(w, status)
		return
	}
	token, e := RandomPassword()
	if e != nil {
		refused(w, 503)
		return
	}
	csrf, e := RandomPassword()
	if e != nil {
		refused(w, 503)
		return
	}
	// Account.Reset/Claim/Reload/Recover/password update all take this boundary.
	// Never hold it while hashing: a concurrent durable change must win over an
	// old in-flight verification rather than wait for its login publication.
	status := func() int {
		h.account.mu.Lock()
		defer h.account.mu.Unlock()
		h.mu.Lock()
		defer h.mu.Unlock()
		if r.Context().Err() != nil || h.closed {
			return 503
		}
		if h.refreshLocked() != snapshot {
			return 401
		}
		if !h.loginTOTPLocked(snapshot, code) {
			return 401
		}
		// A full table drops the oldest login rather than refusing everyone.
		if len(h.logins) >= h.opts.MaxLogins {
			var oldest [32]byte
			first := true
			for key, l := range h.logins {
				if first || l.seq < h.logins[oldest].seq {
					oldest, first = key, false
				}
			}
			delete(h.logins, oldest)
		}
		h.loginSeq++
		h.logins[sha256.Sum256([]byte(token))] = login{sha256.Sum256([]byte(csrf)), snapshot, h.loginSeq}
		return 0
	}()
	if status != 0 {
		refused(w, status)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: cookiePath, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		CSRF string `json:"csrf_token"`
	}{csrf})
}

// readFields parses the small closed flat schemas without building arbitrary
// nested JSON objects. Exact key spelling, presence and duplicates are checked
// before typed values are decoded; null, trailing values and unknown keys fail.
func readFields(w http.ResponseWriter, r *http.Request, required ...string) (map[string]json.RawMessage, error) {
	return readFieldSet(r, required, nil)
}

// readFieldSet is readFields with additional optional keys. Absent optional
// keys are simply missing from the result; every required key must be present.
func readFieldSet(r *http.Request, required, optional []string) (map[string]json.RawMessage, error) {
	raw, e := io.ReadAll(r.Body)
	if e != nil || !utf8.Valid(raw) {
		return nil, ErrAccount
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	first, e := d.Token()
	if e != nil || first != json.Delim('{') {
		return nil, ErrAccount
	}
	fields := make(map[string]json.RawMessage, len(required))
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return nil, ErrAccount
		}
		name, ok := key.(string)
		if !ok {
			return nil, ErrAccount
		}
		allowed := false
		for _, f := range append(append([]string{}, required...), optional...) {
			if name == f {
				allowed = true
			}
		}
		if !allowed {
			return nil, ErrAccount
		}
		if _, exists := fields[name]; exists {
			return nil, ErrAccount
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil || string(raw) == "null" {
			return nil, ErrAccount
		}
		fields[name] = raw
	}
	last, e := d.Token()
	if e != nil || last != json.Delim('}') {
		return nil, ErrAccount
	}
	for _, f := range required {
		if _, ok := fields[f]; !ok {
			return nil, ErrAccount
		}
	}
	var extra json.RawMessage
	if d.Decode(&extra) != io.EOF {
		return nil, ErrAccount
	}
	return fields, nil
}

// requestBody records EOF on the reading handler only. Cancellation can Close
// concurrently but never reads this field. Do not interrupt net/http's idle
// background read after EOF: that would cancel the reusable connection context.
type requestBody struct {
	io.ReadCloser
	complete bool
}

func (b *requestBody) Read(p []byte) (int, error) {
	n, e := b.ReadCloser.Read(p)
	if e == io.EOF {
		b.complete = true
	}
	return n, e
}
