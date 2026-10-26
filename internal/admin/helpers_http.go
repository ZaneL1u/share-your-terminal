package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/ZaneL1u/share-your-terminal/internal/platform"
)

// Helper key management routes. Helpers are identified by their OpenSSH
// SHA256 fingerprint in the JSON body, never in the URL.
const (
	helpersPath  = "/api/helpers"
	switchesPath = "/api/switches"
	// maxFingerprintText bounds a request fingerprint ("SHA256:" + 43 characters).
	maxFingerprintText = 64
)

// wallClock supplies helper added_at and key change record times. It is wall
// time, distinct from HTTPOptions.Clock which only meters rate limits.
var wallClock = time.Now

// helperEdit applies one validated request to a detached persisted document.
// It reports whether the document changed, or a refusal status and reason.
type helperEdit func(d *config.Document, now time.Time) (changed bool, status int, reason string)

// BindConfigApplier receives the relay's direct apply hook once. After every
// helper or switch mutation the handler pushes the committed configuration
// through it, so a disabled or deleted key loses its gateway connections at
// commit instead of at the relay's next configuration poll.
func (h *HTTP) BindConfigApplier(fn func(config.Document)) {
	if h == nil || fn == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.apply == nil && !h.closed {
		h.apply = fn
	}
}

// applyCurrent pushes the currently published configuration to the relay.
// It is called after every mutation attempt, including uncertain durability:
// the relay ignores older revisions and an unchanged helper set is a no-op.
func (h *HTTP) applyCurrent() {
	h.mu.Lock()
	fn := h.apply
	h.mu.Unlock()
	if fn != nil {
		fn(h.account.config.Snapshot().Values())
	}
}

// helpersResponse writes the closed helper DTO for the persisted document.
func (h *HTTP) helpersResponse(w http.ResponseWriter) {
	snapshot := h.account.config.Snapshot()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(platform.Helpers(snapshot.DiskValues(), h.account.config.Degraded()))
}

// refusedReason is refused with a fixed machine-readable reason. Reasons are
// only returned after the current password has been verified.
func refusedReason(w http.ResponseWriter, status int, reason string) {
	if reason == "" {
		refused(w, status)
		return
	}
	w.Header().Set("Connection", "close")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "{\"error\":\""+reason+"\"}\n")
}

// helperRequest handles every helper key and switch mutation. Like the F5
// password change, a login cookie plus CSRF token is not enough: the current
// password must be supplied and verified (403 when missing or wrong) before
// any edit is considered. The edit then goes through the configuration CAS.
func (h *HTTP) helperRequest(w http.ResponseWriter, r *http.Request, entry login, source netip.Addr) {
	var required []string
	switch {
	case r.URL.Path == helpersPath && r.Method == http.MethodPost:
		required = []string{"expected_revision", "name", "public_key"}
	case r.URL.Path == helpersPath && r.Method == http.MethodPatch:
		required = []string{"expected_revision", "fingerprint", "enabled"}
	case r.URL.Path == helpersPath && r.Method == http.MethodDelete:
		required = []string{"expected_revision", "fingerprint"}
	case r.URL.Path == switchesPath && r.Method == http.MethodPatch:
		required = []string{"expected_revision", "require_invitation", "show_helpers"}
	default:
		refused(w, 405)
		return
	}
	fields, e := readFieldSet(r, required, []string{"current_password"})
	if e != nil {
		refused(w, 400)
		return
	}
	var revision uint64
	edit, ok := parseHelperEdit(r, fields)
	if !ok || json.Unmarshal(fields["expected_revision"], &revision) != nil {
		refused(w, 400)
		return
	}
	var current string
	if raw, present := fields["current_password"]; present && json.Unmarshal(raw, &current) != nil {
		refused(w, 400)
		return
	}
	if current == "" {
		refused(w, 403)
		return
	}
	ctx := r.Context()
	if !h.charge(source) || !h.hashEnter(ctx) {
		refused(w, 429)
		return
	}
	e = h.account.hasher.Verify(ctx, entry.account.PasswordHash, current)
	<-h.hashes
	if e == nil {
		// Only failed verifications keep consuming the shared password budget,
		// so routine key management is not throttled like guessing is.
		h.refund(source)
	}
	if e != nil {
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
	status, reason := h.account.updateHelpers(ctx, entry.account, revision, edit, wallClock().UTC().Truncate(time.Second))
	h.applyCurrent()
	if status != 0 {
		refusedReason(w, status, reason)
		return
	}
	h.helpersResponse(w)
}

// parseHelperEdit decodes the typed request fields into an edit. It performs
// only shape checks; key and name validation happen after password verification.
func parseHelperEdit(r *http.Request, fields map[string]json.RawMessage) (helperEdit, bool) {
	text := func(name string, limit int) (string, bool) {
		var s string
		return s, json.Unmarshal(fields[name], &s) == nil && len(s) <= limit
	}
	flag := func(name string) (bool, bool) {
		var b bool
		return b, json.Unmarshal(fields[name], &b) == nil
	}
	if r.URL.Path == switchesPath {
		require, ok1 := flag("require_invitation")
		show, ok2 := flag("show_helpers")
		return func(d *config.Document, _ time.Time) (bool, int, string) {
			if d.Registration.RequireInvitation == require && d.Target.ShowHelpers == show {
				return false, 0, ""
			}
			d.Registration.RequireInvitation, d.Target.ShowHelpers = require, show
			return true, 0, ""
		}, ok1 && ok2
	}
	switch r.Method {
	case http.MethodPost:
		name, ok1 := text("name", 4*config.MaxHelperNameBytes)
		key, ok2 := text("public_key", maxBody)
		return func(d *config.Document, now time.Time) (bool, int, string) {
			if !config.ValidHelperName(name) {
				return false, 400, "invalid_name"
			}
			parsed, e := config.ParseHelperKey(key)
			if e != nil {
				return false, 400, "invalid_key"
			}
			for _, existing := range d.Helpers {
				if existing.Fingerprint() == parsed.Fingerprint {
					return false, 409, "duplicate"
				}
			}
			if len(d.Helpers) >= config.MaxHelpers {
				return false, 409, "limit"
			}
			d.Helpers = append(d.Helpers, config.Helper{Name: name, PublicKey: parsed.Canonical, Enabled: true, AddedAt: now})
			d.KeyChanges = config.AppendKeyChange(d.KeyChanges, config.KeyChange{Time: now, Action: config.KeyChangeAdd, Fingerprint: parsed.Fingerprint})
			return true, 0, ""
		}, ok1 && ok2
	case http.MethodPatch:
		fingerprint, ok1 := text("fingerprint", maxFingerprintText)
		enabled, ok2 := flag("enabled")
		return func(d *config.Document, now time.Time) (bool, int, string) {
			i := helperIndex(d.Helpers, fingerprint)
			if i < 0 {
				return false, 404, "not_found"
			}
			if d.Helpers[i].Enabled == enabled {
				return false, 0, ""
			}
			d.Helpers[i].Enabled = enabled
			action := config.KeyChangeDisable
			if enabled {
				action = config.KeyChangeEnable
			}
			d.KeyChanges = config.AppendKeyChange(d.KeyChanges, config.KeyChange{Time: now, Action: action, Fingerprint: fingerprint})
			return true, 0, ""
		}, ok1 && ok2
	default:
		fingerprint, ok := text("fingerprint", maxFingerprintText)
		return func(d *config.Document, now time.Time) (bool, int, string) {
			i := helperIndex(d.Helpers, fingerprint)
			if i < 0 {
				return false, 404, "not_found"
			}
			d.Helpers = append(d.Helpers[:i:i], d.Helpers[i+1:]...)
			d.KeyChanges = config.AppendKeyChange(d.KeyChanges, config.KeyChange{Time: now, Action: config.KeyChangeDelete, Fingerprint: fingerprint})
			return true, 0, ""
		}, ok
	}
}

func helperIndex(helpers []config.Helper, fingerprint string) int {
	if fingerprint == "" {
		return -1
	}
	for i, h := range helpers {
		if h.Fingerprint() == fingerprint {
			return i
		}
	}
	return -1
}

// updateHelpers runs one helper edit as a configuration CAS transaction under
// the account boundary. It returns 0 on success (including an unchanged
// document, which writes nothing) or a refusal status and reason.
func (a *Account) updateHelpers(ctx context.Context, expected config.Admin, revision uint64, edit helperEdit, now time.Time) (int, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.config.Degraded() {
		return 503, ""
	}
	s := a.config.Snapshot()
	d := s.DiskValues()
	if d.Admin != expected {
		return 401, ""
	}
	if s.Revision() != revision {
		return 409, "conflict"
	}
	changed, status, reason := edit(&d, now)
	if status != 0 || !changed {
		return status, reason
	}
	if d.Validate() != nil {
		return 400, "invalid"
	}
	if a.validateAccountPublication(d) != nil {
		return 409, "conflict"
	}
	change, e := a.config.Update(ctx, s.Revision(), s.Digest(), d)
	a.accountPublished(change, e)
	if errors.Is(e, pe.New(pe.ConfigConflict)) {
		return 409, "conflict"
	}
	if e != nil || !change.Published {
		return 503, ""
	}
	return 0, ""
}

// refund returns the token charged for a password verification that
// succeeded. The bucket never exceeds its capacity.
func (h *HTTP) refund(source netip.Addr) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if b, ok := h.sources[source]; ok {
		b.tokens = min(b.capacity, b.tokens+1)
		h.sources[source] = b
	}
}
