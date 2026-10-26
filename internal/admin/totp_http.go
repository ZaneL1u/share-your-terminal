package admin

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
)

// TOTP management routes (FR-061). Secrets and codes travel only in JSON
// bodies, never in a URL, cookie, header or error reason.
const (
	totpPath        = "/api/totp"
	totpSetupPath   = "/api/totp/setup"
	totpEnablePath  = "/api/totp/enable"
	totpDisablePath = "/api/totp/disable"
	// totpPendingWindow bounds how long a generated, unconfirmed secret is kept
	// in memory. It is an enrollment window only, never a login lifetime.
	totpPendingWindow = 10 * time.Minute
)

// totpPending is the single in-memory enrollment slot of the sole admin. It is
// bound to the login that requested it and to the account it was issued for.
type totpPending struct {
	key     []byte
	session [32]byte
	account config.Admin
	expires time.Time
}

// totpReplay remembers the latest accepted step per secret (by digest) so a
// code is never accepted twice, nor an older step after a newer one.
type totpReplay struct {
	secret [32]byte
	step   uint64
	valid  bool
}

func totpRoute(path string) bool {
	return path == totpPath || path == totpSetupPath || path == totpEnablePath || path == totpDisablePath
}

// clearPendingLocked drops the pending enrollment secret. Caller holds h.mu.
func (h *HTTP) clearPendingLocked() {
	if h.totpPending != nil {
		clear(h.totpPending.key)
		h.totpPending = nil
	}
}

// acceptTOTPLocked verifies code against key at wall time and records the
// accepted step. Caller holds h.mu, which makes check-and-record atomic.
func (h *HTTP) acceptTOTPLocked(key []byte, code string) bool {
	step, ok := totpMatch(key, code, wallClock())
	if !ok {
		return false
	}
	id := sha256.Sum256(key)
	if h.totpUsed.valid && h.totpUsed.secret == id && step <= h.totpUsed.step {
		return false
	}
	h.totpUsed = totpReplay{id, step, true}
	return true
}

// loginTOTPLocked is the second login factor. A disabled TOTP accepts any
// (ignored) code. Caller holds h.mu.
func (h *HTTP) loginTOTPLocked(account config.Admin, code string) bool {
	if account.TOTPSecret == "" {
		return true
	}
	key, ok := decodeTOTPSecret(account.TOTPSecret)
	defer clear(key)
	return ok && h.acceptTOTPLocked(key, code)
}

// totpResponse reports only whether TOTP is enabled and the CAS revision.
func (h *HTTP) totpResponse(w http.ResponseWriter) {
	snapshot := h.account.config.Snapshot()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Revision uint64 `json:"revision"`
		Enabled  bool   `json:"enabled"`
		Degraded bool   `json:"degraded"`
	}{snapshot.Revision(), snapshot.DiskValues().Admin.TOTPSecret != "", h.account.config.Degraded()})
}

// totpRequest dispatches the CSRF-checked TOTP mutations.
func (h *HTTP) totpRequest(w http.ResponseWriter, r *http.Request, token [32]byte, entry login, source netip.Addr) {
	switch r.URL.Path {
	case totpSetupPath:
		h.totpSetup(w, r, token, entry)
	case totpEnablePath:
		h.totpChange(w, r, token, entry, source, true)
	case totpDisablePath:
		h.totpChange(w, r, token, entry, source, false)
	default:
		refused(w, 405)
	}
}

// totpSetup generates a new 160-bit secret held only in memory for the
// pending window and returns it exactly once. Nothing is persisted here.
func (h *HTTP) totpSetup(w http.ResponseWriter, r *http.Request, token [32]byte, entry login) {
	if _, e := readFields(w, r); e != nil {
		refused(w, 400)
		return
	}
	if entry.account.TOTPSecret != "" {
		refusedReason(w, 409, "already_enabled")
		return
	}
	key, e := newTOTPSecret()
	if e != nil {
		refused(w, 503)
		return
	}
	secret := totpEncoding.EncodeToString(key)
	h.mu.Lock()
	if h.closed || h.refreshLocked() != entry.account {
		h.mu.Unlock()
		clear(key)
		refused(w, 401)
		return
	}
	h.clearPendingLocked()
	h.totpPending = &totpPending{key: key, session: token, account: entry.account, expires: h.opts.Clock.Now().Add(totpPendingWindow)}
	h.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}{secret, otpauthText(secret, entry.account.Username)})
}

// totpChange enables (confirming the pending secret) or disables TOTP. Both
// require the current password and a valid code; either failing is the same
// 403. Only a request where both factors pass refunds its rate token.
func (h *HTTP) totpChange(w http.ResponseWriter, r *http.Request, token [32]byte, entry login, source netip.Addr, enable bool) {
	fields, e := readFieldSet(r, []string{"expected_revision", "code"}, []string{"current_password"})
	if e != nil {
		refused(w, 400)
		return
	}
	var revision uint64
	var code, current string
	if json.Unmarshal(fields["expected_revision"], &revision) != nil || json.Unmarshal(fields["code"], &code) != nil || len(code) > 64 {
		refused(w, 400)
		return
	}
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
	var key []byte
	reason := ""
	accepted := false
	h.mu.Lock()
	if enable {
		p := h.totpPending
		switch {
		case entry.account.TOTPSecret != "":
			reason = "already_enabled"
		case p == nil || p.session != token || p.account != entry.account || !h.opts.Clock.Now().Before(p.expires):
			if p != nil && !h.opts.Clock.Now().Before(p.expires) {
				h.clearPendingLocked()
			}
			reason = "setup_expired"
		default:
			key = append([]byte(nil), p.key...)
		}
	} else {
		if entry.account.TOTPSecret == "" {
			reason = "not_enabled"
		} else {
			var ok bool
			if key, ok = decodeTOTPSecret(entry.account.TOTPSecret); !ok {
				reason = "invalid"
			}
		}
	}
	if reason == "" {
		accepted = h.acceptTOTPLocked(key, code)
	}
	h.mu.Unlock()
	if reason != "" {
		clear(key)
		refusedReason(w, 409, reason)
		return
	}
	if !accepted {
		clear(key)
		refused(w, 403)
		return
	}
	h.refund(source)
	secret := ""
	if enable {
		secret = totpEncoding.EncodeToString(key)
	}
	clear(key)
	status, reason := h.account.updateTOTP(ctx, entry.account, revision, secret)
	if status != 0 {
		refusedReason(w, status, reason)
		return
	}
	// The admin account changed: every login, including this one, is revoked.
	h.mu.Lock()
	h.clearPendingLocked()
	h.refreshLocked()
	h.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: cookiePath, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}

// updateTOTP persists the TOTP secret ("" disables) as an admin account change
// through the configuration CAS. Like a password change it advances the auth
// epoch, so every existing login is revoked at publication.
func (a *Account) updateTOTP(ctx context.Context, expected config.Admin, revision uint64, secret string) (int, string) {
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
	if d.Admin.AuthEpoch >= math.MaxInt64 {
		return 503, ""
	}
	d.Admin.TOTPSecret = secret
	d.Admin.AuthEpoch++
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
