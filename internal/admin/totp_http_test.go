package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
)

// fixedWall pins the TOTP wall clock; advance moves it by whole steps.
type fixedWall struct{ now time.Time }

func pinWall(t *testing.T) *fixedWall {
	w := &fixedWall{time.Unix(1_800_000_000, 0)}
	wallClock = func() time.Time { return w.now }
	t.Cleanup(func() { wallClock = time.Now })
	return w
}
func (w *fixedWall) advance() { w.now = w.now.Add(totpPeriod * time.Second) }
func (w *fixedWall) code(key []byte, delta int64) string {
	step, _ := totpStep(w.now)
	return codeFor(key, uint64(int64(step)+delta))
}

type rawReply struct {
	status int
	body   string
	header http.Header
	cookie []*http.Cookie
}

// totpLogin posts a login with an optional code and returns the session on 200.
func totpLogin(t *testing.T, f httpFixture, password string, code *string) (rawReply, *helperSession) {
	t.Helper()
	body := map[string]string{"password": password}
	if code != nil {
		body["code"] = *code
	}
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", f.ts.URL+"/api/login", bytes.NewReader(raw))
	req.Header.Set("Origin", f.ts.URL)
	req.Header.Set("Content-Type", "application/json")
	res, e := f.ts.Client().Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	reply := rawReply{res.StatusCode, string(out), res.Header, res.Cookies()}
	if res.StatusCode != 200 {
		return reply, nil
	}
	var decoded struct {
		CSRF string `json:"csrf_token"`
	}
	if json.Unmarshal(out, &decoded) != nil || len(res.Cookies()) != 1 {
		t.Fatal("login reply")
	}
	return reply, &helperSession{t, f, res.Cookies()[0], decoded.CSRF}
}

// raw sends one authenticated call and keeps the response headers.
func (s *helperSession) raw(method, path string, body any) rawReply {
	s.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	r, _ := http.NewRequest(method, s.f.ts.URL+path, reader)
	r.Header.Set("Origin", s.f.ts.URL)
	r.AddCookie(s.cookie)
	if method != http.MethodGet {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", s.csrf)
	}
	res, e := s.f.ts.Client().Do(r)
	if e != nil {
		s.t.Fatal(e)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return rawReply{res.StatusCode, string(out), res.Header, res.Cookies()}
}

type totpView struct {
	Revision uint64 `json:"revision"`
	Enabled  bool   `json:"enabled"`
	Degraded bool   `json:"degraded"`
}

func (s *helperSession) totp() totpView {
	s.t.Helper()
	r := s.raw(http.MethodGet, totpPath, nil)
	d := json.NewDecoder(strings.NewReader(r.body))
	d.DisallowUnknownFields()
	var v totpView
	if r.status != 200 || d.Decode(&v) != nil {
		s.t.Fatal("GET totp", r.status, r.body)
	}
	return v
}

type setupReply struct {
	Secret string `json:"secret"`
	URI    string `json:"otpauth_uri"`
}

func (s *helperSession) setup() (setupReply, []byte) {
	s.t.Helper()
	r := s.raw(http.MethodPost, totpSetupPath, map[string]any{})
	d := json.NewDecoder(strings.NewReader(r.body))
	d.DisallowUnknownFields()
	var v setupReply
	if r.status != 200 || d.Decode(&v) != nil {
		s.t.Fatal("setup", r.status, r.body)
	}
	if r.header.Get("Cache-Control") != "no-store" || len(r.cookie) != 0 {
		s.t.Fatal("setup response must be no-store without cookies")
	}
	key, ok := decodeTOTPSecret(v.Secret)
	if !ok || len(key) != 20 || !strings.Contains(v.URI, "secret="+v.Secret) {
		s.t.Fatal("setup secret", v)
	}
	return v, key
}

func (s *helperSession) change(path, password, code string) rawReply {
	s.t.Helper()
	body := map[string]any{"expected_revision": s.totp().Revision, "code": code}
	if password != "" {
		body["current_password"] = password
	}
	return s.raw(http.MethodPost, path, body)
}

const wrongPassword = "synthetic-wrong-password-012345"
const refusedBody = "{\"error\":\"refused\"}\n"

func strp(s string) *string { return &s }

// TestTOTPLifecycle: enroll, two-factor login, replay rejection, disable.
func TestTOTPLifecycle(t *testing.T) {
	wall := pinWall(t)
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 64, Clock: clocktest.New()}, nil)
	s := helperLogin(t, f)
	other := helperLogin(t, f)
	if v := s.totp(); v.Enabled || v.Degraded {
		t.Fatal("TOTP enabled by default", v)
	}
	if r := s.change(totpDisablePath, f.password, "000000"); r.status != 409 || !strings.Contains(r.body, "not_enabled") {
		t.Fatal("disable while off", r.status, r.body)
	}
	setup, key := s.setup()
	before := f.service.Snapshot().DiskValues().Admin
	if before.TOTPSecret != "" {
		t.Fatal("setup persisted a secret")
	}
	// Both factors are required to enable; failures are the same 403.
	for _, c := range []struct{ password, code string }{{"", wall.code(key, 0)}, {wrongPassword, wall.code(key, 0)}, {f.password, wall.code(key, 3)}, {f.password, "12345"}} {
		if r := s.change(totpEnablePath, c.password, c.code); r.status != 403 || r.body != refusedBody {
			t.Fatal("enable without both factors", c, r.status, r.body)
		}
	}
	if f.service.Snapshot().DiskValues().Admin.TOTPSecret != "" {
		t.Fatal("refused enable persisted")
	}
	if r := s.change(totpEnablePath, f.password, wall.code(key, 0)); r.status != 204 || len(r.cookie) != 1 || r.cookie[0].MaxAge >= 0 {
		t.Fatal("enable", r.status, r.body)
	}
	after := f.service.Snapshot().DiskValues().Admin
	if after.TOTPSecret != setup.Secret || after.AuthEpoch != before.AuthEpoch+1 || after.PasswordHash != before.PasswordHash {
		t.Fatal("enable persistence", after.AuthEpoch, before.AuthEpoch)
	}
	// Enabling is an account change: every existing login is revoked.
	for _, old := range []*helperSession{s, other} {
		if r := old.raw(http.MethodGet, helpersPath, nil); r.status != 401 {
			t.Fatal("pre-TOTP login survived", r.status)
		}
	}
	// No code at all: told only that a code is required (no factor evaluated).
	if r, _ := totpLogin(t, f, wrongPassword, nil); r.status != 401 || r.body != "{\"error\":\"code_required\"}\n" {
		t.Fatal("code required", r.status, r.body)
	}
	// The enabling code's step is already used.
	if r, _ := totpLogin(t, f, f.password, strp(wall.code(key, 0))); r.status != 401 || r.body != refusedBody {
		t.Fatal("enrollment code replayed", r.status, r.body)
	}
	wall.advance()
	valid := wall.code(key, 0)
	// Wrong password with a valid code and right password with a wrong code
	// are indistinguishable, and a failed password does not burn the code.
	r1, _ := totpLogin(t, f, wrongPassword, strp(valid))
	r2, _ := totpLogin(t, f, f.password, strp(wall.code(key, 2)))
	r3, _ := totpLogin(t, f, f.password, strp(""))
	if r1.status != 401 || r2.status != 401 || r3.status != 401 || r1.body != refusedBody || r2.body != refusedBody || r3.body != refusedBody {
		t.Fatal("factor failures distinguishable", r1, r2, r3)
	}
	r, s2 := totpLogin(t, f, f.password, strp(valid))
	if r.status != 200 || s2 == nil {
		t.Fatal("two-factor login", r.status, r.body)
	}
	if v := s2.totp(); !v.Enabled {
		t.Fatal("state after enable")
	}
	// Same step again, and an older step after a newer one, are replays.
	if r, _ := totpLogin(t, f, f.password, strp(valid)); r.status != 401 {
		t.Fatal("same-step replay accepted")
	}
	wall.advance()
	if r, _ := totpLogin(t, f, f.password, strp(wall.code(key, -1))); r.status != 401 {
		t.Fatal("older step accepted after newer")
	}
	if r := s2.raw(http.MethodPost, totpSetupPath, map[string]any{}); r.status != 409 || !strings.Contains(r.body, "already_enabled") {
		t.Fatal("setup while enabled", r.status, r.body)
	}
	// Disabling needs the password and a fresh valid code.
	for _, c := range []struct{ password, code string }{{"", wall.code(key, 0)}, {wrongPassword, wall.code(key, 0)}, {f.password, wall.code(key, -1)}, {f.password, wall.code(key, 2)}} {
		if r := s2.change(totpDisablePath, c.password, c.code); r.status != 403 || r.body != refusedBody {
			t.Fatal("disable without both factors", c, r.status, r.body)
		}
	}
	if r := s2.change(totpDisablePath, f.password, wall.code(key, 0)); r.status != 204 {
		t.Fatal("disable", r.status, r.body)
	}
	final := f.service.Snapshot().DiskValues().Admin
	if final.TOTPSecret != "" || final.AuthEpoch != after.AuthEpoch+1 {
		t.Fatal("disable persistence")
	}
	if r := s2.raw(http.MethodGet, helpersPath, nil); r.status != 401 {
		t.Fatal("login survived disable")
	}
	// A supplied code is ignored once TOTP is off.
	if r, _ := totpLogin(t, f, f.password, nil); r.status != 200 {
		t.Fatal("password-only login after disable", r.status)
	}
	if r, _ := totpLogin(t, f, f.password, strp("xyz")); r.status != 200 {
		t.Fatal("ignored code after disable", r.status)
	}
}

// TestTOTPEnrollmentPendingBounds: the pending secret expires, is bound to the
// requesting login, is replaced by a newer setup and is dropped on logout.
func TestTOTPEnrollmentPendingBounds(t *testing.T) {
	wall := pinWall(t)
	clock := clocktest.New()
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 64, Clock: clock}, nil)
	a := helperLogin(t, f)
	b := helperLogin(t, f)
	_, key := a.setup()
	clock.Advance(totpPendingWindow)
	if r := a.change(totpEnablePath, f.password, wall.code(key, 0)); r.status != 409 || !strings.Contains(r.body, "setup_expired") {
		t.Fatal("expired enrollment", r.status, r.body)
	}
	f.h.mu.Lock()
	if f.h.totpPending != nil {
		t.Fatal("expired secret retained")
	}
	f.h.mu.Unlock()
	_, key = a.setup()
	if r := b.change(totpEnablePath, f.password, wall.code(key, 0)); r.status != 409 || !strings.Contains(r.body, "setup_expired") {
		t.Fatal("other login confirmed enrollment", r.status, r.body)
	}
	_, newer := a.setup()
	if r := a.change(totpEnablePath, f.password, wall.code(key, 0)); r.status != 403 {
		t.Fatal("replaced secret accepted", r.status)
	}
	clock.Advance(totpPendingWindow - time.Second)
	wall.advance()
	if r := a.raw(http.MethodPost, "/api/logout", map[string]any{}); r.status != 204 {
		t.Fatal("logout")
	}
	f.h.mu.Lock()
	pending := f.h.totpPending
	f.h.mu.Unlock()
	if pending != nil {
		t.Fatal("logout kept pending secret")
	}
	if r := b.change(totpEnablePath, f.password, wall.code(newer, 0)); r.status != 409 {
		t.Fatal("pending after logout", r.status)
	}
	if f.service.Snapshot().DiskValues().Admin.TOTPSecret != "" {
		t.Fatal("unconfirmed secret persisted")
	}
}

// TestTOTPLoginRateLimit: password and code failures share the login budget;
// a code_required probe evaluates no factor and is refunded.
func TestTOTPLoginRateLimit(t *testing.T) {
	wall := pinWall(t)
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 4, Clock: clocktest.New()}, nil)
	s := helperLogin(t, f) // spends one token
	_, key := s.setup()
	if r := s.change(totpEnablePath, f.password, wall.code(key, 0)); r.status != 204 {
		t.Fatal("enable", r.status) // verified, so refunded
	}
	wall.advance()
	for i := 0; i < 6; i++ {
		if r, _ := totpLogin(t, f, f.password, nil); r.status != 401 || !strings.Contains(r.body, "code_required") {
			t.Fatal("code_required probe throttled", i, r.status)
		}
	}
	statuses := []int{}
	for _, c := range []struct {
		password string
		code     string
	}{{wrongPassword, wall.code(key, 0)}, {f.password, wall.code(key, 2)}, {f.password, "000000x"}, {f.password, wall.code(key, 0)}} {
		r, _ := totpLogin(t, f, c.password, strp(c.code))
		statuses = append(statuses, r.status)
	}
	if statuses[0] != 401 || statuses[1] != 401 || statuses[2] != 401 || statuses[3] != 429 {
		t.Fatal("factor failures not rate limited", statuses)
	}
}

// TestTOTPRoutesAndNoLeak: method and browser boundaries, closed DTOs, and the
// secret never appearing outside the one setup response and the config file.
func TestTOTPRoutesAndNoLeak(t *testing.T) {
	wall := pinWall(t)
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 64, Clock: clocktest.New()}, nil)
	s := helperLogin(t, f)
	for _, c := range []struct {
		method, path string
		want         int
	}{{"GET", totpSetupPath, 405}, {"POST", totpPath, 405}, {"PATCH", totpPath, 405}, {"GET", totpEnablePath, 405}, {"DELETE", totpDisablePath, 405}, {"GET", totpPath + "/", 404}} {
		var body any
		if c.method != "GET" {
			body = map[string]any{}
		}
		if r := s.raw(c.method, c.path, body); r.status != c.want {
			t.Fatal("route", c, r.status)
		}
	}
	// Missing CSRF token or cookie.
	req, _ := http.NewRequest("POST", f.ts.URL+totpSetupPath, strings.NewReader("{}"))
	req.Header.Set("Origin", f.ts.URL)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(s.cookie)
	if code, _ := httpResult(f.ts.Client(), req); code != 403 {
		t.Fatal("setup without CSRF", code)
	}
	req, _ = http.NewRequest("GET", f.ts.URL+totpPath, nil)
	req.Header.Set("Origin", f.ts.URL)
	if code, _ := httpResult(f.ts.Client(), req); code != 401 {
		t.Fatal("state without login", code)
	}
	if r := s.raw("POST", totpSetupPath, map[string]any{"secret": "AAAA"}); r.status != 400 {
		t.Fatal("setup accepts fields", r.status)
	}
	if r := s.raw("POST", totpEnablePath, map[string]any{"expected_revision": 0, "code": 123456, "current_password": f.password}); r.status != 400 {
		t.Fatal("typed code", r.status)
	}
	setup, key := s.setup()
	leaks := []string{setup.Secret, setup.Secret[:16], setup.URI}
	check := func(where, text string) {
		t.Helper()
		for _, l := range leaks {
			if strings.Contains(text, l) {
				t.Fatalf("TOTP secret leaked in %s", where)
			}
		}
	}
	for _, path := range []string{totpPath, helpersPath, "/api/config"} {
		r := s.raw("GET", path, nil)
		check(path, r.body)
	}
	wrong := s.change(totpEnablePath, f.password, wall.code(key, 2))
	check("refusal", wrong.body+wrong.header.Get("Set-Cookie"))
	if r := s.change(totpEnablePath, f.password, wall.code(key, 0)); r.status != 204 {
		t.Fatal("enable", r.status)
	}
	wall.advance()
	r, s2 := totpLogin(t, f, f.password, strp(wall.code(key, 0)))
	if s2 == nil {
		t.Fatal("login", r.status)
	}
	check("login", r.body+r.header.Get("Set-Cookie"))
	for _, path := range []string{totpPath, helpersPath, "/api/config"} {
		got := s2.raw("GET", path, nil)
		check(path, got.body)
	}
	if got := s2.raw("POST", totpSetupPath, map[string]any{}); got.status != 409 {
		t.Fatal("second setup")
	} else {
		check("setup-enabled", got.body)
	}
	// The only persisted copy is the protected configuration document.
	if f.service.Snapshot().DiskValues().Admin.TOTPSecret != setup.Secret {
		t.Fatal("persisted config")
	}
}

// TestTOTPChangeConflictAndAccountRace: CAS revision and account checks apply.
func TestTOTPChangeConflictAndAccountRace(t *testing.T) {
	wall := pinWall(t)
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 64, Clock: clocktest.New()}, nil)
	s := helperLogin(t, f)
	_, key := s.setup()
	r := s.raw("POST", totpEnablePath, map[string]any{"expected_revision": s.totp().Revision + 1, "code": wall.code(key, 0), "current_password": f.password})
	if r.status != 409 || !strings.Contains(r.body, "conflict") || f.service.Snapshot().DiskValues().Admin.TOTPSecret != "" {
		t.Fatal("stale revision", r.status, r.body)
	}
	// The refused CAS consumed the step; the next step still enables.
	wall.advance()
	if r := s.change(totpEnablePath, f.password, wall.code(key, 0)); r.status != 204 {
		t.Fatal("enable after conflict", r.status, r.body)
	}
}

// TestResetClearsTOTP: local admin reset is the lost-device recovery.
func TestResetClearsTOTP(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	snapshot := s.Snapshot()
	d := snapshot.DiskValues()
	key, _ := newTOTPSecret()
	d.Admin.TOTPSecret = totpEncoding.EncodeToString(key)
	if _, e := s.Update(ctx, snapshot.Revision(), snapshot.Digest(), d); e != nil {
		t.Fatal(e)
	}
	a, e := ForLocalReset(s)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	before := s.Snapshot().DiskValues().Admin
	if _, e = a.Reset(ctx, "synthetic-reset-password-012345"); e != nil {
		t.Fatal(e)
	}
	after := s.Snapshot().DiskValues().Admin
	if after.TOTPSecret != "" || after.AuthEpoch != before.AuthEpoch+1 || a.Verify(ctx, "synthetic-reset-password-012345") != nil {
		t.Fatal("reset kept TOTP", after.TOTPSecret != "")
	}
}
