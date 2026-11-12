package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/admin"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
)

type authFixture struct {
	server         *httptest.Server
	handler        *admin.HTTP
	account        *admin.Account
	service        *config.Service
	password, path string
}

func authServer(t *testing.T, opts admin.HTTPOptions, store config.FileStore) *authFixture {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	origin := "https://" + ts.Listener.Addr().String()
	path := filepath.Join(p07Private(t), "auth.toml")
	d := config.Defaults()
	d.Server.PublicURL = origin
	d.TLS.Mode = "direct"
	d.TLS.CertificateFile = "synthetic-cert"
	d.TLS.PrivateKeyFile = "synthetic-key"
	s, e := config.Initialize(context.Background(), path, d, config.Overrides{})
	if e != nil {
		t.Fatal(e)
	}
	if store != nil {
		s, e = config.Open(context.Background(), path, config.Overrides{}, store)
		if e != nil {
			t.Fatal(e)
		}
	}
	a, e := admin.Open(context.Background(), s)
	if e != nil {
		t.Fatal(e)
	}
	password, e := a.Claim(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	h, e := admin.NewHTTP(a, opts)
	if e != nil {
		t.Fatal(e)
	}
	ts.Config = h.Server()
	ts.StartTLS()
	ts.Client().Timeout = 30 * time.Second
	f := &authFixture{ts, h, a, s, password, path}
	t.Cleanup(func() { ts.Close(); h.Close(); a.Close() })
	return f
}
func (f *authFixture) request(t *testing.T, method, path, body string, cookie *http.Cookie, csrf string, edit func(*http.Request)) (int, http.Header, []byte) {
	t.Helper()
	req, e := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Origin", f.server.URL)
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if edit != nil {
		edit(req)
	}
	res, e := f.server.Client().Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(raw, []byte(f.password)) {
		t.Fatal("password in HTTP response")
	}
	return res.StatusCode, res.Header, raw
}
func passwordJSON(p string) string {
	b, _ := json.Marshal(struct {
		Password string `json:"password"`
	}{p})
	return string(b)
}
func (f *authFixture) login(t *testing.T) (*http.Cookie, string) {
	t.Helper()
	code, headers, raw := f.request(t, "POST", "/api/login", passwordJSON(f.password), nil, "", nil)
	if code != 200 {
		t.Fatalf("login status %d", code)
	}
	var response struct {
		CSRF string `json:"csrf_token"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&response) != nil || len(response.CSRF) != 43 {
		t.Fatal("closed login response")
	}
	cookies := (&http.Response{Header: headers}).Cookies()
	if len(cookies) != 1 {
		t.Fatal("login cookie count")
	}
	c := cookies[0]
	if c.Name != "__Secure-syt-admin" || len(c.Value) != 43 || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/api/" || c.Domain != "" || c.MaxAge != 0 || !c.Expires.IsZero() {
		t.Fatal("cookie security attributes")
	}
	if headers.Get("Cache-Control") != "no-store" || headers.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("response storage/CORS policy")
	}
	return c, response.CSRF
}
func expectAuthStatus(t *testing.T, f *authFixture, want int, method, path, body string, c *http.Cookie, csrf string, edit func(*http.Request)) {
	t.Helper()
	got, headers, raw := f.request(t, method, path, body, c, csrf, edit)
	if got != want {
		t.Fatalf("%s %s: status %d want %d", method, path, got, want)
	}
	if want >= 400 && (string(raw) != "{\"error\":\"refused\"}\n" || headers.Get("Set-Cookie") != "") {
		t.Fatal("unsafe/nonuniform error response")
	}
	if headers.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("CORS exposed")
	}
}
func TestP07AdminAuth(t *testing.T) {
	f := authServer(t, admin.HTTPOptions{AttemptsPerMinute: 128}, nil)
	cookie, csrf := f.login(t) // No existing cookie or CSRF is needed for login.
	t.Run("closed-json-and-routes", func(t *testing.T) {
		for _, body := range []string{`{}`, `null`, `[]`, `{"password":null}`, `{"password":12}`, `{"Password":"ignored"}`, `{"password":"x","password":"y"}`, `{"password":"x","\u0070assword":"y"}`, `{"password":"x","unknown":1}`, passwordJSON(f.password) + ` {}`, `{"password":"` + strings.Repeat("x", 65536) + `"}`} {
			expectAuthStatus(t, f, 400, "POST", "/api/login", body, nil, "", nil)
		}
		for _, path := range []string{"/api/login?token=anything", "/api/login?", "/api/%6cogin", "/api/./login", "/api//login"} {
			want := 403
			if path == "/api/./login" || path == "/api//login" {
				want = 404
			}
			expectAuthStatus(t, f, want, "POST", path, passwordJSON(f.password), nil, "", nil)
		}
		for _, method := range []string{"GET", "PATCH", "OPTIONS", "HEAD"} {
			got, headers, raw := f.request(t, method, "/api/password", `{}`, cookie, csrf, nil)
			if got != 405 || headers.Get("Set-Cookie") != "" || (method != "HEAD" && string(raw) != "{\"error\":\"refused\"}\n") {
				t.Fatal("method bypass")
			}
		}
		for _, ct := range []string{"text/plain", "application/json; charset=utf-8", "Application/JSON", "application/json, application/json"} {
			expectAuthStatus(t, f, 400, "POST", "/api/login", passwordJSON(f.password), nil, "", func(r *http.Request) { r.Header.Set("Content-Type", ct) })
		}
	})
	t.Run("origin-transport-and-forwarding", func(t *testing.T) {
		for _, origin := range []string{"", "null", "https://other.example", f.server.URL + "/", f.server.URL + ".evil"} {
			expectAuthStatus(t, f, 403, "POST", "/api/login", passwordJSON(f.password), nil, "", func(r *http.Request) {
				if origin == "" {
					r.Header.Del("Origin")
				} else {
					r.Header.Set("Origin", origin)
				}
			})
		}
		expectAuthStatus(t, f, 403, "POST", "/api/login", passwordJSON(f.password), nil, "", func(r *http.Request) { r.Header.Add("Origin", f.server.URL) })
		for _, key := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-IP", "X-Forwarded-Whatever"} {
			expectAuthStatus(t, f, 403, "POST", "/api/login", passwordJSON(f.password), nil, "", func(r *http.Request) { r.Header.Set(key, "https") })
		}
		expectAuthStatus(t, f, 403, "POST", "/api/login", passwordJSON(f.password), nil, "", func(r *http.Request) { r.Host = "other.example" })
		plain := httptest.NewServer(f.handler)
		defer plain.Close()
		req, _ := http.NewRequest("POST", plain.URL+"/api/login", strings.NewReader(passwordJSON(f.password)))
		req.Host = strings.TrimPrefix(f.server.URL, "https://")
		req.Header.Set("Origin", f.server.URL)
		req.Header.Set("Content-Type", "application/json")
		res, e := plain.Client().Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 403 {
			t.Fatal("non-TLS accepted")
		}
	})
	t.Run("credentials-and-csrf", func(t *testing.T) {
		expectAuthStatus(t, f, 401, "POST", "/api/logout", `{}`, nil, csrf, nil)
		bad := *cookie
		bad.Value = bad.Value[:42]
		expectAuthStatus(t, f, 401, "POST", "/api/logout", `{}`, &bad, csrf, nil)
		expectAuthStatus(t, f, 401, "POST", "/api/logout", `{}`, cookie, csrf, func(r *http.Request) { r.Header.Set("Cookie", r.Header.Get("Cookie")+"; "+r.Header.Get("Cookie")) })
		expectAuthStatus(t, f, 401, "POST", "/api/logout", `{}`, cookie, csrf, func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) })
		for _, value := range []string{"", csrf[:42], strings.Repeat("x", 43)} {
			expectAuthStatus(t, f, 403, "POST", "/api/logout", `{}`, cookie, value, nil)
		}
		expectAuthStatus(t, f, 403, "POST", "/api/logout", `{}`, cookie, csrf, func(r *http.Request) { r.Header.Add("X-CSRF-Token", csrf) })
		other, otherCSRF := f.login(t)
		expectAuthStatus(t, f, 403, "POST", "/api/logout", `{}`, cookie, otherCSRF, nil)
		expectAuthStatus(t, f, 403, "POST", "/api/logout", `{}`, other, csrf, nil)
		wrong, _ := admin.RandomPassword()
		expectAuthStatus(t, f, 401, "POST", "/api/login", passwordJSON(wrong), nil, "", nil)
		expectAuthStatus(t, f, 400, "POST", "/api/logout", `{"extra":1}`, cookie, csrf, nil)
		code, headers, _ := f.request(t, "POST", "/api/logout", `{}`, cookie, csrf, nil)
		if code != 204 || !strings.Contains(headers.Get("Set-Cookie"), "Max-Age=0") {
			t.Fatal("logout cookie clearing")
		}
		expectAuthStatus(t, f, 401, "POST", "/api/logout", `{}`, cookie, csrf, nil)
		expectAuthStatus(t, f, 204, "POST", "/api/logout", `{}`, other, otherCSRF, nil)
	})
}

func TestP07AdminLoginAdmission(t *testing.T) {
	t.Run("burst-success-failure-and-refill", func(t *testing.T) {
		clock := clocktest.New()
		f := authServer(t, admin.HTTPOptions{Clock: clock, AttemptsPerMinute: 2}, nil)
		f.login(t)
		f.login(t)
		expectAuthStatus(t, f, 429, "POST", "/api/login", passwordJSON(f.password), nil, "", nil)
		clock.Advance(30 * time.Second)
		wrong, _ := admin.RandomPassword()
		expectAuthStatus(t, f, 401, "POST", "/api/login", passwordJSON(wrong), nil, "", nil)
		expectAuthStatus(t, f, 429, "POST", "/api/login", passwordJSON(f.password), nil, "", nil)
		clock.Advance(15 * time.Second)
		expectAuthStatus(t, f, 429, "POST", "/api/login", passwordJSON(f.password), nil, "", nil)
		clock.Advance(15 * time.Second)
		f.login(t)
	})
	t.Run("bounded-login-memory-and-release", func(t *testing.T) {
		f := authServer(t, admin.HTTPOptions{MaxLogins: 2, AttemptsPerMinute: 20}, nil)
		c, csrf := f.login(t)
		second, secondCSRF := f.login(t)
		// A full table drops the oldest login instead of refusing everyone (F2).
		f.login(t)
		expectAuthStatus(t, f, 401, "POST", "/api/logout", `{}`, c, csrf, nil)
		expectAuthStatus(t, f, 204, "POST", "/api/logout", `{}`, second, secondCSRF, nil)
		f.login(t)
	})
	t.Run("bounded-source-state-and-recovery", func(t *testing.T) {
		clock := clocktest.New()
		f := authServer(t, admin.HTTPOptions{Clock: clock, MaxSources: 1, AttemptsPerMinute: 2}, nil)
		// macOS does not provide additional 127/8 aliases by default. Two
		// genuine loopback listeners exercise distinct IPv4/IPv6 peers without
		// trusting proxy headers or changing host network configuration.
		listener, e := net.Listen("tcp", "[::1]:0")
		if e != nil {
			t.Fatal(e)
		}
		second := httptest.NewUnstartedServer(f.handler)
		second.Listener.Close()
		second.Listener = listener
		second.Config = f.handler.Server()
		second.StartTLS()
		defer second.Close()
		attempt := func(server *httptest.Server, want int) {
			wrong, _ := admin.RandomPassword()
			req, _ := http.NewRequest("POST", server.URL+"/api/login", strings.NewReader(passwordJSON(wrong)))
			req.Host = strings.TrimPrefix(f.server.URL, "https://")
			req.Header.Set("Origin", f.server.URL)
			req.Header.Set("Content-Type", "application/json")
			res, e := server.Client().Do(req)
			if e != nil {
				t.Fatal(e)
			}
			res.Body.Close()
			if res.StatusCode != want {
				t.Fatalf("source admission status %d want %d", res.StatusCode, want)
			}
		}
		attempt(f.server, 401)
		// A new source evicts the old bucket instead of being refused (F1);
		// the table stays bounded and the remaining source keeps its own limit.
		attempt(second, 401)
		attempt(second, 401)
		attempt(second, 429)
		clock.Advance(time.Minute)
		attempt(second, 401)
	})
}

type authStoreFault struct {
	config.OSStore
	mu               sync.Mutex
	replace, syncDir bool
}

func (f *authStoreFault) Replace(from, to string) error {
	f.mu.Lock()
	fail := f.replace
	f.mu.Unlock()
	if fail {
		return admin.ErrAccount
	}
	return f.OSStore.Replace(from, to)
}
func (f *authStoreFault) SyncDir(path string) error {
	f.mu.Lock()
	fail := f.syncDir
	f.mu.Unlock()
	if fail {
		return admin.ErrAccount
	}
	return f.OSStore.SyncDir(path)
}
func (f *authStoreFault) fault(replace, syncDir bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replace = replace
	f.syncDir = syncDir
}
func passwordPatch(current, password string, revision uint64) string {
	b, _ := json.Marshal(struct {
		Current  string `json:"current_password"`
		Password string `json:"password"`
		Revision uint64 `json:"expected_revision"`
	}{current, password, revision})
	return string(b)
}
func TestP07AdminPasswordEpoch(t *testing.T) {
	t.Run("external-reset-explicit-reload", func(t *testing.T) {
		f := authServer(t, admin.HTTPOptions{AttemptsPerMinute: 32}, nil)
		cookie, csrf := f.login(t)
		old := f.service.Snapshot()
		separate, e := config.Open(context.Background(), f.path, config.Overrides{}, nil)
		if e != nil {
			t.Fatal(e)
		}
		local, e := admin.ForLocalReset(separate)
		if e != nil {
			t.Fatal(e)
		}
		defer local.Close()
		next, _ := admin.RandomPassword()
		if change, e := local.Reset(context.Background(), next); e != nil || !change.Published || !change.AccountChanged {
			t.Fatal("external local reset")
		}
		if f.service.Snapshot().Digest() != old.Digest() {
			t.Fatal("external reset broadcast unexpectedly")
		}
		// P01 snapshots are explicit, not cross-process broadcasts. Reload through
		// the same Account boundary publishes a durable external epoch atomically.
		change, e := f.account.Reload(context.Background(), old.Revision(), old.Digest())
		if e != nil || !change.Published || !change.AccountChanged {
			t.Fatal("account reload publication")
		}
		expectAuthStatus(t, f, 401, "POST", "/api/logout", `{}`, cookie, csrf, nil)
		expectAuthStatus(t, f, 401, "POST", "/api/login", passwordJSON(f.password), nil, "", nil)
		f.password = next
		f.login(t)
	})

	t.Run("durable-change-and-local-reset", func(t *testing.T) {
		f := authServer(t, admin.HTTPOptions{AttemptsPerMinute: 32}, nil)
		c, csrf := f.login(t)
		second, secondCSRF := f.login(t)
		next, _ := admin.RandomPassword()
		old := f.service.Snapshot()
		d := old.DiskValues()
		expectAuthStatus(t, f, 409, "POST", "/api/password", passwordPatch(f.password, next, old.Revision()-1), c, csrf, nil)
		expectAuthStatus(t, f, 400, "POST", "/api/password", `{"password":"short","expected_revision":1}`, c, csrf, nil)
		expectAuthStatus(t, f, 400, "POST", "/api/password", passwordPatch(f.password, "short", old.Revision()), c, csrf, nil)
		// F5: a valid login cookie and CSRF token are not enough without the current password.
		expectAuthStatus(t, f, 403, "POST", "/api/password", passwordPatch(next, next, old.Revision()), c, csrf, nil)
		if f.service.Snapshot().Digest() != old.Digest() {
			t.Fatal("wrong current password changed the account")
		}
		expectAuthStatus(t, f, 204, "POST", "/api/password", passwordPatch(f.password, next, old.Revision()), c, csrf, nil)
		after := f.service.Snapshot().DiskValues()
		if after.Admin.AuthEpoch != d.Admin.AuthEpoch+1 {
			t.Fatal("password epoch")
		}
		// Target authorization, capabilities and lifetime settings are untouched.
		if after.Session != d.Session || after.Access != d.Access || after.Privacy != d.Privacy {
			t.Fatal("target policy changed")
		}
		expectAuthStatus(t, f, 401, "POST", "/api/logout", `{}`, c, csrf, nil)
		expectAuthStatus(t, f, 401, "POST", "/api/logout", `{}`, second, secondCSRF, nil)
		expectAuthStatus(t, f, 401, "POST", "/api/login", passwordJSON(f.password), nil, "", nil)
		oldPassword := f.password
		f.password = next
		c, csrf = f.login(t)
		reset, _ := admin.RandomPassword()
		change, e := f.account.Reset(context.Background(), reset)
		if e != nil || !change.Published || !change.AccountChanged {
			t.Fatal("local reset")
		}
		expectAuthStatus(t, f, 401, "POST", "/api/logout", `{}`, c, csrf, nil)
		expectAuthStatus(t, f, 401, "POST", "/api/login", passwordJSON(next), nil, "", nil)
		f.password = reset
		f.login(t)
		raw, e := os.ReadFile(f.path)
		if e != nil || bytes.Contains(raw, []byte(reset)) || bytes.Contains(raw, []byte(next)) || bytes.Contains(raw, []byte(oldPassword)) {
			t.Fatal("plaintext password persisted")
		}
	})
	for _, uncertain := range []bool{false, true} {
		t.Run(fmt.Sprintf("write-failure-uncertain-%t", uncertain), func(t *testing.T) {
			store := &authStoreFault{}
			f := authServer(t, admin.HTTPOptions{AttemptsPerMinute: 32}, store)
			c, csrf := f.login(t)
			old := f.service.Snapshot()
			next, _ := admin.RandomPassword()
			store.fault(!uncertain, uncertain)
			expectAuthStatus(t, f, 503, "POST", "/api/password", passwordPatch(f.password, next, old.Revision()), c, csrf, nil)
			if f.service.Snapshot().Digest() != old.Digest() || f.service.Degraded() != uncertain {
				t.Fatal("failed update changed active account")
			}
			expectAuthStatus(t, f, 204, "POST", "/api/logout", `{}`, c, csrf, nil) // Old cookie/CSRF survived failed publication.
			c, csrf = f.login(t)
			if uncertain {
				expectAuthStatus(t, f, 503, "POST", "/api/password", passwordPatch(f.password, next, old.Revision()), c, csrf, nil)
				store.fault(false, false)
				change, e := f.account.Recover(context.Background())
				if e != nil || !change.Published || !change.AccountChanged {
					t.Fatal("durable recovery")
				}
				expectAuthStatus(t, f, 401, "POST", "/api/logout", `{}`, c, csrf, nil)
				f.password = next
				f.login(t)
			} else {
				store.fault(false, false)
				expectAuthStatus(t, f, 204, "POST", "/api/password", passwordPatch(f.password, next, old.Revision()), c, csrf, nil)
			}
		})
	}
}
