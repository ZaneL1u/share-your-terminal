package admin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/lifecycle/clocktest"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
	"golang.org/x/crypto/ssh"
)

// helperSession is one logged-in browser: cookie plus CSRF token.
type helperSession struct {
	t      *testing.T
	f      httpFixture
	cookie *http.Cookie
	csrf   string
}

func helperLogin(t *testing.T, f httpFixture) *helperSession {
	t.Helper()
	res, e := f.ts.Client().Do(httpLoginRequest(f, context.Background(), f.password))
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	var reply struct {
		CSRF string `json:"csrf_token"`
	}
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&reply) != nil || len(res.Cookies()) != 1 {
		t.Fatal("login", res.StatusCode)
	}
	return &helperSession{t, f, res.Cookies()[0], reply.CSRF}
}

// call sends one authenticated request. body is a JSON value or a raw string;
// edit may remove or replace the browser-boundary headers.
func (s *helperSession) call(method, path string, body any, edit func(*http.Request)) (int, []byte) {
	s.t.Helper()
	var reader io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(b)
	default:
		raw, e := json.Marshal(b)
		if e != nil {
			s.t.Fatal(e)
		}
		reader = bytes.NewReader(raw)
	}
	r, e := http.NewRequest(method, s.f.ts.URL+path, reader)
	if e != nil {
		s.t.Fatal(e)
	}
	r.Header.Set("Origin", s.f.ts.URL)
	r.AddCookie(s.cookie)
	if method != http.MethodGet {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", s.csrf)
	}
	if edit != nil {
		edit(r)
	}
	res, e := s.f.ts.Client().Do(r)
	if e != nil {
		s.t.Fatal(e)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out
}

type helpersView struct {
	Revision uint64 `json:"revision"`
	Helpers  []struct {
		Name        string `json:"name"`
		Fingerprint string `json:"fingerprint"`
		Enabled     bool   `json:"enabled"`
		AddedAt     string `json:"added_at"`
	} `json:"helpers"`
	KeyChanges []struct {
		Time        string `json:"time"`
		Action      string `json:"action"`
		Fingerprint string `json:"fingerprint"`
	} `json:"key_changes"`
	LastKeyChange     *string `json:"last_key_change"`
	RequireInvitation bool    `json:"require_invitation"`
	ShowHelpers       bool    `json:"show_helpers"`
	Degraded          bool    `json:"degraded"`
}

func (s *helperSession) view() helpersView {
	s.t.Helper()
	code, raw := s.call(http.MethodGet, helpersPath, nil, nil)
	if code != 200 {
		s.t.Fatal("GET helpers", code)
	}
	return decodeView(s.t, raw)
}

func decodeView(t *testing.T, raw []byte) helpersView {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var v helpersView
	if e := d.Decode(&v); e != nil {
		t.Fatalf("helpers DTO %v: %s", e, raw)
	}
	return v
}

type testKey struct {
	signer      ssh.Signer
	line        string
	fingerprint string
}

func newEd25519Key(t *testing.T, comment string) testKey {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	signer, e := ssh.NewSignerFromKey(k)
	if e != nil {
		t.Fatal(e)
	}
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(signer.PublicKey())), "\n")
	if comment != "" {
		line += " " + comment
	}
	return testKey{signer, line, ssh.FingerprintSHA256(signer.PublicKey())}
}

func publicLine(t *testing.T, key any) string {
	t.Helper()
	p, e := ssh.NewPublicKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(p)), "\n")
}

// recordingApplier stands in for relay.Service.ApplyConfig.
type recordingApplier struct {
	mu   sync.Mutex
	docs []config.Document
}

func (r *recordingApplier) apply(d config.Document) {
	r.mu.Lock()
	r.docs = append(r.docs, d)
	r.mu.Unlock()
}

func (r *recordingApplier) last() (config.Document, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.docs) == 0 {
		return config.Document{}, 0
	}
	return r.docs[len(r.docs)-1], len(r.docs)
}

func TestHelpersAPIRequiresCurrentPasswordAndBrowserBoundary(t *testing.T) {
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 1000}, nil)
	s := helperLogin(t, f)
	alice := newEd25519Key(t, "")
	revision := s.view().Revision
	mutations := []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodPost, helpersPath, map[string]any{"expected_revision": revision, "name": "alice", "public_key": alice.line}},
		{http.MethodPatch, helpersPath, map[string]any{"expected_revision": revision, "fingerprint": alice.fingerprint, "enabled": false}},
		{http.MethodDelete, helpersPath, map[string]any{"expected_revision": revision, "fingerprint": alice.fingerprint}},
		{http.MethodPatch, switchesPath, map[string]any{"expected_revision": revision, "require_invitation": true, "show_helpers": true}},
	}
	before := f.service.Snapshot()
	for _, m := range mutations {
		name := m.method + " " + m.path
		for _, password := range []any{nil, "", "synthetic-wrong-password-012345", f.password + "x"} {
			body := map[string]any{}
			for k, v := range m.body {
				body[k] = v
			}
			if password != nil {
				body["current_password"] = password
			}
			if code, raw := s.call(m.method, m.path, body, nil); code != 403 || string(raw) != "{\"error\":\"refused\"}\n" {
				t.Fatalf("%s password %v: %d %s", name, password, code, raw)
			}
		}
		withPassword := map[string]any{"current_password": f.password}
		for k, v := range m.body {
			withPassword[k] = v
		}
		boundaries := map[string]struct {
			edit func(*http.Request)
			want int
		}{
			"missing-csrf":   {func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
			"wrong-csrf":     {func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43)) }, 403},
			"double-csrf":    {func(r *http.Request) { r.Header.Add("X-CSRF-Token", s.csrf) }, 403},
			"missing-origin": {func(r *http.Request) { r.Header.Del("Origin") }, 403},
			"foreign-origin": {func(r *http.Request) { r.Header.Set("Origin", "https://attacker.example") }, 403},
			"no-cookie":      {func(r *http.Request) { r.Header.Del("Cookie") }, 401},
			"form-type":      {func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 400},
		}
		for kind, b := range boundaries {
			if code, _ := s.call(m.method, m.path, withPassword, b.edit); code != b.want {
				t.Fatalf("%s %s: %d", name, kind, code)
			}
		}
		for kind, body := range map[string]string{
			"unknown-field":  `{"current_password":"x","expected_revision":0,"fingerprint":"x","enabled":true,"session":"syt-x"}`,
			"null":           `{"current_password":null}`,
			"not-object":     `[]`,
			"trailing":       `{"current_password":"x"}{}`,
			"wrong-password": `{"current_password":1}`,
		} {
			if code, _ := s.call(m.method, m.path, body, nil); code != 400 {
				t.Fatalf("%s %s: %d", name, kind, code)
			}
		}
	}
	for _, c := range []struct{ method, path string }{{http.MethodPut, helpersPath}, {http.MethodPost, switchesPath}, {http.MethodGet, switchesPath}, {http.MethodDelete, switchesPath}} {
		if code, _ := s.call(c.method, c.path, map[string]any{}, nil); code != 405 {
			t.Fatalf("%s %s: %d", c.method, c.path, code)
		}
	}
	if code, _ := s.call(http.MethodGet, helpersPath, nil, func(r *http.Request) { r.Header.Del("Cookie") }); code != 401 {
		t.Fatal("unauthenticated helper list", code)
	}
	if code, _ := s.call(http.MethodGet, helpersPath, nil, func(r *http.Request) { r.Header.Set("Origin", "https://attacker.example") }); code != 403 {
		t.Fatal("cross-origin helper list", code)
	}
	if code, _ := s.call(http.MethodGet, helpersPath+"?x=1", nil, nil); code != 403 {
		t.Fatal("query accepted", code)
	}
	if after := f.service.Snapshot(); after.Revision() != before.Revision() || after.Digest() != before.Digest() {
		t.Fatal("refused mutation changed configuration")
	}
}

func TestHelpersAPILifecycleAndRecords(t *testing.T) {
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 1000}, nil)
	applier := &recordingApplier{}
	f.h.BindConfigApplier(applier.apply)
	f.h.BindConfigApplier(func(config.Document) { t.Error("second applier bound") })
	now := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	wallClock = func() time.Time { now = now.Add(time.Minute + 500*time.Millisecond); return now }
	t.Cleanup(func() { wallClock = time.Now })
	s := helperLogin(t, f)
	initial := s.view()
	if len(initial.Helpers) != 0 || len(initial.KeyChanges) != 0 || initial.LastKeyChange != nil || initial.RequireInvitation || initial.ShowHelpers || initial.Degraded {
		t.Fatalf("initial view %+v", initial)
	}
	mutate := func(method string, body map[string]any) (int, []byte) {
		t.Helper()
		body["current_password"] = f.password
		return s.call(method, helpersPath, body, nil)
	}
	alice := newEd25519Key(t, "alice@laptop")
	code, raw := mutate(http.MethodPost, map[string]any{"expected_revision": initial.Revision, "name": "Alice 协助", "public_key": "  " + alice.line + "\n"})
	if code != 200 {
		t.Fatalf("add %d %s", code, raw)
	}
	v := decodeView(t, raw)
	if v.Revision != initial.Revision+1 || len(v.Helpers) != 1 || v.Helpers[0].Name != "Alice 协助" || v.Helpers[0].Fingerprint != alice.fingerprint || !v.Helpers[0].Enabled || v.Helpers[0].AddedAt != "2026-11-05T10:01:00Z" {
		t.Fatalf("added %+v", v)
	}
	if len(v.KeyChanges) != 1 || v.KeyChanges[0].Action != "add" || v.KeyChanges[0].Fingerprint != alice.fingerprint || v.LastKeyChange == nil || *v.LastKeyChange != "2026-11-05T10:01:00Z" {
		t.Fatalf("add record %+v", v)
	}
	// The public key text and its comment are never echoed; the stored form is canonical.
	if bytes.Contains(raw, []byte(strings.Fields(alice.line)[1])) || bytes.Contains(raw, []byte("alice@laptop")) {
		t.Fatal("public key or comment echoed by the DTO")
	}
	stored := f.service.Snapshot().DiskValues()
	if len(stored.Helpers) != 1 || stored.Helpers[0].PublicKey != strings.Join(strings.Fields(alice.line)[:2], " ") {
		t.Fatal("stored helper not canonical", stored.Helpers)
	}
	if d, n := applier.last(); n == 0 || len(d.Helpers) != 1 || d.Revision != v.Revision {
		t.Fatal("committed add not pushed to the relay", n)
	}
	// Refusals after password verification carry a reason and write nothing.
	rsa2048, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	ecdsaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bob := newEd25519Key(t, "")
	for _, c := range []struct {
		name, key string
		code      int
		reason    string
		revision  uint64
	}{
		{"bob", strings.Fields(alice.line)[0] + " " + strings.Fields(alice.line)[1] + " other-comment", 409, "duplicate", v.Revision},
		{"bob", publicLine(t, &rsa2048.PublicKey), 400, "invalid_key", v.Revision},
		{"bob", publicLine(t, &ecdsaKey.PublicKey), 400, "invalid_key", v.Revision},
		{"bob", "ssh-ed25519 not-base64", 400, "invalid_key", v.Revision},
		{"bob", bob.line + "\n" + alice.line, 400, "invalid_key", v.Revision},
		{"bob", `command="x" ` + bob.line, 400, "invalid_key", v.Revision},
		{"", bob.line, 400, "invalid_name", v.Revision},
		{" bob", bob.line, 400, "invalid_name", v.Revision},
		{"bob\x1b[31m", bob.line, 400, "invalid_name", v.Revision},
		{"bob‮", bob.line, 400, "invalid_name", v.Revision},
		{strings.Repeat("b", config.MaxHelperNameBytes+1), bob.line, 400, "invalid_name", v.Revision},
		{"bob", bob.line, 409, "conflict", v.Revision - 1},
	} {
		code, raw := mutate(http.MethodPost, map[string]any{"expected_revision": c.revision, "name": c.name, "public_key": c.key})
		if code != c.code || string(raw) != fmt.Sprintf("{\"error\":%q}\n", c.reason) {
			t.Fatalf("%q/%q: %d %s", c.name, c.key, code, raw)
		}
	}
	if code, _ := mutate(http.MethodPost, map[string]any{"expected_revision": v.Revision, "name": "bob", "public_key": strings.Repeat("A", maxBody)}); code != 400 {
		t.Fatal("oversized body accepted", code)
	}
	if got := s.view(); got.Revision != v.Revision || len(got.KeyChanges) != 1 {
		t.Fatal("refused add changed configuration")
	}
	code, raw = mutate(http.MethodPost, map[string]any{"expected_revision": v.Revision, "name": "bob", "public_key": bob.line})
	if code != 200 {
		t.Fatal("add bob", code, string(raw))
	}
	v = decodeView(t, raw)
	// Disable, idempotent disable, enable, delete, delete again.
	steps := []struct {
		method  string
		body    map[string]any
		code    int
		records int
		action  string
	}{
		{http.MethodPatch, map[string]any{"fingerprint": alice.fingerprint, "enabled": false}, 200, 3, "disable"},
		{http.MethodPatch, map[string]any{"fingerprint": alice.fingerprint, "enabled": false}, 200, 3, "disable"},
		{http.MethodPatch, map[string]any{"fingerprint": alice.fingerprint, "enabled": true}, 200, 4, "enable"},
		{http.MethodDelete, map[string]any{"fingerprint": alice.fingerprint}, 200, 5, "delete"},
		{http.MethodDelete, map[string]any{"fingerprint": alice.fingerprint}, 404, 5, "delete"},
		{http.MethodPatch, map[string]any{"fingerprint": alice.fingerprint, "enabled": true}, 404, 5, "delete"},
		{http.MethodPatch, map[string]any{"fingerprint": "", "enabled": true}, 404, 5, "delete"},
		{http.MethodPatch, map[string]any{"fingerprint": strings.Repeat("S", maxFingerprintText+1), "enabled": true}, 400, 5, "delete"},
	}
	for i, step := range steps {
		step.body["expected_revision"] = v.Revision
		code, raw := mutate(step.method, step.body)
		if code != step.code {
			t.Fatalf("step %d: %d %s", i, code, raw)
		}
		v = s.view()
		if len(v.KeyChanges) != step.records || v.KeyChanges[0].Action != step.action || v.KeyChanges[0].Fingerprint != alice.fingerprint || *v.LastKeyChange != v.KeyChanges[0].Time {
			t.Fatalf("step %d records %+v", i, v.KeyChanges)
		}
		if d, _ := applier.last(); d.Revision != v.Revision {
			t.Fatalf("step %d: relay not given the committed revision", i)
		}
	}
	if len(v.Helpers) != 1 || v.Helpers[0].Fingerprint != bob.fingerprint {
		t.Fatal("delete removed the wrong helper", v.Helpers)
	}
	// Persisted records hold time, action and fingerprint only.
	persisted, e := config.Encode(f.service.Snapshot().DiskValues())
	if e != nil {
		t.Fatal(e)
	}
	text := string(persisted)
	if strings.Count(text, "[[admin.key_changes]]") != 5 || strings.Contains(text, "alice@laptop") {
		t.Fatalf("persisted records:\n%s", text)
	}
}

func TestHelpersAPIBounds(t *testing.T) {
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 1000}, nil)
	s := helperLogin(t, f)
	// Fill the record list and the helper table directly, then add through the API.
	snapshot := f.service.Snapshot()
	d := snapshot.DiskValues()
	first := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < config.MaxHelpers-1; i++ {
		k := newEd25519Key(t, "")
		d.Helpers = append(d.Helpers, config.Helper{Name: fmt.Sprintf("h%d", i), PublicKey: k.line, Enabled: i%2 == 0, AddedAt: first})
	}
	for i := 0; i < config.MaxKeyChanges; i++ {
		d.KeyChanges = config.AppendKeyChange(d.KeyChanges, config.KeyChange{Time: first.Add(time.Duration(i) * time.Second), Action: config.KeyChangeAdd, Fingerprint: d.Helpers[i].Fingerprint()})
	}
	if _, e := f.service.Update(context.Background(), snapshot.Revision(), snapshot.Digest(), d); e != nil {
		t.Fatal(e)
	}
	v := s.view()
	last := newEd25519Key(t, "")
	code, raw := s.call(http.MethodPost, helpersPath, map[string]any{"current_password": f.password, "expected_revision": v.Revision, "name": "last", "public_key": last.line}, nil)
	if code != 200 {
		t.Fatal("add up to the limit", code, string(raw))
	}
	v = decodeView(t, raw)
	if len(v.Helpers) != config.MaxHelpers || len(v.KeyChanges) != config.MaxKeyChanges || v.KeyChanges[0].Fingerprint != last.fingerprint || v.KeyChanges[len(v.KeyChanges)-1].Fingerprint != d.Helpers[1].Fingerprint() {
		t.Fatal("record list not bounded by dropping the oldest", len(v.KeyChanges))
	}
	over := newEd25519Key(t, "")
	code, raw = s.call(http.MethodPost, helpersPath, map[string]any{"current_password": f.password, "expected_revision": v.Revision, "name": "over", "public_key": over.line}, nil)
	if code != 409 || string(raw) != "{\"error\":\"limit\"}\n" {
		t.Fatal("helper limit", code, string(raw))
	}
	times := make([]string, len(v.KeyChanges))
	for i, c := range v.KeyChanges {
		times[i] = c.Time
	}
	if !sort.SliceIsSorted(times, func(i, j int) bool { return times[i] > times[j] }) {
		t.Fatal("records not newest first")
	}
}

func TestHelpersAPISwitches(t *testing.T) {
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 1000}, nil)
	applier := &recordingApplier{}
	f.h.BindConfigApplier(applier.apply)
	s := helperLogin(t, f)
	v := s.view()
	for i, c := range []struct{ require, show bool }{{true, false}, {true, true}, {true, true}, {false, false}} {
		code, raw := s.call(http.MethodPatch, switchesPath, map[string]any{"current_password": f.password, "expected_revision": v.Revision, "require_invitation": c.require, "show_helpers": c.show}, nil)
		if code != 200 {
			t.Fatal(i, code, string(raw))
		}
		next := decodeView(t, raw)
		unchanged := i == 2
		if next.RequireInvitation != c.require || next.ShowHelpers != c.show || len(next.KeyChanges) != 0 || (next.Revision == v.Revision) != unchanged {
			t.Fatalf("switch step %d %+v", i, next)
		}
		persisted := f.service.Snapshot().DiskValues()
		applied, _ := applier.last()
		if persisted.Registration.RequireInvitation != c.require || persisted.Target.ShowHelpers != c.show || applied.Registration.RequireInvitation != c.require || applied.Target.ShowHelpers != c.show {
			t.Fatalf("switch step %d not persisted and pushed", i)
		}
		v = next
	}
	for _, body := range []string{
		`{"current_password":"x","expected_revision":0,"require_invitation":"true","show_helpers":false}`,
		`{"current_password":"x","expected_revision":0,"require_invitation":true}`,
	} {
		if code, _ := s.call(http.MethodPatch, switchesPath, body, nil); code != 400 {
			t.Fatal("malformed switches", code)
		}
	}
	code, raw := s.call(http.MethodPatch, switchesPath, map[string]any{"current_password": f.password, "expected_revision": v.Revision - 1, "require_invitation": true, "show_helpers": true}, nil)
	if code != 409 || string(raw) != "{\"error\":\"conflict\"}\n" {
		t.Fatal("stale switches", code, string(raw))
	}
}

// TestHelpersAPIRevocationClosesGatewayConnection drives the real gateway: the
// relay never polls configuration here, so admission and revocation can only
// come from the admin API's direct apply hook bound by MountManagement.
func TestHelpersAPIRevocationClosesGatewayConnection(t *testing.T) {
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 1000}, nil)
	_, sign, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	// The gateway meters handshakes per source; this test makes more than the default five.
	relayConfig := config.Defaults()
	relayConfig.Limits.MaxLoginAttemptsPerMinutePerSource = 1000
	service, e := relay.NewDirectService(relayConfig, relay.Infrastructure{Signing: sign, Gateway: gateway, HostCA: ca})
	if e != nil {
		t.Fatal(e)
	}
	// A fresh handler is mounted; mounting binds both the authority and the applier.
	mounted, e := NewHTTP(f.a, HTTPOptions{})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(mounted.Close)
	service.MountManagement(mounted, func() bool { return true })
	mounted.mu.Lock()
	bound := mounted.apply
	mounted.mu.Unlock()
	if bound == nil || !mounted.ManagementReady() {
		t.Fatal("MountManagement did not bind the config applier")
	}
	f.h.BindConfigApplier(service.ApplyConfig)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- service.ServeSSH(ctx, listener) }()
	t.Cleanup(func() { cancel(); service.Close(); <-done })
	host, _ := ssh.NewPublicKey(gateway.Public())
	dial := func(k testKey) (*ssh.Client, error) {
		return ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{User: "helper", Auth: []ssh.AuthMethod{ssh.PublicKeys(k.signer)}, HostKeyCallback: ssh.FixedHostKey(host), Timeout: 5 * time.Second})
	}
	s := helperLogin(t, f)
	mutate := func(method string, body map[string]any) {
		t.Helper()
		body["current_password"] = f.password
		body["expected_revision"] = s.view().Revision
		if code, raw := s.call(method, helpersPath, body, nil); code != 200 {
			t.Fatal(method, code, string(raw))
		}
	}
	alice, bob := newEd25519Key(t, ""), newEd25519Key(t, "")
	if c, e := dial(alice); e == nil {
		c.Close()
		t.Fatal("unregistered key admitted")
	}
	mutate(http.MethodPost, map[string]any{"name": "alice", "public_key": alice.line})
	mutate(http.MethodPost, map[string]any{"name": "bob", "public_key": bob.line})
	waitClosed := func(c *ssh.Client) time.Duration {
		t.Helper()
		start := time.Now()
		closed := make(chan struct{})
		go func() { _ = c.Wait(); close(closed) }()
		select {
		case <-closed:
			return time.Since(start)
		case <-time.After(time.Second):
			t.Fatal("gateway connection still open one second after the admin commit")
		}
		return 0
	}
	for _, step := range []struct {
		method string
		body   func() map[string]any
		key    testKey
	}{
		{http.MethodPatch, func() map[string]any { return map[string]any{"fingerprint": alice.fingerprint, "enabled": false} }, alice},
		{http.MethodDelete, func() map[string]any { return map[string]any{"fingerprint": bob.fingerprint} }, bob},
	} {
		live, e := dial(step.key)
		if e != nil {
			t.Fatal("registered key refused", e)
		}
		started := time.Now()
		mutate(step.method, step.body())
		waitClosed(live)
		if took := time.Since(started); took > time.Second {
			t.Fatal("revocation slower than one second", took)
		}
		if c, e := dial(step.key); e == nil {
			c.Close()
			t.Fatal("revoked key admitted again")
		}
	}
	mutate(http.MethodPatch, map[string]any{"fingerprint": alice.fingerprint, "enabled": true})
	c, e := dial(alice)
	if e != nil {
		t.Fatal("re-enabled key refused", e)
	}
	c.Close()
}

// TestHelpersAPIRateBudget: failed verifications share the login budget;
// verified key management refunds its token and is not throttled.
func TestHelpersAPIRateBudget(t *testing.T) {
	f := httpSetup(t, HTTPOptions{AttemptsPerMinute: 3, Clock: clocktest.New()}, nil)
	s := helperLogin(t, f)
	for i := 0; i < 6; i++ {
		v := s.view()
		code, raw := s.call(http.MethodPatch, switchesPath, map[string]any{"current_password": f.password, "expected_revision": v.Revision, "require_invitation": i%2 == 0, "show_helpers": false}, nil)
		if code != 200 {
			t.Fatal("verified mutation throttled", i, code, string(raw))
		}
	}
	statuses := []int{}
	for i := 0; i < 3; i++ {
		code, _ := s.call(http.MethodPatch, switchesPath, map[string]any{"current_password": "synthetic-wrong-password-012345", "expected_revision": 0, "require_invitation": true, "show_helpers": true}, nil)
		statuses = append(statuses, code)
	}
	if statuses[0] != 403 || statuses[len(statuses)-1] != 429 {
		t.Fatal("failed verifications not rate limited", statuses)
	}
}
