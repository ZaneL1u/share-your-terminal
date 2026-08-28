package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"github.com/coder/websocket"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func testService(t *testing.T, d config.Document) (*Service, *httptest.Server) {
	t.Helper()
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	service, e := NewService(d, Infrastructure{Signing: s, Gateway: g})
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewTLSServer(service)
	t.Cleanup(func() { service.Close(); server.Close() })
	return service, server
}
func TestP02UnauthenticatedBudgets(t *testing.T) {
	d := config.Defaults()
	d.Limits.MaxPendingHandshakes = 1
	d.Limits.MaxRegistrationAttemptsPerMinutePerSource = 2
	s, server := testService(t, d)
	dial := func() (*websocket.Conn, error) {
		c, r, e := websocket.Dial(context.Background(), "wss"+server.URL[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: server.Client(), Subprotocols: []string{protocol.Subprotocol}})
		if r != nil && e != nil {
			r.Body.Close()
		}
		return c, e
	}
	first, e := dial()
	if e != nil {
		t.Fatal(e)
	}
	if second, e := dial(); e == nil {
		second.CloseNow()
		t.Fatal("pending quota exceeded")
	}
	first.CloseNow()
	deadline := time.After(2 * time.Second)
	for {
		s.mu.Lock()
		pending := s.pending
		s.mu.Unlock()
		if pending == 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("pending leaked")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	second, e := dial()
	if e != nil {
		t.Fatal(e)
	}
	second.CloseNow()
	for {
		s.mu.Lock()
		pending := s.pending
		s.mu.Unlock()
		if pending == 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("pending leaked")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if third, e := dial(); e == nil {
		third.CloseNow()
		t.Fatal("rate limit exceeded")
	}
	issued, routes, _, _ := s.authority.Counts()
	if issued != 0 || routes != 0 {
		t.Fatal("unauthenticated effects")
	}
	s.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != 0 || len(s.conns) != 0 {
		t.Fatal("shutdown did not release budgets")
	}
}
func TestP02HandshakeCancellation(t *testing.T) {
	s, server := testService(t, config.Defaults())
	c, _, e := websocket.Dial(context.Background(), "wss"+server.URL[5:]+"/v1/target", &websocket.DialOptions{HTTPClient: server.Client(), Subprotocols: []string{protocol.Subprotocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseNow()
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("handshake not joined")
	}
}

func TestP02OriginAndPlaintextRejection(t *testing.T) {
	s, _ := testService(t, config.Defaults())
	for _, request := range []*http.Request{httptest.NewRequest("GET", "http://relay.example/v1/target", nil), httptest.NewRequest("POST", "https://relay.example/v1/target", nil)} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, request)
		if w.Code == 101 || w.Code == 200 {
			t.Fatal("unsafe transport accepted")
		}
	}
}

// routeRecorder is a minimal management handler that records which paths the
// relay dispatches to it. It binds like the real admin handler.
type routeRecorder struct{ paths []string }

func (h *routeRecorder) BindAuthority(*Authority) error { return nil }
func (h *routeRecorder) ManagementReady() bool          { return true }
func (h *routeRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.paths = append(h.paths, r.URL.Path)
	w.WriteHeader(http.StatusTeapot)
}

func TestManagementRoutesIncludeBuildAssets(t *testing.T) {
	_, sign, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	newService := func() *Service {
		s, e := NewService(config.Defaults(), Infrastructure{Signing: sign, Gateway: gateway})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(s.Close)
		return s
	}
	s := newService()
	recorder := &routeRecorder{}
	s.MountManagement(recorder, nil)
	// The admin handler owns existence checks below /assets/, so every name
	// there (including absent or hostile ones) is dispatched to it unchanged.
	owned := []string{"/", "/assets/index-C3cJZU2R.js", "/assets/style-D62O9evd.css", "/assets/", "/assets/../index.html", "/assets/missing.js", "/api/session-status", "/api/login"}
	// The retired P09 asset names and look-alike prefixes no longer reach it.
	notOwned := []string{"/admin.css", "/admin.js", "/assets", "/assetsx/a.js", "/index.html", "/build-manifest.json", "/third-party-licenses.json", "/v1/target"}
	for _, path := range append(append([]string{}, owned...), notOwned...) {
		r := httptest.NewRequest("GET", "https://relay.example"+path, nil)
		r.URL.Path = path
		r.RequestURI = path
		w := httptest.NewRecorder()
		before := len(recorder.paths)
		s.ServeHTTP(w, r)
		dispatched := len(recorder.paths) == before+1
		want := false
		for _, p := range owned {
			want = want || p == path
		}
		if dispatched != want || (want && w.Code != http.StatusTeapot) {
			t.Fatalf("management dispatch path=%s dispatched=%t want=%t status=%d", path, dispatched, want, w.Code)
		}
	}
	unmounted := newService()
	r := httptest.NewRequest("GET", "https://relay.example/assets/index.js", nil)
	w := httptest.NewRecorder()
	unmounted.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("unmounted asset route status=%d", w.Code)
	}
}
