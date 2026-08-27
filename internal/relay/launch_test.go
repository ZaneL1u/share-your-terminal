package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
)

// TestP09LaunchRoutes checks that only the public one-line launch paths reach
// the mounted handler, that an unmounted or closed service answers 503 on them
// and that the handler mounts exactly once, before serving.
func TestP09LaunchRoutes(t *testing.T) {
	newService := func() *Service {
		_, s, _ := ed25519.GenerateKey(rand.Reader)
		_, g, _ := ed25519.GenerateKey(rand.Reader)
		service, e := NewService(config.Defaults(), Infrastructure{Signing: s, Gateway: g})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(service.Close)
		return service
	}
	get := func(server *httptest.Server, path string) (int, string) {
		t.Helper()
		r, e := server.Client().Get(server.URL + path)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b)
	}

	bare := newService()
	server := httptest.NewTLSServer(bare)
	defer server.Close()
	for _, p := range []string{"/win", "/mac", "/releases/darwin-arm64/manifest"} {
		if code, _ := get(server, p); code != http.StatusServiceUnavailable {
			t.Fatalf("unmounted %s: %d", p, code)
		}
	}
	if bare.MountLaunch(http.NotFoundHandler()) == nil {
		t.Fatal("mount after serving accepted")
	}

	mounted := newService()
	seen := []string{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		_, _ = io.WriteString(w, "launch")
	})
	if mounted.MountLaunch(nil) == nil {
		t.Fatal("nil handler accepted")
	}
	if e := mounted.MountLaunch(handler); e != nil {
		t.Fatal(e)
	}
	if mounted.MountLaunch(handler) == nil {
		t.Fatal("second mount accepted")
	}
	server2 := httptest.NewTLSServer(mounted)
	defer server2.Close()
	for _, p := range []string{"/win", "/mac", "/releases/linux-amd64/signature"} {
		if code, body := get(server2, p); code != 200 || body != "launch" {
			t.Fatalf("mounted %s: %d %q", p, code, body)
		}
	}
	for _, p := range []string{"/winx", "/mac/", "/release/x", "/v1/target"} {
		if code, body := get(server2, p); code == 200 || body == "launch" {
			t.Fatalf("non-launch path %s reached handler", p)
		}
	}
	if len(seen) != 3 {
		t.Fatalf("handler calls %q", seen)
	}
	// HTTPServer marks the service started; a later mount is refused.
	late := newService()
	_ = late.HTTPServer(tls.Certificate{})
	if late.MountLaunch(handler) == nil {
		t.Fatal("mount after HTTPServer accepted")
	}
	mounted.Close()
	if code, _ := get(server2, "/mac"); code != http.StatusServiceUnavailable {
		t.Fatal("closed service served launch", code)
	}
}
