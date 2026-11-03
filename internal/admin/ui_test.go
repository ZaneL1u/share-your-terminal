package admin

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
)

func uiAuthority(t *testing.T) *relay.Service {
	t.Helper()
	_, sign, _ := ed25519.GenerateKey(rand.Reader)
	_, gateway, _ := ed25519.GenerateKey(rand.Reader)
	s, e := relay.NewDirectService(config.Defaults(), relay.Infrastructure{Signing: sign, Gateway: gateway})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	return s
}
func TestUIBindingAndRoutes(t *testing.T) {
	for _, mode := range []string{"bound", "unbound", "duplicate", "late", "closed", "not-binder", "typed-nil"} {
		t.Run(mode, func(t *testing.T) {
			f := httpSetup(t, HTTPOptions{}, nil)
			s := uiAuthority(t)
			// Login before replacement uses an independent fixture handler. Binding is
			// exercised on a fresh handler, never retrofitted into an active server.
			h, e := NewHTTP(f.a, HTTPOptions{})
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(h.Close)
			if mode == "late" {
				s.HTTPServer(tls.Certificate{})
			}
			if mode == "typed-nil" {
				var nilHandler *HTTP
				s.MountManagement(nilHandler, func() bool { return true })
			} else if mode == "not-binder" {
				s.MountManagement(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), func() bool { return true })
			} else if mode != "unbound" {
				s.MountManagement(h, func() bool { return true })
			}
			if mode == "duplicate" {
				s.MountManagement(h, func() bool { return true })
			}
			if mode == "closed" {
				h.Close()
			}
			req := httptest.NewRequest("GET", f.ts.URL+"/", nil)
			req.RequestURI = "/"
			req.TLS = &tls.ConnectionState{}
			req.RemoteAddr = "127.0.0.1:1234"
			res := httptest.NewRecorder()
			s.ServeHTTP(res, req)
			want := 503
			if mode == "bound" {
				want = 200
			}
			if res.Code != want {
				t.Fatalf("root status %d want %d", res.Code, want)
			}
			healthRequest := httptest.NewRequest("GET", f.ts.URL+"/health", nil)
			healthRequest.RequestURI = "/health"
			healthRequest.TLS = &tls.ConnectionState{}
			healthRequest.RemoteAddr = "127.0.0.1:1234"
			health := httptest.NewRecorder()
			s.ServeHTTP(health, healthRequest)
			healthWant := 503
			if mode == "bound" || mode == "unbound" {
				healthWant = 200
			}
			if health.Code != healthWant {
				t.Fatal("health binding/close boundary", health.Code, healthWant)
			}
			if mode == "bound" {
				served := map[string]bool{}
				paths := []string{"/admin.js", "/admin.css", "/unknown", "/assets/", "/assets/missing.js", "/build-manifest.json"}
				for _, route := range distAssetRoutes(t) {
					served[route] = true
					paths = append(paths, route, route+"?x=1", route+"/")
				}
				for _, path := range paths {
					r := httptest.NewRequest("GET", f.ts.URL+path, nil)
					r.RequestURI = path
					r.TLS = &tls.ConnectionState{}
					r.RemoteAddr = "127.0.0.1:1234"
					w := httptest.NewRecorder()
					s.ServeHTTP(w, r)
					if served[path] != (w.Code == 200) {
						t.Fatal("asset allowlist", path, w.Code)
					}
				}
			}
		})
	}
	f := httpSetup(t, HTTPOptions{}, nil)
	if f.h.BindAuthority(nil) == nil {
		t.Fatal("nil bound")
	}
	r := httptest.NewRequest("GET", f.ts.URL+"/", nil)
	r.RequestURI = "/"
	r.TLS = &tls.ConnectionState{}
	r.RemoteAddr = "127.0.0.1:1234"
	f.h.ServeHTTP(httptest.NewRecorder(), r)
	if f.h.BindAuthority(uiAuthority(t).Authority()) == nil {
		t.Fatal("late handler bound")
	}
}
func TestSessionReadPolicy(t *testing.T) {
	f := httpSetup(t, HTTPOptions{}, nil)
	// A handler may bind only before its first management request.
	if e := f.h.BindAuthority(uiAuthority(t).Authority()); e != nil {
		t.Fatal(e)
	}
	res, e := f.ts.Client().Do(httpLoginRequest(f, context.Background(), f.password))
	if e != nil {
		t.Fatal(e)
	}
	cookie := res.Cookies()[0]
	res.Body.Close()
	for _, test := range []struct {
		name, origin, site string
		cookie             bool
		want               int
	}{
		{"native-get", "", "same-origin", true, 200}, {"explicit", "same", "", true, 200}, {"no-cookie", "", "", false, 401}, {"wrong", "https://wrong.example", "same-origin", true, 403}, {"cross-site", "", "cross-site", true, 403}, {"duplicate", "duplicate", "", true, 403},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, _ := http.NewRequest("GET", f.ts.URL+"/api/session-status", nil)
			if test.cookie {
				r.AddCookie(cookie)
			}
			if test.site != "" {
				r.Header.Set("Sec-Fetch-Site", test.site)
			}
			if test.origin == "same" {
				r.Header.Set("Origin", f.ts.URL)
			} else if test.origin == "duplicate" {
				r.Header.Add("Origin", f.ts.URL)
				r.Header.Add("Origin", f.ts.URL)
			} else if test.origin != "" {
				r.Header.Set("Origin", test.origin)
			}
			res, e := f.ts.Client().Do(r)
			if e != nil {
				t.Fatal(e)
			}
			defer res.Body.Close()
			raw, _ := io.ReadAll(res.Body)
			if res.StatusCode != test.want {
				t.Fatal("read policy", res.StatusCode)
			}
			if test.want == 200 && strings.TrimSpace(string(raw)) != "[]" {
				t.Fatal("empty projection")
			}
			if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Referrer-Policy") != "no-referrer" || res.Header.Get("Content-Security-Policy") == "" {
				t.Fatal("privacy headers")
			}
		})
	}
}
func TestSessionUnboundFailsClosed(t *testing.T) {
	f := httpSetup(t, HTTPOptions{}, nil)
	res, e := f.ts.Client().Do(httpLoginRequest(f, context.Background(), f.password))
	if e != nil {
		t.Fatal(e)
	}
	cookie := res.Cookies()[0]
	res.Body.Close()
	r, _ := http.NewRequest("GET", f.ts.URL+"/api/session-status", nil)
	r.AddCookie(cookie)
	res, e = f.ts.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	if res.StatusCode != 503 {
		t.Fatal("unbound status faked")
	}
	var value any
	if json.NewDecoder(res.Body).Decode(&value) != nil {
		t.Fatal("closed response")
	}
}

func TestPublicAndStatusGETOnly(t *testing.T) {
	f := httpSetup(t, HTTPOptions{}, nil)
	for _, path := range append(append([]string{"/"}, distAssetRoutes(t)...), "/api/session-status") {
		r, _ := http.NewRequest("POST", f.ts.URL+path, strings.NewReader("{}"))
		r.Header.Set("Origin", f.ts.URL)
		r.Header.Set("Content-Type", "application/json")
		code, err := httpResult(f.ts.Client(), r)
		if err != nil || code != 405 {
			t.Fatal("read path accepted a mutation", path, code)
		}
	}
}

func TestUIRealTLSBodylessResponseReuse(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := &cancellationListener{Listener: raw}
	type observation struct{ barrier, canceled bool }
	observations := make(chan observation, 3)
	report := func(value observation) {
		select {
		case observations <- value:
		default:
		}
	}
	// Assemble the handler before StartTLS. Every outcome belongs to the main
	// test; a failed socket barrier returns a bounded response and never calls
	// testing.Fatal on the server goroutine.
	listener.wrap = func(h *HTTP) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			socket := listener.latest()
			socket.mu.Lock()
			socket.request = r.Context()
			socket.mu.Unlock()
			defer func() { socket.mu.Lock(); socket.request = nil; socket.mu.Unlock() }()
			if !socket.waitPending(r.Context()) {
				report(observation{})
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			h.ServeHTTP(w, r)
			report(observation{barrier: true, canceled: r.Context().Err() != nil})
		})
	}
	f := httpSetupListener(t, HTTPOptions{}, nil, listener)
	var first net.Conn
	for _, route := range append([]string{"/"}, distAssetRoutes(t)...) {
		req, _ := http.NewRequest("GET", f.ts.URL+route, nil)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			if first == nil {
				first = info.Conn
			} else if !info.Reused || info.Conn != first {
				t.Error("asset connection not reused")
			}
		}}))
		res, err := f.ts.Client().Do(req)
		if err != nil {
			t.Fatal("asset request failed")
		}
		body, readErr := io.ReadAll(io.LimitReader(res.Body, maxAssetBytes+1))
		closeErr := res.Body.Close()
		select {
		case observed := <-observations:
			if !observed.barrier {
				t.Fatal("background socket read barrier failed")
			}
			if observed.canceled {
				t.Fatal("bodyless cleanup canceled connection context")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("handler observation missing")
		}
		name := "index.html"
		if route != "/" {
			name = route[1:]
		}
		want, err := os.ReadFile(filepath.Join("assets", "dist", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != 200 || readErr != nil || closeErr != nil || len(body) != len(want) || sha256.Sum256(body) != sha256.Sum256(want) {
			t.Fatalf("incomplete asset route=%s status=%d bytes=%d expected=%d read_error=%t close_error=%t", route, res.StatusCode, len(body), len(want), readErr != nil, closeErr != nil)
		}
	}
	listener.latest().mu.Lock()
	expired := listener.latest().expired
	listener.latest().mu.Unlock()
	if expired != 0 {
		t.Fatal("bodyless cleanup interrupted background socket read", expired)
	}
}

// maxAssetBytes bounds every asset read in tests; it is far above the bundle
// and only guards against an unbounded response.
const maxAssetBytes = 4 << 20

// p09CSP is the exact P09 Content-Security-Policy the new bundle must satisfy.
const p09CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; font-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// distAssetRoutes lists /assets/<name> for every file the checkout's build
// placed in assets/dist/assets. It reads the working tree, not the embedded
// FS, so routes are derived independently of the handler under test.
func distAssetRoutes(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join("assets", "dist", "assets"))
	if err != nil {
		t.Fatal(err)
	}
	var routes []string
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			t.Fatalf("dist/assets holds a non-regular entry %q", entry.Name())
		}
		routes = append(routes, "/assets/"+entry.Name())
	}
	if len(routes) == 0 {
		t.Fatal("dist/assets is empty")
	}
	return routes
}

// readDist reads one working-tree build file by its dist-relative path.
func readDist(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("assets", "dist", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// rawGET sends target verbatim on a fresh TLS connection, so dot segments,
// escapes and backslashes reach the handler exactly as a hostile client
// would write them, with no client-side cleaning.
func rawGET(t *testing.T, f httpFixture, target string, headers ...string) (*http.Response, []byte) {
	t.Helper()
	conn, err := tls.Dial("tcp", f.ts.Listener.Addr().String(), f.ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", target, f.ts.Listener.Addr().String())
	for i := 0; i+1 < len(headers); i += 2 {
		fmt.Fprintf(&b, "%s: %s\r\n", headers[i], headers[i+1])
	}
	b.WriteString("\r\n")
	if _, err = io.WriteString(conn, b.String()); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("raw GET %q: %v", target, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAssetBytes+1))
	if err != nil {
		t.Fatalf("raw GET %q body: %v", target, err)
	}
	return res, body
}

// assertP09Headers checks the security headers byte for byte, on success and
// on refusal alike.
func assertP09Headers(t *testing.T, target string, h http.Header) {
	t.Helper()
	for name, want := range map[string]string{"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Content-Security-Policy": p09CSP} {
		if got := h.Values(name); len(got) != 1 || got[0] != want {
			t.Fatalf("target %q header %s=%q want %q", target, name, got, want)
		}
	}
}

func TestUIDistRoutesAndNotFound(t *testing.T) {
	f := httpSetup(t, HTTPOptions{}, nil)
	index := readDist(t, "index.html")
	manifest := readDist(t, "build-manifest.json")
	licenses := readDist(t, "third-party-licenses.json")
	served := map[string][]byte{"/": index}
	types := map[string]string{"/": "text/html; charset=utf-8"}
	var js, css string
	for _, route := range distAssetRoutes(t) {
		served[route] = readDist(t, strings.TrimPrefix(route, "/"))
		switch filepath.Ext(route) {
		case ".js":
			types[route], js = "text/javascript; charset=utf-8", route
		case ".css":
			types[route], css = "text/css; charset=utf-8", route
		default:
			t.Fatalf("dist asset %s has no servable type; extend assetTypes deliberately", route)
		}
	}
	if js == "" || css == "" {
		t.Fatal("dist must hold a JS and a CSS bundle")
	}
	for route, want := range served {
		res, body := rawGET(t, f, route)
		assertP09Headers(t, route, res.Header)
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != types[route] || !bytes.Equal(body, want) {
			t.Fatalf("route %s status=%d type=%q bytes=%d want=%d", route, res.StatusCode, res.Header.Get("Content-Type"), len(body), len(want))
		}
	}
	jsName := strings.TrimPrefix(js, "/assets/")
	notFound := []string{
		// Unrouted build files, old P09 names and directories.
		"/index.html", "/build-manifest.json", "/third-party-licenses.json", "/assets/build-manifest.json", "/assets/third-party-licenses.json", "/assets/index.html",
		"/admin.css", "/admin.js", "/assets", "/assets/", "/assets/.", "/assets/..", "/dist/index.html", "/assets/dist", "/ASSETS/" + jsName, "/assets/missing.js",
		// Dot segments, nesting and separators never leave dist/assets.
		"/assets/../index.html", "/assets/../build-manifest.json", "/assets/../../ui.go", "/assets/./" + jsName, "/assets//" + jsName, "/assets/x/../" + jsName, "/assets/..\\build-manifest.json", "/assets/.hidden.js", js + "/",
		// Escaped spellings, including of names that do exist.
		"/assets/%2e%2e/build-manifest.json", "/assets/%2E%2E%2Fbuild-manifest.json", "/%61ssets/" + jsName, "/assets/" + strings.Replace(jsName, ".", "%2e", 1), "/assets%2f" + jsName, "/assets/%2f" + jsName, "/assets/" + jsName + "%00",
	}
	for _, target := range notFound {
		res, body := rawGET(t, f, target)
		assertP09Headers(t, target, res.Header)
		if res.StatusCode != 404 {
			t.Fatalf("target %q status=%d want 404", target, res.StatusCode)
		}
		for _, secret := range [][]byte{index, manifest, licenses, served[js], served[css]} {
			if bytes.Contains(body, secret) {
				t.Fatalf("target %q leaked a build file", target)
			}
		}
	}
	// Queries, and escapes outside the asset namespace, keep the P09
	// pre-routing refusal; no asset accepts a URL token.
	for _, target := range []string{js + "?x=1", "/?x=1", js + "?", "/%2e%2e/assets/" + jsName, "/api/%73ession-status"} {
		res, _ := rawGET(t, f, target)
		assertP09Headers(t, target, res.Header)
		if res.StatusCode != 403 {
			t.Fatalf("query target %q status=%d want 403", target, res.StatusCode)
		}
	}
	// Asset GETs keep the same-origin read policy of the P09 page.
	for _, tc := range []struct {
		headers []string
		want    int
	}{
		{nil, 200}, {[]string{"Sec-Fetch-Site", "same-origin"}, 200}, {[]string{"Sec-Fetch-Site", "none"}, 200}, {[]string{"Origin", f.ts.URL}, 200},
		{[]string{"Sec-Fetch-Site", "cross-site"}, 403}, {[]string{"Sec-Fetch-Site", "same-site"}, 403}, {[]string{"Origin", "https://wrong.example"}, 403},
	} {
		for _, route := range []string{"/", js, css} {
			res, _ := rawGET(t, f, route, tc.headers...)
			assertP09Headers(t, route, res.Header)
			if res.StatusCode != tc.want {
				t.Fatalf("read policy route=%s headers=%q status=%d want=%d", route, tc.headers, res.StatusCode, tc.want)
			}
		}
	}
}

// TestUIDistArtifactScan proves the committed build fits the unchanged CSP:
// nothing inline, no data: or remote resources, and no dev-only mock API.
func TestUIDistArtifactScan(t *testing.T) {
	index := string(readDist(t, "index.html"))
	routes := map[string]bool{}
	for _, route := range distAssetRoutes(t) {
		routes[route] = true
	}
	for _, m := range regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`).FindAllStringSubmatch(index, -1) {
		if !regexp.MustCompile(`(?i)\ssrc="/assets/`).MatchString(m[1]) || strings.TrimSpace(m[2]) != "" {
			t.Fatalf("inline script in index.html: %q", m[0])
		}
	}
	if strings.Count(strings.ToLower(index), "<script") != len(regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>`).FindAllString(index, -1)) {
		t.Fatal("unterminated script element in index.html")
	}
	for _, forbidden := range []string{`(?i)<style\b`, `(?i)\sstyle\s*=`, `(?i)\son[a-z]+\s*=`, `(?i)data:`, `(?i)https?:`, `(?i)<base\b`, `(?i)http-equiv`, `(?i)<(img|iframe|object|embed|frame)\b`, `(?i)mock`, `(?i)dev-api`} {
		if regexp.MustCompile(forbidden).MatchString(index) {
			t.Fatalf("index.html matches forbidden %s", forbidden)
		}
	}
	refs := regexp.MustCompile(`(?i)\s(?:src|href)\s*=\s*"([^"]*)"`).FindAllStringSubmatch(index, -1)
	if len(refs) != len(regexp.MustCompile(`(?i)\s(?:src|href)\s*=`).FindAllString(index, -1)) {
		t.Fatal("index.html resource attribute is not double-quoted")
	}
	referenced := map[string]bool{}
	for _, ref := range refs {
		if !routes[ref[1]] || !assetPath(ref[1]) {
			t.Fatalf("index.html references %q, which is not a served build asset", ref[1])
		}
		referenced[ref[1]] = true
	}
	var jsRefs, cssRefs int
	for route := range referenced {
		switch filepath.Ext(route) {
		case ".js":
			jsRefs++
		case ".css":
			cssRefs++
		}
	}
	if jsRefs == 0 || cssRefs == 0 {
		t.Fatal("index.html must load the JS and CSS bundles")
	}
	// The bundler's harmless strings: XML namespace URIs (never fetched) and
	// minified-error documentation links (never loaded as resources).
	allowedURL := map[string]bool{
		"http://www.w3.org/1998/Math/MathML": true, "http://www.w3.org/1999/xlink": true, "http://www.w3.org/2000/svg": true, "http://www.w3.org/XML/1998/namespace": true,
		"https://react.dev/errors/": true, "https://base-ui.com/production-error": true,
	}
	urlPattern := regexp.MustCompile("(?i)https?://[^\\s\"'`)<>\\\\]*")
	for route := range routes {
		raw := string(readDist(t, strings.TrimPrefix(route, "/")))
		switch filepath.Ext(route) {
		case ".css":
			// License banners are comments; resource loads are not.
			code := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(raw, "")
			for _, forbidden := range []string{`(?i)@import`, `(?i)@font-face`, `(?i)data:`, `(?i)https?:`, `(?i)expression\(`, `(?i)mock`} {
				if regexp.MustCompile(forbidden).MatchString(code) {
					t.Fatalf("%s matches forbidden %s", route, forbidden)
				}
			}
			for _, m := range regexp.MustCompile(`(?i)url\(\s*["']?([^"')]*)`).FindAllStringSubmatch(code, -1) {
				if !routes[m[1]] {
					t.Fatalf("%s url(%q) is not a served build asset", route, m[1])
				}
			}
		case ".js":
			for _, u := range urlPattern.FindAllString(raw, -1) {
				if !allowedURL[u] {
					t.Fatalf("%s contains unreviewed URL %q", route, u)
				}
			}
			lower := strings.ToLower(raw)
			for _, forbidden := range []string{"dev-api", "mock", "sourcemappingurl", "sourceurl=", "importscripts(", "new worker(", "new sharedworker(", ".serviceworker", "import(", "eval(", "new function(", "document.write", "localstorage", "sessionstorage", "insertrule", "adoptedstylesheets", ".csstext"} {
				if strings.Contains(lower, forbidden) {
					t.Fatalf("%s contains forbidden %q", route, forbidden)
				}
			}
			if regexp.MustCompile("[\"'`(]\\s*data:").MatchString(raw) {
				t.Fatalf("%s contains a data: URL literal", route)
			}
		}
	}
}

// TestUIBundleGzipBudget measures FR-069: gzip JS plus CSS at most 250 KiB.
func TestUIBundleGzipBudget(t *testing.T) {
	const budget = 250 << 10
	var rawTotal, gzipTotal int
	for _, route := range distAssetRoutes(t) {
		ext := filepath.Ext(route)
		if ext != ".js" && ext != ".css" {
			continue
		}
		raw := readDist(t, strings.TrimPrefix(route, "/"))
		var b bytes.Buffer
		w, err := gzip.NewWriterLevel(&b, gzip.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		rawTotal += len(raw)
		gzipTotal += b.Len()
		t.Logf("asset %s raw=%d gzip=%d", route, len(raw), b.Len())
	}
	t.Logf("JS+CSS raw=%d bytes gzip=%d bytes (%.1f KiB) budget=%d bytes (250 KiB)", rawTotal, gzipTotal, float64(gzipTotal)/1024, budget)
	if gzipTotal == 0 || gzipTotal > budget {
		t.Fatalf("gzip JS+CSS %d bytes exceeds the %d byte budget", gzipTotal, budget)
	}
}

// TestUIBuildManifestMatchesEmbeddedDist binds build-manifest.json artifacts
// to the bytes go:embed actually ships, file for file.
func TestUIBuildManifestMatchesEmbeddedDist(t *testing.T) {
	raw, err := dist.ReadFile(distRoot + "/build-manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Schema    int `json:"schema_version"`
		Artifacts []struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
			Size   int    `json:"size"`
		} `json:"artifacts"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err = decoder.Decode(&manifest); err != nil || manifest.Schema != 1 || len(manifest.Artifacts) == 0 {
		t.Fatalf("manifest decode schema=%d artifacts=%d err=%v", manifest.Schema, len(manifest.Artifacts), err)
	}
	embedded := map[string][]byte{}
	err = fs.WalkDir(dist, distRoot, func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		rel := strings.TrimPrefix(name, distRoot+"/")
		if rel != "build-manifest.json" {
			data, readErr := dist.ReadFile(name)
			embedded[rel] = data
			return readErr
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, a := range manifest.Artifacts {
		data, ok := embedded[a.Path]
		if !ok || listed[a.Path] {
			t.Fatalf("manifest artifact %q missing from embedded dist or duplicated", a.Path)
		}
		listed[a.Path] = true
		if fmt.Sprintf("%x", sha256.Sum256(data)) != a.SHA256 || len(data) != a.Size {
			t.Fatalf("manifest artifact %q digest/size differs from embedded file", a.Path)
		}
		if !bytes.Equal(data, readDist(t, a.Path)) {
			t.Fatalf("embedded %q differs from the working tree; rebuild the test binary", a.Path)
		}
	}
	if len(listed) != len(embedded) {
		t.Fatalf("embedded dist has %d files, manifest lists %d", len(embedded), len(listed))
	}
}
