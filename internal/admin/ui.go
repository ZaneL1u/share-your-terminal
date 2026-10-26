package admin

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	pathpkg "path"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/platform"
	"github.com/ZaneL1u/share-your-terminal/internal/relay"
)

// dist is the committed admin frontend build (web/admin, npm run
// admin:build). Only dist/index.html and regular files directly inside
// dist/assets are ever served; build-manifest.json and
// third-party-licenses.json are embedded for verification but stay unrouted.
//
//go:embed assets/dist
var dist embed.FS

const (
	distRoot      = "assets/dist"
	assetPrefix   = "/assets/"
	indexHTMLType = "text/html; charset=utf-8"
)

// assetTypes is the closed set of servable bundle extensions. Any other file
// in dist/assets (source maps, images, fonts) is refused rather than guessed.
var assetTypes = map[string]string{
	".js":  "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
}

// BindAuthority freezes the production status source before management use.
func (h *HTTP) BindAuthority(a *relay.Authority) error {
	if h == nil {
		return ErrAccount
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if a == nil || h.authority != nil || h.closed || h.used {
		return ErrAccount
	}
	h.authority = a
	return nil
}

// ManagementReady reports whether the frozen status source is available.
func (h *HTTP) ManagementReady() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.authority != nil && !h.closed
}

// readOriginOK permits browser-native same-origin GET without Origin. Any
// supplied Origin must be exact; cross-site context never substitutes for CSRF.
func (h *HTTP) readOriginOK(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) != 0 && !singleHeader(r, "Origin", h.origin) {
		return false
	}
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(sites) > 1 {
		return false
	}
	if len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none" {
		return false
	}
	return true
}

// assetFile maps a request path to its embedded file and Content-Type. It
// accepts "/" and "/assets/<name>" where name is a single plain path element
// with a known extension that exists as a regular file in the embedded dist.
// Directories, nested or dot-segment names and unknown extensions are absent.
func assetFile(path string) (file, contentType string, ok bool) {
	if path == "/" {
		return distRoot + "/index.html", indexHTMLType, true
	}
	name, found := strings.CutPrefix(path, assetPrefix)
	if !found || name == "" || strings.ContainsAny(name, "/\\") || strings.HasPrefix(name, ".") || !fs.ValidPath(name) {
		return "", "", false
	}
	contentType, ok = assetTypes[pathpkg.Ext(name)]
	if !ok {
		return "", "", false
	}
	file = distRoot + "/assets/" + name
	info, err := fs.Stat(dist, file)
	if err != nil || !info.Mode().IsRegular() {
		return "", "", false
	}
	return file, contentType, true
}

// assetPath reports whether path is a public, embedded admin asset route.
func assetPath(path string) bool {
	_, _, ok := assetFile(path)
	return ok
}

// assetNamespace reports whether a decoded path addresses the static asset
// namespace. Escaped spellings there are refused as absent (404) because no
// embedded file has an escaped name; elsewhere they keep the P09 403 refusal.
func assetNamespace(path string) bool {
	return path == "/" || strings.HasPrefix(path, assetPrefix)
}

func (h *HTTP) serveAsset(w http.ResponseWriter, r *http.Request) {
	file, contentType, ok := assetFile(r.URL.Path)
	if !ok {
		refused(w, 404)
		return
	}
	data, err := dist.ReadFile(file)
	if err != nil {
		refused(w, 503)
		return
	}
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(data)
}
func (h *HTTP) sessionResponse(w http.ResponseWriter) {
	h.mu.Lock()
	a, closed := h.authority, h.closed
	h.mu.Unlock()
	if a == nil || closed {
		refused(w, 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(platform.Sessions(a))
}
