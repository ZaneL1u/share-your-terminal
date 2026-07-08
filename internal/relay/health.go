package relay

import (
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
)

// authorityBinder is defined at the relay consumption boundary to avoid an import cycle.
type authorityBinder interface {
	BindAuthority(*Authority) error
	ManagementReady() bool
}

// configApplierBinder is optionally implemented by a management handler that
// commits configuration; it receives Service.ApplyConfig at mount time.
type configApplierBinder interface {
	BindConfigApplier(func(config.Document))
}

// MountManagement binds the actual authority once, before HTTPServer or requests.
// Invalid, duplicate or late assembly makes management and readiness fail closed.
func (s *Service) MountManagement(h http.Handler, ready func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.managementMounted || s.httpStarted || s.closed {
		s.managementFailed = true
		return
	}
	s.managementMounted = true
	binder, ok := h.(authorityBinder)
	if !ok || h == nil || binder.BindAuthority(s.authority) != nil {
		s.managementFailed = true
		return
	}
	s.management = h
	// A handler that commits configuration also receives the direct apply
	// hook, so its helper-key changes reach the gateway without polling.
	if applier, ok := h.(configApplierBinder); ok {
		applier.BindConfigApplier(s.ApplyConfig)
	}
	s.readiness = func() bool { return binder.ManagementReady() && (ready == nil || ready()) }
}

func (s *Service) serveHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "close")
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(time.Second))
	_ = rc.SetWriteDeadline(time.Now().Add(time.Second))
	defer func() {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			// This request is rejected without consuming a body. Interrupt Close/drain
			// before net/http finishRequest; health explicitly closes the connection.
			_ = rc.SetReadDeadline(time.Now())
			_ = r.Body.Close()
		}
		_ = rc.SetReadDeadline(time.Time{})
	}()
	if r.Method != http.MethodGet || r.RequestURI != r.URL.Path || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Origin")) != 0 {
		w.WriteHeader(403)
		return
	}
	// A loopback backend health probe is separate from admin/WSS authorization.
	// No forwarded identity is accepted on this local-only path.
	if !s.transport.Direct() {
		peer, e := netip.ParseAddrPort(r.RemoteAddr)
		if e != nil || !peer.Addr().IsLoopback() {
			w.WriteHeader(403)
			return
		}
	}
	for k := range r.Header {
		if forwardingHeader(k) {
			w.WriteHeader(403)
			return
		}
	}
	if s.transport.Direct() && r.TLS == nil {
		w.WriteHeader(403)
		return
	}
	s.mu.Lock()
	closed := s.closed
	failed := s.managementFailed
	ready := s.readiness
	s.mu.Unlock()
	if closed || (r.URL.Path == "/health" && (failed || (ready != nil && !ready()))) {
		w.WriteHeader(503)
		return
	}
	_, _ = io.WriteString(w, "ok\n")
}

func forwardingHeader(k string) bool {
	k = strings.ToLower(k)
	return k == "forwarded" || k == "x-real-ip" || strings.HasPrefix(k, "x-forwarded-")
}
