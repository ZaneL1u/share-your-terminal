package relay

import (
	"errors"
	"net/http"
	"strings"
)

// ErrLaunchMount reports a duplicate, late or nil one-line launch handler.
var ErrLaunchMount = errors.New("one-line launch mount refused")

// launchPath names the public one-line launch routes: GET /win, GET /mac and
// the verified release files under /releases/.
func launchPath(p string) bool {
	return p == "/win" || p == "/mac" || strings.HasPrefix(p, "/releases/")
}

// MountLaunch binds the one-line launch handler once, before HTTPServer or any
// request. The handler serves public scripts and release files only; it never
// sees registration, gateway or management state.
func (s *Service) MountLaunch(h http.Handler) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h == nil || s.launch != nil || s.httpStarted || s.closed {
		return ErrLaunchMount
	}
	s.launch = h
	return nil
}

// serveLaunch routes the public launch paths. Without a mounted handler, or
// after Close, the routes answer 503 rather than falling through.
func (s *Service) serveLaunch(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	h, closed := s.launch, s.closed
	s.mu.Unlock()
	if h == nil || closed {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.Error(w, "one-line launch is unavailable", http.StatusServiceUnavailable)
		return
	}
	h.ServeHTTP(w, r)
}
