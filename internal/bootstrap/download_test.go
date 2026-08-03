package bootstrap

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestDownloadHTTPSBoundsAndCancellation(t *testing.T) {
	hits := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/ok", 302)
		case "/foreign":
			http.Redirect(w, r, "https://example.invalid/ok", 302)
		case "/loop":
			http.Redirect(w, r, "/loop", 302)
		case "/truncated":
			w.Header().Set("Content-Length", "99")
			w.Write([]byte("abc"))
		case "/html":
			w.WriteHeader(404)
			w.Write([]byte("<html>"))
		default:
			w.Write([]byte("abc"))
		}
	}))
	defer s.Close()
	for _, tc := range []struct {
		path string
		max  int64
		ok   bool
	}{{"/ok", 3, true}, {"/redirect", 3, true}, {"/ok", 2, false}, {"/foreign", 3, false}, {"/loop", 3, false}, {"/truncated", 100, false}, {"/html", 100, false}} {
		var b bytes.Buffer
		e := Download(context.Background(), s.Client(), s.URL+tc.path, tc.max, &b)
		if (e == nil) != tc.ok {
			t.Fatalf("%s: %v", tc.path, e)
		}
		if tc.ok && b.String() != "abc" {
			t.Fatal("changed bytes")
		}
	}
	before := hits
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var b bytes.Buffer
	if Download(ctx, s.Client(), s.URL+"/ok", 3, &b) == nil || hits != before {
		t.Fatal("cancelled GET reached network")
	}
	if Download(context.Background(), s.Client(), "http://127.0.0.1/", 3, &b) == nil {
		t.Fatal("plaintext GET accepted")
	}
}

func TestDownloadRetriesTransientGETAndDiscardsPartial(t *testing.T) {
	for _, kind := range []string{"server", "partial", "persistent"} {
		t.Run(kind, func(t *testing.T) {
			attempts := 0
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts++
				if kind == "persistent" || kind == "server" && attempts < 3 {
					w.WriteHeader(503)
					return
				}
				if kind == "partial" && attempts < 3 {
					w.Header().Set("Content-Length", "3")
					w.Write([]byte("a"))
					return
				}
				w.Write([]byte("abc"))
			}))
			defer s.Close()
			var b bytes.Buffer
			e := Download(t.Context(), s.Client(), s.URL, 3, &b)
			if attempts != 3 {
				t.Fatalf("attempts=%d", attempts)
			}
			if kind == "persistent" {
				if e == nil {
					t.Fatal("persistent failure accepted")
				}
			} else if e != nil || b.String() != "abc" {
				t.Fatalf("partial bytes not restarted: %v %q", e, b.String())
			}
		})
	}
}

func TestDownloadOwnedFileRetryAndTLSNoRetry(t *testing.T) {
	attempts := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.Header().Set("Content-Length", "3")
		if attempts == 1 {
			w.Write([]byte("a"))
			return
		}
		w.Write([]byte("abc"))
	}))
	defer s.Close()
	f, e := os.CreateTemp(t.TempDir(), "download")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = Download(t.Context(), s.Client(), s.URL, 3, f); e != nil {
		t.Fatal(e)
	}
	if _, e = f.Seek(0, 0); e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(f)
	if e != nil || string(b) != "abc" || attempts != 2 {
		t.Fatal("owned file partial not reset", string(b), attempts, e)
	}
	// A client without the fixture CA must fail before any application GET.
	var out bytes.Buffer
	before := attempts
	if e = Download(t.Context(), http.DefaultClient, s.URL, 3, &out); e == nil || attempts != before || out.Len() != 0 {
		t.Fatal("untrusted TLS accepted")
	}
}
