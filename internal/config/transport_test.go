package config

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTransportPolicy(t *testing.T) {
	d := Defaults()
	d.TLS.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
	p, e := NewTransportPolicy(d)
	if e != nil {
		t.Fatal(e)
	}
	makeRequest := func() *http.Request {
		r := httptest.NewRequest("GET", "http://relay.example/v1/target", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-Host", "relay.example")
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		return r
	}
	r := makeRequest()
	source, e := p.Verify(r, true)
	if e != nil || source.String() != "192.0.2.1" || r.TLS != nil || r.RemoteAddr != "127.0.0.1:1234" {
		t.Fatal("verified source")
	}
	cases := []func(*http.Request){func(r *http.Request) { r.RemoteAddr = "192.0.2.1:1234" }, func(r *http.Request) { r.Header.Add("X-Forwarded-Proto", "https") }, func(r *http.Request) { r.Header.Set("Forwarded", "for=192.0.2.1") }, func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "[::1]:") }, func(r *http.Request) { r.Header.Set("X-Forwarded-For", "fe80::1%en0") }, func(r *http.Request) { r.Header.Set("X-Forwarded-For", "192.0.2.01") }, func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "HTTPS") }, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }}
	for i, alter := range cases {
		r := makeRequest()
		alter(r)
		if _, e := p.Verify(r, true); e == nil {
			t.Fatal("invalid accepted", i)
		}
	}
	d.TLS.Mode = "direct"
	d.TLS.CertificateFile = "cert"
	d.TLS.PrivateKeyFile = "key"
	p, e = NewTransportPolicy(d)
	if e != nil {
		t.Fatal(e)
	}
	r = httptest.NewRequest("GET", "https://relay.example/v1/target", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.TLS = &tls.ConnectionState{}
	if _, e = p.Verify(r, true); e != nil {
		t.Fatal("direct")
	}
	r.Header.Set("X-Forwarded-For", "192.0.2.2")
	if _, e = p.Verify(r, true); e == nil {
		t.Fatal("direct forwarded")
	}
	r.Header.Del("X-Forwarded-For")
	r.TLS = nil
	if _, e = p.Verify(r, true); e == nil {
		t.Fatal("plaintext")
	}
}
func FuzzTransportSource(f *testing.F) {
	f.Add("192.0.2.1")
	f.Add("127.0.0.1,192.0.2.1")
	f.Add("::ffff:127.0.0.1")
	d := Defaults()
	d.TLS.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
	p, _ := NewTransportPolicy(d)
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 1024 {
			return
		}
		r := httptest.NewRequest("GET", "http://relay.example/v1/target", nil)
		r.RemoteAddr = "127.0.0.1:1"
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-Host", "relay.example")
		r.Header.Set("X-Forwarded-For", source)
		verified, e := p.Verify(r, true)
		if e == nil && verified.String() != source {
			t.Fatal("noncanonical source")
		}
	})
}
