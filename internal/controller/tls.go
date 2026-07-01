package controller

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
)

// TrustedTLSClient adds an explicitly supplied protected local CA certificate.
// It never disables hostname or chain verification, nor follows redirects.
func TrustedTLSClient(path string) (*http.Client, error) {
	raw, e := ReadPrivate(path, MaxPrivateBytes)
	if e != nil {
		return nil, e
	}
	roots, e := x509.SystemCertPool()
	if e != nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(raw) {
		return nil, ErrPrivate
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// VerifiedHTTPClient confines customization to normal verified TLS transports.
// Arbitrary RoundTrippers and pre-TLS dial hooks could bypass chain/hostname
// validation entirely, even with InsecureSkipVerify false.
func VerifiedHTTPClient(client *http.Client) (*http.Client, error) {
	var transport http.RoundTripper = http.DefaultTransport
	if client != nil && client.Transport != nil {
		transport = client.Transport
	}
	tr, ok := transport.(*http.Transport)
	if !ok || tr == nil || tr.DialTLS != nil || tr.DialTLSContext != nil {
		return nil, ErrPrivate
	}
	if tr.TLSClientConfig != nil && (tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.ServerName != "") {
		return nil, ErrPrivate
	}
	tr = tr.Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
