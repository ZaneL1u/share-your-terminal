package bootstrap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

// Download streams a bounded HTTPS GET. It makes at most three safe GET attempts
// with 100/200ms backoff. Policy, certificate and HTTP client failures fail closed.
// Partial bytes are discarded before retry only for an empty owned file or a
// resettable buffer; an arbitrary writer cannot safely restart and is not retried.
func Download(ctx context.Context, client *http.Client, source string, max int64, out io.Writer) error {
	u, e := url.Parse(source)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || max < 1 || max > 1<<30 || out == nil {
		return ErrTrust
	}
	c := http.Client{Timeout: 60 * time.Second}
	if client != nil {
		c = *client
	}
	if c.Timeout == 0 {
		c.Timeout = 60 * time.Second
	}
	c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || r.URL.Scheme != "https" || r.URL.Host != u.Host || r.URL.User != nil || r.URL.RawQuery != "" || r.URL.Fragment != "" {
			return ErrTrust
		}
		return nil
	}
	reset := func() bool { return false }
	if f, ok := out.(*os.File); ok {
		st, e := f.Stat()
		off, se := f.Seek(0, io.SeekCurrent)
		if e != nil || se != nil || st.Size() != 0 || off != 0 {
			return ErrTrust
		}
		reset = func() bool {
			if f.Truncate(0) != nil {
				return false
			}
			_, e := f.Seek(0, 0)
			return e == nil
		}
	} else if b, ok := out.(interface{ Reset() }); ok {
		reset = func() bool { b.Reset(); return true }
	}
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return ErrTrust
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
		if e != nil {
			return ErrTrust
		}
		resp, e := c.Do(req)
		retry := false
		written := int64(0)
		if e != nil {
			var cert *tls.CertificateVerificationError
			var unknown x509.UnknownAuthorityError
			var invalid x509.CertificateInvalidError
			var host x509.HostnameError
			var alert tls.AlertError
			underlying := e
			if wrapped, ok := e.(*url.Error); ok {
				underlying = wrapped.Err
			}
			var transport net.Error
			transient := errors.As(underlying, &transport) || errors.Is(underlying, io.EOF) || errors.Is(underlying, io.ErrUnexpectedEOF)
			retry = transient && !errors.Is(e, ErrTrust) && !errors.As(e, &cert) && !errors.As(e, &unknown) && !errors.As(e, &invalid) && !errors.As(e, &host) && !errors.As(e, &alert) && ctx.Err() == nil
		} else {
			if resp.StatusCode == 200 && resp.ContentLength <= max {
				written, e = io.Copy(out, io.LimitReader(resp.Body, max+1))
				if e == nil && written > 0 && written <= max && (resp.ContentLength < 0 || written == resp.ContentLength) {
					resp.Body.Close()
					return nil
				}
				// Writer errors are not network retries. io.ErrUnexpectedEOF is the usual
				// interrupted HTTP body; other transport read failures remain bounded.
				var transport net.Error
				retry = written <= max && (errors.Is(e, io.ErrUnexpectedEOF) || errors.As(e, &transport) || e == nil && resp.ContentLength >= 0 && written != resp.ContentLength)
			} else {
				retry = resp.StatusCode >= 500 && resp.StatusCode <= 599
			}
			resp.Body.Close()
		}
		if !retry || attempt == 2 || ctx.Err() != nil {
			return ErrTrust
		}
		if written > 0 && !reset() {
			return ErrTrust
		}
		timer := time.NewTimer(time.Duration(attempt+1) * 100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ErrTrust
		case <-timer.C:
		}
	}
	return ErrTrust
}
