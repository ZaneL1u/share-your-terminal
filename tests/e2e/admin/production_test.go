package admin_test

import (
	"context"
	"errors"
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"io"
	"net/url"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestCompiledAdminBinding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix-domain production web fixture; Windows native validation remains separate")
	}
	f := newProductionFixture(t)
	routes := make([]string, 0, len(f.assetHashes))
	for route := range f.assetHashes {
		routes = append(routes, route)
	}
	sort.Strings(routes)
	for _, path := range routes {
		res := f.request("GET", path, nil, false)
		// Cap plus one detects excess; independent checkout assets supply the
		// exact expected length and digest, never the response under test.
		const assetCap = 1 << 20
		raw, readErr := io.ReadAll(io.LimitReader(res.Body, assetCap+1))
		closeErr := res.Body.Close()
		observed := digestBytes(raw)
		size := f.assetSizes[path]
		if readErr != nil || closeErr != nil || res.StatusCode != 200 || len(raw) == 0 || len(raw) > assetCap || len(raw) != size || observed != f.assetHashes[path] {
			t.Fatalf("compiled asset route=%s status=%d read=%s close=%s empty=%t oversized=%t truncated=%t bytes=%d expected_bytes=%d expected_sha256=%s observed_sha256=%s", path, res.StatusCode, safeHTTPError(readErr), safeHTTPError(closeErr), len(raw) == 0, len(raw) > assetCap, len(raw) < size, len(raw), size, f.assetHashes[path], observed)
		}
		t.Logf("compiled asset route=%s bytes=%d sha256=%s binary_sha256=%s source_sha256=%s", path, len(raw), observed, f.binaryHash, f.sourceHash)
		f.assertPrivate(raw)
		if res.Header.Get("Content-Security-Policy") == "" || res.Header.Get("Referrer-Policy") != "no-referrer" || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("compiled headers")
		}
	}
	// Retired P09 names and unrouted build files are absent in the binary:
	// the admin handler reports unknown /assets/ names as 404 and the relay
	// refuses paths it never routes to management with 403.
	for path, want := range map[string]int{"/assets/build-manifest.json": 404, "/assets/third-party-licenses.json": 404, "/assets/": 404, "/assets/missing.js": 404, "/admin.css": 403, "/admin.js": 403, "/build-manifest.json": 403, "/third-party-licenses.json": 403} {
		res := f.request("GET", path, nil, false)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("compiled absent route=%s status=%d want=%d", fixedRoute(path), res.StatusCode, want)
		}
	}
	res := f.request("GET", "/api/session-status", nil, false)
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatal("unauthenticated status")
	}
	if len(f.status()) != 0 {
		t.Fatal("fresh server not empty")
	}
	if e := f.connectTarget(false); e != nil {
		t.Fatal(e)
	}
	f.wait(func() bool {
		rows := f.status()
		return len(rows) == 1 && rows[0].TargetChannels != nil && *rows[0].TargetChannels == 7
	}, "real target DTO")
	original := f.status()[0].DisplayID
	if e := f.traffic(); e != nil {
		t.Fatal(e)
	}
	f.wait(func() bool {
		rows := f.status()
		return len(rows) == 1 && rows[0].RelayStreams == 1 && rows[0].RXBytes > 0 && rows[0].TXBytes > 0
	}, "real DATA counters")
	timer := time.NewTimer(4100 * time.Millisecond)
	defer timer.Stop()
	<-timer.C
	rows := f.status()
	if !rows[0].StatusStale || rows[0].TargetChannels != nil {
		t.Fatal("unknown channels replaced by stale value")
	}
	f.stream.Close()
	f.helper.Close()
	f.target.CloseNow()
	f.wait(func() bool { rows := f.status(); return len(rows) == 1 && rows[0].State == "disconnected" }, "disconnect list")
	if e := f.connectTarget(true); e != nil {
		t.Fatal(e)
	}
	f.wait(func() bool {
		rows := f.status()
		return len(rows) == 1 && rows[0].DisplayID == original && rows[0].State == "active" && rows[0].RXBytes > 0
	}, "reconnect retained counters")
	f.restart()
	if len(f.status()) != 0 {
		t.Fatal("session list persisted across process restart")
	}
	if e := f.connectTarget(true); e != nil {
		t.Fatal(e)
	}
	f.wait(func() bool { rows := f.status(); return len(rows) == 1 && rows[0].TargetChannels != nil }, "recovered target after restart")
	row := f.status()[0]
	if row.DisplayID == original || row.RXBytes != 0 || row.TXBytes != 0 {
		t.Fatal("restart restored display/counter history")
	}
}

// A browser's real interaction may cross the default network heartbeat interval.
// Observe the actual heartbeat instead of sleeping for an assumed arrival time.
func TestCompiledAdminHeartbeat(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix-domain production fixture; Windows native validation remains separate")
	}
	f := newProductionFixture(t)
	if err := f.connectTarget(false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 25*time.Second)
	defer cancel()
	var frame protocol.Frame
	for {
		_, raw, err := f.target.Read(ctx)
		if err != nil {
			t.Fatal("bounded heartbeat read failed")
		}
		if frame, err = protocol.Decode(raw); err != nil {
			t.Fatal("actual relay heartbeat missing")
		}
		// The relay first pushes the enabled helper list; it is exact and
		// is not a heartbeat.
		if frame.Type != protocol.HELPERKEYS {
			break
		}
		if _, err = protocol.ParseHelperKeys(frame.Payload); err != nil || frame.Stream != 0 {
			t.Fatal("invalid helper key list")
		}
	}
	if frame.Type != protocol.PING {
		t.Fatal("actual relay heartbeat missing")
	}
	var err error
	if err = f.answerPing(ctx, frame); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []protocol.Frame{{Type: protocol.PING, Stream: 1, Payload: make([]byte, 8)}, {Type: protocol.PING, Payload: make([]byte, 7)}, {Type: protocol.PONG, Payload: make([]byte, 8)}} {
		if f.answerPing(ctx, invalid) == nil {
			t.Fatal("invalid heartbeat accepted")
		}
	}
	if err = f.traffic(); err != nil {
		t.Fatal(err)
	}
	f.wait(func() bool {
		rows := f.status()
		return len(rows) == 1 && rows[0].RelayStreams == 1 && rows[0].RXBytes > 0 && rows[0].TXBytes > 0
	}, "post-heartbeat DATA counters")
}

func TestCompiledHTTPDiagnosticsDoNotExposeRequest(t *testing.T) {
	const sentinel = "FORBIDDEN-credential-and-request-data"
	for _, cause := range []error{io.ErrUnexpectedEOF, context.Canceled, context.DeadlineExceeded, errors.New(sentinel)} {
		err := &url.Error{Op: sentinel, URL: "https://example.invalid/?secret=" + sentinel, Err: cause}
		diagnostic := safeHTTPError(err)
		if strings.Contains(diagnostic, sentinel) || len(diagnostic) > 100 || safeHTTPError(nil) != "none" {
			t.Fatal("unsafe HTTP diagnostic")
		}
	}
	for _, path := range []string{"/admin.js?secret=" + sentinel, "/assets/index.js?secret=" + sentinel, "/assets/" + sentinel, "/assets/%2e%2e/x.js", "/assets/../x.js"} {
		if fixedRoute(path) != "rejected-route" {
			t.Fatal("request data in diagnostic route")
		}
	}
	if fixedRoute("/assets/index-C3cJZU2R.js") != "/assets/index-C3cJZU2R.js" {
		t.Fatal("public asset route hidden from diagnostics")
	}
}
