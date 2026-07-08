package relay

import "github.com/ZaneL1u/share-your-terminal/internal/protocol"

// LocalDiagnosticHandle is an opaque read-only handle to an existing mux epoch.
// Only fixture owners retain these handles; the authority keeps no history.
type LocalDiagnosticHandle struct{ mux *protocol.Mux }

// LocalDiagnostics remains readable after that epoch detaches from its route.
func (h LocalDiagnosticHandle) LocalDiagnostics() protocol.LocalDiagnostics {
	if h.mux == nil {
		return protocol.LocalDiagnostics{}
	}
	return h.mux.LocalDiagnostics()
}

// LocalDiagnosticHandleLimit bounds one acquisition independently of route count.
const LocalDiagnosticHandleLimit = 8

// LocalDiagnosticScanLimit bounds route examination, including detached records.
const LocalDiagnosticScanLimit = 64

// LocalDiagnosticHandles acquires up to eight anonymous existing mux handles.
// It copies pointers under the authority lock and never takes a mux lock there.
// Handles convey no dial, route, identity, write or close capability. The final
// bool is true only when every current route was examined; false indicates a
// partial acquisition. Map order is unspecified; this is a bounded local sample.
func (a *Authority) LocalDiagnosticHandles() ([LocalDiagnosticHandleLimit]LocalDiagnosticHandle, int, bool) {
	var out [LocalDiagnosticHandleLimit]LocalDiagnosticHandle
	a.mu.Lock()
	defer a.mu.Unlock()
	n, examined := 0, 0
	for _, r := range a.routes {
		examined++
		if r.mux != nil {
			out[n] = LocalDiagnosticHandle{r.mux}
			n++
		}
		if n == len(out) || examined == LocalDiagnosticScanLimit {
			break
		}
	}
	return out, n, examined == len(a.routes)
}
