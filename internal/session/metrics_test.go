package session

import (
	"github.com/ZaneL1u/share-your-terminal/internal/protocol"
	"testing"
	"time"
)

func TestRelayLatencyRequiresPhysicalMatchedCompletedProbe(t *testing.T) {
	good := protocol.LocalDiagnostics{}
	good.Controls[1] = protocol.ControlDiagnostic{Queued: 1, Written: 1, WrittenAge: protocol.DiagnosticAge{Available: true, Duration: 2 * time.Second}}
	good.Controls[2] = protocol.ControlDiagnostic{Received: 1, ReceivedAge: protocol.DiagnosticAge{Available: true, Duration: time.Second}}
	if r := relayLatency(good); !r.Valid || r.Duration != time.Second {
		t.Fatal(r)
	}
	for name, mutate := range map[string]func(*protocol.LocalDiagnostics){
		"write-age-stale": func(d *protocol.LocalDiagnostics) { d.Controls[1].WrittenAge.Duration = 5 * time.Second }, "write-age-zero": func(d *protocol.LocalDiagnostics) { d.Controls[1].WrittenAge.Duration = 0 }, "receive-age-zero": func(d *protocol.LocalDiagnostics) { d.Controls[2].ReceivedAge.Duration = 0 },
		"closed": func(d *protocol.LocalDiagnostics) { d.Closed = true }, "new-probe": func(d *protocol.LocalDiagnostics) { d.PingOutstanding = true }, "queued": func(d *protocol.LocalDiagnostics) { d.Controls[1].Queued++ }, "no-write": func(d *protocol.LocalDiagnostics) { d.Controls[1].Written = 0 }, "unmatched": func(d *protocol.LocalDiagnostics) { d.Controls[2].Received = 0 }, "write-not-observed": func(d *protocol.LocalDiagnostics) { d.Controls[1].WrittenAge.Available = false }, "response-not-observed": func(d *protocol.LocalDiagnostics) { d.Controls[2].ReceivedAge.Available = false }, "zero": func(d *protocol.LocalDiagnostics) { d.Controls[2].ReceivedAge.Duration = 2 * time.Second }, "response-raced-write": func(d *protocol.LocalDiagnostics) { d.Controls[2].ReceivedAge.Duration = 3 * time.Second }, "stale": func(d *protocol.LocalDiagnostics) {
			d.Controls[1].WrittenAge.Duration = 6 * time.Second
			d.Controls[2].ReceivedAge.Duration = 4*time.Second + 1
		}, "clock-invalid": func(d *protocol.LocalDiagnostics) { d.Controls[2].ReceivedAge.Duration = -1 }, "saturated": func(d *protocol.LocalDiagnostics) {
			d.Controls[1].Queued = ^uint64(0)
			d.Controls[1].Written = ^uint64(0)
			d.Controls[2].Received = ^uint64(0)
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := good
			mutate(&d)
			if relayLatency(d).Valid {
				t.Fatal("unproven relay latency")
			}
		})
	}
}
