package protocol

import (
	"errors"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"time"
)

// ShutdownOrigin identifies the first shutdown caller, independently of later
// definitive peer-error refinement. Zero means no known actor.
type ShutdownOrigin uint8

const (
	OriginUnknown ShutdownOrigin = iota
	OriginReader
	OriginWriter
	OriginHeartbeat
	OriginParent
	OriginLocalClose
)

// TerminalCause is a fixed local classification; it contains no error text.
type TerminalCause uint8

const (
	CauseUnknown TerminalCause = iota
	CauseTransport
	CauseCancelled
	CausePolicy
	CauseProtocol
	CauseResource
	CauseInternal
)

// DiagnosticAge explicitly distinguishes an unavailable age from zero.
type DiagnosticAge struct {
	Available bool
	Duration  time.Duration
}

// ControlDiagnostic distinguishes publication from successful wire write.
// Array order is WINDOW, PING, PONG, FIN, RESET.
type ControlDiagnostic struct {
	Queued, Written, Received          uint64
	QueuedAge, WrittenAge, ReceivedAge DiagnosticAge
}

// LocalDiagnostics is a detached, fixed-size local observation. Buffered byte
// counts and credits aggregate at most MaxStreams; controls at most ControlQueue.
// Terminal aggregate fields freeze before retire; only SelectedCause can refine
// until Done. No identifiers, payload, error references or history are returned.
type LocalDiagnostics struct {
	Closed                                                                     bool
	LocalCloseRequested, ParentCancelled                                       bool
	FirstOrigin                                                                ShutdownOrigin
	SelectedCause                                                              TerminalCause
	Streams, Pending, CancelledOpen, ControlDepth                              uint32
	InboundBuffered, OutboundBuffered, QueuedWindow, SendCredit, ReceiveCredit uint64
	ReceivedBytes, WrittenBytes                                                uint64
	PingOutstanding                                                            bool
	PingAge                                                                    DiagnosticAge
	Controls                                                                   [5]ControlDiagnostic
}
type controlObservation struct {
	queued, written, received       uint64
	queuedAt, writtenAt, receivedAt time.Time
}
type muxObservation struct {
	origin            ShutdownOrigin
	terminal          LocalDiagnostics
	received, written uint64
	controls          [5]controlObservation
}

func saturatingAdd(a, b uint64) uint64 {
	if b > ^uint64(0)-a {
		return ^uint64(0)
	}
	return a + b
}
func controlIndex(kind byte) int {
	switch kind {
	case WINDOW:
		return 0
	case PING:
		return 1
	case PONG:
		return 2
	case FIN:
		return 3
	case RESET:
		return 4
	}
	return -1
}
func diagnosticAge(now, at time.Time) DiagnosticAge {
	if at.IsZero() || now.Before(at) {
		return DiagnosticAge{}
	}
	return DiagnosticAge{true, now.Sub(at)}
}
func fixedCause(err error) TerminalCause {
	if err == nil {
		return CauseUnknown
	}
	for _, c := range []struct {
		code  pe.Code
		cause TerminalCause
	}{{pe.TransportLost, CauseTransport}, {pe.Cancelled, CauseCancelled}, {pe.Unauthorized, CausePolicy}, {pe.ProtocolVersion, CauseProtocol}, {pe.ResourceLimit, CauseResource}, {pe.Internal, CauseInternal}} {
		if errors.Is(err, pe.New(c.code)) {
			return c.cause
		}
	}
	return CauseUnknown
}

// observeControlLocked is called at existing publication/write milestones only.
func (m *Mux) observeControlLocked(kind byte, written bool, now time.Time) {
	i := controlIndex(kind)
	if i < 0 || m.closed {
		return
	}
	c := &m.observation.controls[i]
	if written {
		c.written = saturatingAdd(c.written, 1)
		c.writtenAt = now
	} else {
		c.queued = saturatingAdd(c.queued, 1)
		c.queuedAt = now
	}
}
func (m *Mux) snapshotLocked(now time.Time) LocalDiagnostics {
	d := LocalDiagnostics{LocalCloseRequested: m.localClose, ParentCancelled: m.parent != nil && m.parent.Err() != nil, Closed: m.closed, FirstOrigin: m.observation.origin, SelectedCause: fixedCause(m.terminal), Streams: uint32(len(m.streams)), Pending: uint32(m.pending), CancelledOpen: uint32(len(m.canceled)), ControlDepth: uint32(len(m.controls)), ReceivedBytes: m.observation.received, WrittenBytes: m.observation.written, PingOutstanding: m.ping != nil}
	if d.PingOutstanding {
		d.PingAge = diagnosticAge(now, m.pingAt)
	}
	for _, s := range m.streams {
		d.InboundBuffered = saturatingAdd(d.InboundBuffered, uint64(s.inN))
		d.OutboundBuffered = saturatingAdd(d.OutboundBuffered, uint64(s.outN))
		d.QueuedWindow = saturatingAdd(d.QueuedWindow, uint64(s.window))
		d.SendCredit = saturatingAdd(d.SendCredit, uint64(s.sendCredit))
		d.ReceiveCredit = saturatingAdd(d.ReceiveCredit, uint64(s.recvCredit))
	}
	for i, c := range m.observation.controls {
		d.Controls[i] = ControlDiagnostic{c.queued, c.written, c.received, diagnosticAge(now, c.queuedAt), diagnosticAge(now, c.writtenAt), diagnosticAge(now, c.receivedAt)}
	}
	return d
}

// LocalDiagnostics pulls a value copy without network I/O or observer callbacks.
// Clock sampling precedes mu, preventing clock/mux lock nesting in this getter.
// Pulls add bounded synchronization and scanning overhead to local scheduling.
func (m *Mux) LocalDiagnostics() LocalDiagnostics {
	now := m.opt.Clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		d := m.observation.terminal
		d.SelectedCause = fixedCause(m.terminal)
		return d
	}
	return m.snapshotLocked(now)
}

func (m *Mux) observeReceivedLocked(kind byte) {
	i := controlIndex(kind)
	if i < 0 || m.closed {
		return
	}
	c := &m.observation.controls[i]
	c.received = saturatingAdd(c.received, 1)
	c.receivedAt = m.opt.Clock.Now()
}
