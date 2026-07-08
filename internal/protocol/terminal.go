package protocol

import (
	"context"
	"errors"
	"io"
	"net"

	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
	"github.com/coder/websocket"
)

// TerminalError discards remote text and underlying diagnostics. It classifies
// only connection recovery; it never makes an interrupted stream replayable.
func TerminalError(err error) error {
	if errors.Is(err, context.Canceled) {
		return pe.New(pe.Cancelled)
	}
	var product *pe.ProductError
	if errors.As(err, &product) {
		if product.Code() == pe.TransportLost {
			return pe.Transport(pe.TransientTransport)
		}
		return pe.New(product.Code())
	}
	if errors.Is(err, ErrResource) {
		return pe.New(pe.ResourceLimit)
	}
	if errors.Is(err, ErrProtocol) || errors.Is(err, ErrTooLarge) || errors.Is(err, websocket.ErrMessageTooBig) {
		return pe.New(pe.ProtocolVersion)
	}
	switch websocket.CloseStatus(err) {
	case websocket.StatusNormalClosure, websocket.StatusGoingAway, websocket.StatusAbnormalClosure, websocket.StatusTryAgainLater:
		return pe.Transport(pe.TransientTransport)
	case websocket.StatusPolicyViolation:
		return pe.New(pe.Unauthorized)
	case websocket.StatusProtocolError, websocket.StatusUnsupportedData, websocket.StatusInvalidFramePayloadData, websocket.StatusMessageTooBig, websocket.StatusMandatoryExtension:
		return pe.New(pe.ProtocolVersion)
	case websocket.StatusInternalError:
		return pe.New(pe.Internal)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.DeadlineExceeded) {
		return pe.Transport(pe.TransientTransport)
	}
	var network net.Error
	if errors.As(err, &network) {
		return pe.Transport(pe.TransientTransport)
	}
	return pe.New(pe.Internal)
}

// Err is nil before termination. Done publishes the final safe cause after worker
// join. A writer's generic closed-connection result is provisional until the
// reader has classified an already received protocol/policy close.
func (m *Mux) Err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.terminal
}

// reconcileReader accounts for websocket's close handshake: writeClose marks
// the writer closed before Read returns its typed CloseError/ErrMessageTooBig.
// Only that definitive reader classification can refine a transient failure.
// Explicit local/caller cancellation and all other first causes remain final.
func (m *Mux) reconcileReader(cause error) {
	classified := TerminalError(cause)
	if !errors.Is(classified, pe.New(pe.Unauthorized)) && !errors.Is(classified, pe.New(pe.ProtocolVersion)) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.localClose || m.parent != nil && m.parent.Err() != nil {
		return
	}
	if pe.CanRetry(m.terminal, pe.TransientTransport) {
		m.terminal = classified
	}
}
